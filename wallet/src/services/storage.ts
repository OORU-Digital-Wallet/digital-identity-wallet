/**
 * Secure Client Storage Vault for Holder Wallet
 * Stores cryptographic keypairs and verifiable credentials.
 *
 * Security Model:
 * 1. Cryptographic private signing keys are generated via Web Crypto API and
 *    stored in IndexedDB as non-extractable / structured CryptoKey objects.
 *    Private keys are NEVER stored as plaintext strings in browser localStorage.
 * 2. Credential payloads and disclosures are stored locally on the device.
 *    Plain credentials never leave client storage for central databases.
 */

import { SDJWTCredential } from '../types/campusId';
import { SharedHistoryEntry } from '../types/history';
import { generateHolderKeyPair, HolderKeyPair } from './crypto';
import { Envelope, pinVault } from './pinVault';
import type { Receipt } from './receipts';

const DB_NAME = 'inji_wallet_vault_db';
const DB_VERSION = 3;
const STORE_KEYS = 'vault_keys';
const STORE_CREDS = 'vault_credentials';
const STORE_HISTORY = 'vault_history';
const STORE_UPLOADS = 'vault_uploads';
const STORE_RECEIPTS = 'vault_receipts';

export interface UploadedDocument {
  id: string;
  name: string;
  category: string;
  fileSize: number;
  mimeType: string;
  dataUrl?: string;
  createdAt: string;
}

// In-memory fallback cache for SSR, test runners, or non-IndexedDB environments
let memKey: HolderKeyPair | null = null;
let memCredentials: SDJWTCredential[] = [];
let memHistory: SharedHistoryEntry[] = [];
let memUploads: UploadedDocument[] = [];
let memReceipts: Receipt[] = [];

const openVaultDb = (): Promise<IDBDatabase | null> => {
  return new Promise((resolve) => {
    if (typeof indexedDB === 'undefined') {
      return resolve(null);
    }
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = (e) => {
      const db = (e.target as IDBOpenDBRequest).result;
      if (!db.objectStoreNames.contains(STORE_KEYS)) {
        db.createObjectStore(STORE_KEYS);
      }
      if (!db.objectStoreNames.contains(STORE_CREDS)) {
        db.createObjectStore(STORE_CREDS, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(STORE_HISTORY)) {
        db.createObjectStore(STORE_HISTORY, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(STORE_UPLOADS)) {
        db.createObjectStore(STORE_UPLOADS, { keyPath: 'id' });
      }
      if (!db.objectStoreNames.contains(STORE_RECEIPTS)) {
        db.createObjectStore(STORE_RECEIPTS, { keyPath: 'id' });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => resolve(null);
  });
};

/**
 * Records in the credential, history and upload stores are encrypted with the PIN
 * vault and kept as { id, enc }. Plaintext records from older versions are still
 * readable and are encrypted the next time the wallet is unlocked.
 */
interface EncryptedRecord {
  id: string;
  enc: Envelope;
}

const isEncrypted = (r: any): r is EncryptedRecord => !!r && typeof r === 'object' && !!r.enc;

const sealRecord = async (value: { id: string }): Promise<EncryptedRecord> => ({
  id: value.id,
  enc: await pinVault.encryptJson(value),
});

const openRecord = async <T>(r: any): Promise<T> => (isEncrypted(r) ? pinVault.decryptJson<T>(r.enc) : (r as T));

const dbGetAll = (db: IDBDatabase, store: string): Promise<any[]> =>
  new Promise((resolve) => {
    try {
      const req = db.transaction(store, 'readonly').objectStore(store).getAll();
      req.onsuccess = () => resolve(req.result || []);
      req.onerror = () => resolve([]);
    } catch {
      resolve([]);
    }
  });

const dbPut = (db: IDBDatabase, store: string, record: unknown): Promise<void> =>
  new Promise((resolve) => {
    try {
      const tx = db.transaction(store, 'readwrite');
      tx.objectStore(store).put(record);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });

/** Decrypts every record in a store, skipping any that cannot be opened. */
const readStore = async <T>(db: IDBDatabase, store: string): Promise<T[]> => {
  const out: T[] = [];
  for (const raw of await dbGetAll(db, store)) {
    try {
      out.push(await openRecord<T>(raw));
    } catch {
      // unreadable record: leave it untouched
    }
  }
  return out;
};

/** Encrypts plaintext records left over from before the PIN vault existed. */
export const migrateLegacyRecords = async (): Promise<void> => {
  const db = await openVaultDb();
  if (!db) return;
  for (const store of [STORE_CREDS, STORE_HISTORY, STORE_UPLOADS]) {
    for (const raw of await dbGetAll(db, store)) {
      if (!isEncrypted(raw)) await dbPut(db, store, await sealRecord(raw));
    }
  }
};

/** Drops decrypted data from memory when the wallet locks. */
export const clearMemoryCaches = (): void => {
  memKey = null;
  memCredentials = [];
  memHistory = [];
  memUploads = [];
  memReceipts = [];
};

/**
 * Retrieves or generates the holder's cryptographic P-256 keypair from the secure vault.
 */
export const getOrCreateHolderKey = async (): Promise<HolderKeyPair> => {
  if (!pinVault.isUnlocked()) throw new Error('Wallet is locked');
  if (memKey) return memKey;

  const db = await openVaultDb();
  if (!db) {
    if (!memKey) {
      memKey = await generateHolderKeyPair();
    }
    return memKey;
  }

  return new Promise(async (resolve, reject) => {
    try {
      const tx = db.transaction(STORE_KEYS, 'readwrite');
      const store = tx.objectStore(STORE_KEYS);
      const getReq = store.get('holder_key');

      getReq.onsuccess = async () => {
        if (getReq.result) {
          memKey = getReq.result;
          resolve(getReq.result);
        } else {
          const newKey = await generateHolderKeyPair();
          store.put(newKey, 'holder_key');
          memKey = newKey;
          resolve(newKey);
        }
      };
      getReq.onerror = () => reject(getReq.error);
    } catch (err) {
      if (!memKey) memKey = await generateHolderKeyPair();
      resolve(memKey);
    }
  });
};

/**
 * Loads credentials stored in the local wallet vault.
 */
export const getStoredCredentials = async (): Promise<SDJWTCredential[]> => {
  const db = await openVaultDb();
  if (!db) {
    return memCredentials;
  }
  memCredentials = await readStore<SDJWTCredential>(db, STORE_CREDS);
  return memCredentials;
};

/**
 * Synchronous accessor for initial UI render state.
 */
export const getCachedCredentials = (): SDJWTCredential[] => {
  return memCredentials;
};

/**
 * Stores a credential into the wallet vault.
 */
export const saveCredential = async (cred: SDJWTCredential): Promise<void> => {
  const exists = memCredentials.some((c) => c.id === cred.id);
  memCredentials = exists ? memCredentials.map((c) => (c.id === cred.id ? cred : c)) : [cred, ...memCredentials];

  const db = await openVaultDb();
  if (!db) return;
  await dbPut(db, STORE_CREDS, await sealRecord(cred));
};

/**
 * Removes a credential from the vault.
 */
export const removeCredential = async (id: string): Promise<void> => {
  memCredentials = memCredentials.filter((c) => c.id !== id);

  const db = await openVaultDb();
  if (!db) return;

  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_CREDS, 'readwrite');
      tx.objectStore(STORE_CREDS).delete(id);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
};

export const deleteCredential = removeCredential;

/**
 * Retrieves all user-uploaded documents from the local vault.
 */
export const getUploadedDocuments = async (): Promise<UploadedDocument[]> => {
  const db = await openVaultDb();
  if (!db) return memUploads;
  memUploads = await readStore<UploadedDocument>(db, STORE_UPLOADS);
  return memUploads;
};

/**
 * Saves a user-uploaded file into the local vault.
 */
export const saveUploadedDocument = async (doc: UploadedDocument): Promise<void> => {
  memUploads = [doc, ...memUploads.filter((d) => d.id !== doc.id)];
  const db = await openVaultDb();
  if (!db) return;
  await dbPut(db, STORE_UPLOADS, await sealRecord(doc));
};

/**
 * Removes a user-uploaded file from the local vault.
 */
export const deleteUploadedDocument = async (id: string): Promise<void> => {
  memUploads = memUploads.filter((d) => d.id !== id);
  const db = await openVaultDb();
  if (!db) return;

  return new Promise((resolve) => {
    try {
      const tx = db.transaction(STORE_UPLOADS, 'readwrite');
      tx.objectStore(STORE_UPLOADS).delete(id);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
};

/**
 * Retrieves the disclosure history.
 */
export const getSharedHistory = async (): Promise<SharedHistoryEntry[]> => {
  const db = await openVaultDb();
  if (!db) return memHistory;
  const entries = await readStore<SharedHistoryEntry>(db, STORE_HISTORY);
  memHistory = entries.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
  return memHistory;
};

/**
 * Records a presentation event into sharing history.
 */
export const logSharedHistory = async (
  entry: Omit<SharedHistoryEntry, 'id' | 'timestamp'>
): Promise<SharedHistoryEntry> => {
  const newEntry: SharedHistoryEntry = {
    ...entry,
    id: `hist_${Date.now()}_${Math.random().toString(36).substring(2, 7)}`,
    timestamp: new Date().toISOString(),
  };

  memHistory = [newEntry, ...memHistory];

  const db = await openVaultDb();
  if (db) await dbPut(db, STORE_HISTORY, await sealRecord(newEntry));

  return newEntry;
};

/**
 * The receipt chain is kept as one encrypted record.
 */
export const getReceiptChain = async (): Promise<Receipt[]> => {
  const db = await openVaultDb();
  if (!db) return memReceipts;
  const rows = await dbGetAll(db, STORE_RECEIPTS);
  const row = rows.find((r) => r.id === 'chain');
  memReceipts = row ? await pinVault.decryptJson<Receipt[]>(row.enc) : [];
  return memReceipts;
};

export const saveReceiptChain = async (chain: Receipt[]): Promise<void> => {
  memReceipts = chain;
  const db = await openVaultDb();
  if (!db) return;
  await dbPut(db, STORE_RECEIPTS, { id: 'chain', enc: await pinVault.encryptJson(chain) });
};

/**
 * Resets and completely wipes all vault keys, credentials, and history.
 */
export const resetWallet = async (): Promise<void> => {
  clearMemoryCaches();
  await pinVault.wipe();

  const db = await openVaultDb();
  if (!db) return;

  return new Promise((resolve) => {
    try {
      const tx = db.transaction([STORE_KEYS, STORE_CREDS, STORE_HISTORY, STORE_UPLOADS, STORE_RECEIPTS], 'readwrite');
      tx.objectStore(STORE_KEYS).clear();
      tx.objectStore(STORE_CREDS).clear();
      tx.objectStore(STORE_HISTORY).clear();
      tx.objectStore(STORE_UPLOADS).clear();
      tx.objectStore(STORE_RECEIPTS).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    } catch {
      resolve();
    }
  });
};
