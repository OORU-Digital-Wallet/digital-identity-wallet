/**
 * PIN vault: encryption at rest for everything the wallet stores.
 *
 * Layers:
 * - Data key (DEK): a random AES-GCM-256 key that encrypts every stored record.
 * - PIN layer: the DEK is wrapped with a key derived from the user's PIN
 *   (PBKDF2-SHA256, 310k rounds). Without the PIN the DEK cannot be opened.
 * - Device layer: the wrapped DEK is wrapped again with a non-extractable AES-GCM
 *   key that lives in IndexedDB. A copy of the database taken off this device is
 *   useless without that key.
 *
 * Changing the PIN only re-wraps the DEK, so stored records are not re-encrypted.
 * The unwrapped DEK exists only in memory while the wallet is unlocked.
 * Five wrong PINs in a row lock the wallet for 30 seconds.
 */

import { base64UrlDecode, base64UrlEncode, utf8Decode, utf8Encode } from './crypto';

const PBKDF2_ROUNDS = 310_000;
const MAX_ATTEMPTS = 5;
const LOCKOUT_MS = 30_000;

export interface Envelope {
  iv: string;
  ct: string;
}

interface Meta {
  salt: string;
  wrappedDek: Envelope; // device layer around the PIN layer around the raw DEK
  failed: number;
  lockedUntil: number;
}

/** Minimal key-value store so the vault can be tested without a browser. */
export interface KeyValueStore {
  get<T>(key: string): Promise<T | undefined>;
  set(key: string, value: unknown): Promise<void>;
  clear(): Promise<void>;
}

const bs = (b: Uint8Array): BufferSource => b as unknown as BufferSource;

const aesKeyFromPin = async (pin: string, salt: Uint8Array): Promise<CryptoKey> => {
  const base = await crypto.subtle.importKey('raw', bs(utf8Encode(pin)), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: bs(salt), iterations: PBKDF2_ROUNDS },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
};

const seal = async (key: CryptoKey, data: Uint8Array): Promise<Envelope> => {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: bs(iv) }, key, bs(data));
  return { iv: base64UrlEncode(iv), ct: base64UrlEncode(ct) };
};

const open = async (key: CryptoKey, env: Envelope): Promise<Uint8Array> => {
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: bs(base64UrlDecode(env.iv)) },
    key,
    bs(base64UrlDecode(env.ct))
  );
  return new Uint8Array(pt);
};

const importDek = (raw: Uint8Array): Promise<CryptoKey> =>
  crypto.subtle.importKey('raw', bs(raw), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);

export const isValidPin = (pin: string): boolean => /^\d{6}$/.test(pin);

export const createPinVault = (kv: KeyValueStore) => {
  let dek: CryptoKey | null = null;

  const deviceKey = async (): Promise<CryptoKey> => {
    const k = await kv.get<CryptoKey>('device_key');
    if (!k) throw new Error('Wallet is not set up on this device');
    return k;
  };

  /** Wrap the raw DEK with the PIN layer, then the device layer. */
  const wrapDek = async (rawDek: Uint8Array, pinKey: CryptoKey): Promise<Envelope> => {
    const inner = await seal(pinKey, rawDek);
    return seal(await deviceKey(), utf8Encode(JSON.stringify(inner)));
  };

  const unwrapDek = async (meta: Meta, pinKey: CryptoKey): Promise<Uint8Array> => {
    const inner = JSON.parse(utf8Decode(await open(await deviceKey(), meta.wrappedDek))) as Envelope;
    return open(pinKey, inner);
  };

  const isSetUp = async (): Promise<boolean> => !!(await kv.get<Meta>('meta'));
  const isUnlocked = (): boolean => dek !== null;
  const lock = (): void => {
    dek = null;
  };

  const setUp = async (pin: string): Promise<void> => {
    if (!isValidPin(pin)) throw new Error('PIN must be 6 digits');
    if (await isSetUp()) throw new Error('Wallet is already set up');
    const deviceAes = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
      'encrypt',
      'decrypt',
    ]);
    await kv.set('device_key', deviceAes);
    const rawDek = crypto.getRandomValues(new Uint8Array(32));
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const pinKey = await aesKeyFromPin(pin, salt);
    const meta: Meta = {
      salt: base64UrlEncode(salt),
      wrappedDek: await wrapDek(rawDek, pinKey),
      failed: 0,
      lockedUntil: 0,
    };
    await kv.set('meta', meta);
    dek = await importDek(rawDek);
  };

  const unlock = async (pin: string): Promise<void> => {
    const meta = await kv.get<Meta>('meta');
    if (!meta) throw new Error('Wallet is not set up');
    if (meta.lockedUntil > Date.now()) {
      throw new Error(`Too many wrong attempts. Try again in ${Math.ceil((meta.lockedUntil - Date.now()) / 1000)}s`);
    }
    let rawDek: Uint8Array;
    try {
      rawDek = await unwrapDek(meta, await aesKeyFromPin(pin, base64UrlDecode(meta.salt)));
    } catch {
      meta.failed += 1;
      if (meta.failed >= MAX_ATTEMPTS) {
        meta.failed = 0;
        meta.lockedUntil = Date.now() + LOCKOUT_MS;
      }
      await kv.set('meta', meta);
      const left = meta.lockedUntil > Date.now() ? 0 : MAX_ATTEMPTS - meta.failed;
      throw new Error(
        left
          ? `Wrong PIN. ${left} attempt${left === 1 ? '' : 's'} left`
          : 'Too many wrong attempts. Wallet locked for 30s'
      );
    }
    meta.failed = 0;
    meta.lockedUntil = 0;
    await kv.set('meta', meta);
    dek = await importDek(rawDek);
  };

  const changePin = async (current: string, next: string): Promise<void> => {
    if (!isValidPin(next)) throw new Error('New PIN must be 6 digits');
    await unlock(current);
    const meta = (await kv.get<Meta>('meta'))!;
    const rawDek = await unwrapDek(meta, await aesKeyFromPin(current, base64UrlDecode(meta.salt)));
    const salt = crypto.getRandomValues(new Uint8Array(16));
    meta.salt = base64UrlEncode(salt);
    meta.wrappedDek = await wrapDek(rawDek, await aesKeyFromPin(next, salt));
    await kv.set('meta', meta);
  };

  const requireDek = (): CryptoKey => {
    if (!dek) throw new Error('Wallet is locked');
    return dek;
  };

  const encryptJson = async (value: unknown): Promise<Envelope> =>
    seal(requireDek(), utf8Encode(JSON.stringify(value)));

  const decryptJson = async <T>(env: Envelope): Promise<T> =>
    JSON.parse(utf8Decode(await open(requireDek(), env))) as T;

  const wipe = async (): Promise<void> => {
    dek = null;
    await kv.clear();
  };

  return { isSetUp, isUnlocked, setUp, unlock, lock, changePin, encryptJson, decryptJson, wipe };
};

export type PinVault = ReturnType<typeof createPinVault>;

/** IndexedDB-backed store used in the browser. Falls back to memory when IndexedDB is missing. */
const idbStore = (): KeyValueStore => {
  const mem = new Map<string, unknown>();
  const openDb = (): Promise<IDBDatabase | null> =>
    new Promise((resolve) => {
      if (typeof indexedDB === 'undefined') return resolve(null);
      const req = indexedDB.open('inji_wallet_pin_db', 1);
      req.onupgradeneeded = () => req.result.createObjectStore('kv');
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    });
  const run = async <T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T | undefined> => {
    const db = await openDb();
    if (!db) return undefined;
    return new Promise((resolve, reject) => {
      const tx = db.transaction('kv', mode);
      const req = fn(tx.objectStore('kv'));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = () => reject(tx.error);
    });
  };
  return {
    async get<T>(key: string) {
      if (typeof indexedDB === 'undefined') return mem.get(key) as T | undefined;
      return (await run('readonly', (s) => s.get(key))) as T | undefined;
    },
    async set(key, value) {
      if (typeof indexedDB === 'undefined') {
        mem.set(key, value);
        return;
      }
      await run('readwrite', (s) => s.put(value, key));
    },
    async clear() {
      mem.clear();
      if (typeof indexedDB !== 'undefined') await run('readwrite', (s) => s.clear());
    },
  };
};

export const pinVault = createPinVault(idbStore());
