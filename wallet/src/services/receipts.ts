/**
 * Tamper-evident receipts for everything the wallet receives or shares.
 *
 * A receipt records what happened (credential received, shared, share rejected),
 * with whom, which fields (names only, never values) and a SHA-256 digest of exactly
 * what was sent. Receipts form a hash chain (each one includes the previous receipt's
 * hash) and each is signed with the holder key, so editing, deleting or reordering
 * any entry can be detected.
 */

import { utf8Encode } from './crypto';

export type ReceiptEvent = 'credential_received' | 'credential_shared' | 'share_rejected';

export interface ReceiptBody {
  seq: number;
  event: ReceiptEvent;
  at: number;
  counterparty: string;
  credentialId: string;
  fields: string[];
  outcome: string;
  payloadDigest: string | null;
  prevHash: string;
}

export interface Receipt extends ReceiptBody {
  hash: string;
  signature: string;
}

export interface ChainCheck {
  ok: boolean;
  brokenAt?: number;
  reason?: string;
}

export const GENESIS = '0'.repeat(64);

const bs = (b: Uint8Array): BufferSource => b as unknown as BufferSource;

/** JSON with sorted keys, so the same data always produces the same bytes. */
export const canonicalJson = (value: unknown): string => {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    return `{${Object.keys(obj)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
};

export const sha256Hex = async (input: string): Promise<string> => {
  const digest = await crypto.subtle.digest('SHA-256', bs(utf8Encode(input)));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
};

const signCanonical = async (privateKey: CryptoKey, canonical: string): Promise<string> => {
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, bs(utf8Encode(canonical)));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
};

const hexToBytes = (hex: string): Uint8Array => {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
};

export interface NewReceipt {
  event: ReceiptEvent;
  counterparty: string;
  credentialId: string;
  fields: string[];
  outcome: string;
  payload?: string;
}

export const appendReceipt = async (
  chain: Receipt[],
  privateKey: CryptoKey,
  entry: NewReceipt
): Promise<Receipt[]> => {
  const prev = chain[chain.length - 1];
  const body: ReceiptBody = {
    seq: prev ? prev.seq + 1 : 1,
    event: entry.event,
    at: Date.now(),
    counterparty: entry.counterparty,
    credentialId: entry.credentialId,
    fields: [...entry.fields].sort(),
    outcome: entry.outcome,
    payloadDigest: entry.payload ? await sha256Hex(entry.payload) : null,
    prevHash: prev ? prev.hash : GENESIS,
  };
  const canonical = canonicalJson(body);
  const receipt: Receipt = {
    ...body,
    hash: await sha256Hex(canonical),
    signature: await signCanonical(privateKey, canonical),
  };
  return [...chain, receipt];
};

export const verifyChain = async (
  chain: Receipt[],
  holderJwk: { kty?: string; crv?: string; x?: string; y?: string }
): Promise<ChainCheck> => {
  const publicKey = await crypto.subtle.importKey(
    'jwk',
    { kty: holderJwk.kty, crv: holderJwk.crv, x: holderJwk.x, y: holderJwk.y },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );
  let prevHash = GENESIS;
  for (let i = 0; i < chain.length; i++) {
    const { hash, signature, ...body } = chain[i];
    if (body.seq !== i + 1) return { ok: false, brokenAt: body.seq, reason: 'entries are missing or out of order' };
    if (body.prevHash !== prevHash) {
      return { ok: false, brokenAt: body.seq, reason: 'chain link does not match the previous entry' };
    }
    const canonical = canonicalJson(body);
    if ((await sha256Hex(canonical)) !== hash) return { ok: false, brokenAt: body.seq, reason: 'entry was edited' };
    let valid = false;
    try {
      valid = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        publicKey,
        bs(hexToBytes(signature)),
        bs(utf8Encode(canonical))
      );
    } catch {
      valid = false;
    }
    if (!valid) return { ok: false, brokenAt: body.seq, reason: 'signature is not valid' };
    prevHash = hash;
  }
  return { ok: true };
};

