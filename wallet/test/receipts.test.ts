import { describe, expect, it } from 'vitest';
import { generateHolderKeyPair } from '../src/services/crypto';
import { appendReceipt, verifyChain, type Receipt } from '../src/services/receipts';

const build = async () => {
  const holder = await generateHolderKeyPair();
  let chain: Receipt[] = [];
  chain = await appendReceipt(chain, holder.keyPair.privateKey, {
    event: 'credential_received', counterparty: 'issuer', credentialId: 'CID-1', fields: ['name', 'roll_number'], outcome: 'stored',
  });
  chain = await appendReceipt(chain, holder.keyPair.privateKey, {
    event: 'credential_shared', counterparty: 'library.college.edu', credentialId: 'CID-1', fields: ['roll_number', 'name'], outcome: 'accepted', payload: 'a~b~c',
  });
  chain = await appendReceipt(chain, holder.keyPair.privateKey, {
    event: 'share_rejected', counterparty: 'gate.college.edu', credentialId: 'CID-1', fields: [], outcome: 'declined by holder',
  });
  return { holder, chain };
};

describe('receipt chain', () => {
  it('verifies an untouched chain and stores field names sorted', async () => {
    const { holder, chain } = await build();
    expect(chain.map((r) => r.seq)).toEqual([1, 2, 3]);
    expect(chain[1].fields).toEqual(['name', 'roll_number']);
    expect(chain[1].payloadDigest).toMatch(/^[0-9a-f]{64}$/);
    expect(await verifyChain(chain, holder.jwk)).toEqual({ ok: true });
  });

  it('verifies an empty chain', async () => {
    const holder = await generateHolderKeyPair();
    expect(await verifyChain([], holder.jwk)).toEqual({ ok: true });
  });

  it('detects an edited entry', async () => {
    const { holder, chain } = await build();
    const bad = chain.map((r) => ({ ...r }));
    bad[1].counterparty = 'someone-else.example';
    const res = await verifyChain(bad, holder.jwk);
    expect(res.ok).toBe(false);
    expect(res.brokenAt).toBe(2);
  });

  it('detects a deleted entry', async () => {
    const { holder, chain } = await build();
    const res = await verifyChain([chain[0], chain[2]], holder.jwk);
    expect(res.ok).toBe(false);
  });

  it('detects reordered entries', async () => {
    const { holder, chain } = await build();
    const res = await verifyChain([chain[1], chain[0], chain[2]], holder.jwk);
    expect(res.ok).toBe(false);
  });

  it('detects a rewritten entry that was re-hashed but not re-signed', async () => {
    const { holder, chain } = await build();
    const { sha256Hex, canonicalJson } = await import('../src/services/receipts');
    const forged = chain.map((r) => ({ ...r }));
    forged[2].outcome = 'accepted';
    const { hash: _h, signature, ...body } = forged[2];
    forged[2].hash = await sha256Hex(canonicalJson(body));
    forged[2].signature = signature;
    const res = await verifyChain(forged, holder.jwk);
    expect(res.ok).toBe(false);
    expect(res.reason).toContain('signature');
  });

  it('rejects a chain checked against a different holder key', async () => {
    const { chain } = await build();
    const other = await generateHolderKeyPair();
    expect((await verifyChain(chain, other.jwk)).ok).toBe(false);
  });

  it('the holder private key cannot be exported', async () => {
    const holder = await generateHolderKeyPair();
    await expect(crypto.subtle.exportKey('jwk', holder.keyPair.privateKey)).rejects.toBeTruthy();
    expect(holder.keyPair.publicKey.extractable).toBe(true);
  });
});
