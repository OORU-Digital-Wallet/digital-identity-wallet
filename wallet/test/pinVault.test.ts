import { describe, expect, it } from 'vitest';
import { createPinVault, type KeyValueStore } from '../src/services/pinVault';

const memStore = (): KeyValueStore => {
  const m = new Map<string, unknown>();
  return {
    async get<T>(k: string) {
      return m.get(k) as T | undefined;
    },
    async set(k, v) {
      m.set(k, v);
    },
    async clear() {
      m.clear();
    },
  };
};

describe('pin vault', () => {
  it('sets up, locks and unlocks with the right PIN', async () => {
    const v = createPinVault(memStore());
    expect(await v.isSetUp()).toBe(false);
    await v.setUp('123456');
    expect(await v.isSetUp()).toBe(true);
    expect(v.isUnlocked()).toBe(true);
    v.lock();
    expect(v.isUnlocked()).toBe(false);
    await v.unlock('123456');
    expect(v.isUnlocked()).toBe(true);
  });

  it('rejects PINs that are not 6 digits', async () => {
    const v = createPinVault(memStore());
    await expect(v.setUp('1234')).rejects.toThrow('6 digits');
    await expect(v.setUp('12ab56')).rejects.toThrow('6 digits');
  });

  it('refuses a wrong PIN and locks out after five tries', async () => {
    const v = createPinVault(memStore());
    await v.setUp('123456');
    v.lock();
    for (let i = 0; i < 4; i++) await expect(v.unlock('000000')).rejects.toThrow('Wrong PIN');
    await expect(v.unlock('000000')).rejects.toThrow('locked for 30s');
    await expect(v.unlock('123456')).rejects.toThrow('Try again in');
    expect(v.isUnlocked()).toBe(false);
  });

  it('encrypts records and cannot read them while locked', async () => {
    const v = createPinVault(memStore());
    await v.setUp('123456');
    const env = await v.encryptJson({ name: 'Priya Sharma', roll: 'CS-1' });
    expect(JSON.stringify(env)).not.toContain('Priya');
    expect(await v.decryptJson(env)).toEqual({ name: 'Priya Sharma', roll: 'CS-1' });
    v.lock();
    await expect(v.decryptJson(env)).rejects.toThrow('locked');
    await expect(v.encryptJson({})).rejects.toThrow('locked');
    await v.unlock('123456');
    expect(await v.decryptJson(env)).toEqual({ name: 'Priya Sharma', roll: 'CS-1' });
  });

  it('changes the PIN without re-encrypting existing records', async () => {
    const v = createPinVault(memStore());
    await v.setUp('123456');
    const env = await v.encryptJson({ a: 1 });
    await v.changePin('123456', '654321');
    v.lock();
    await expect(v.unlock('123456')).rejects.toThrow('Wrong PIN');
    await v.unlock('654321');
    expect(await v.decryptJson(env)).toEqual({ a: 1 });
  });

  it('detects tampered ciphertext', async () => {
    const v = createPinVault(memStore());
    await v.setUp('123456');
    const env = await v.encryptJson({ a: 1 });
    const bad = { ...env, ct: env.ct.slice(0, -2) + (env.ct.endsWith('AA') ? 'BB' : 'AA') };
    await expect(v.decryptJson(bad)).rejects.toBeTruthy();
  });

  it('a stolen copy of the stored data is useless without the device key', async () => {
    const store = memStore();
    const v = createPinVault(store);
    await v.setUp('123456');
    const meta = await store.get<any>('meta');
    const other = memStore(); // attacker copies only the database record, not the device key
    await other.set('meta', meta);
    const stolen = createPinVault(other);
    await expect(stolen.unlock('123456')).rejects.toThrow();
  });

  it('wipe resets the vault', async () => {
    const v = createPinVault(memStore());
    await v.setUp('123456');
    await v.wipe();
    expect(await v.isSetUp()).toBe(false);
    expect(v.isUnlocked()).toBe(false);
  });
});
