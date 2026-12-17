/**
 * Appends a signed receipt to the wallet's receipt chain.
 * Calls are queued so two events close together cannot fork the chain.
 */

import { appendReceipt, type NewReceipt } from './receipts';
import { getOrCreateHolderKey, getReceiptChain, saveReceiptChain } from './storage';

let queue: Promise<unknown> = Promise.resolve();

export const recordReceipt = (entry: NewReceipt): Promise<void> => {
  const run = async () => {
    try {
      const holder = await getOrCreateHolderKey();
      const chain = await getReceiptChain();
      await saveReceiptChain(await appendReceipt(chain, holder.keyPair.privateKey, entry));
    } catch (err) {
      // A receipt failure must never block the action it describes
      console.warn('Could not record receipt:', err);
    }
  };
  queue = queue.then(run, run);
  return queue as Promise<void>;
};
