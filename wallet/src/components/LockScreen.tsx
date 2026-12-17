import React, { useState } from 'react';
import { Lock, ShieldCheck } from 'lucide-react';
import { Card, CardContent } from './ui/card';
import { Button } from './ui/button';
import { Input } from './ui/input';
import { Label } from './ui/label';
import { isValidPin, pinVault } from '../services/pinVault';
import { migrateLegacyRecords, resetWallet } from '../services/storage';

interface LockScreenProps {
  mode: 'setup' | 'unlock';
  onUnlocked: () => void;
  onErased: () => void;
}

export const LockScreen: React.FC<LockScreenProps> = ({ mode, onUnlocked, onErased }) => {
  const [pin, setPin] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirmErase, setConfirmErase] = useState(false);

  const digits = (v: string) => v.replace(/\D/g, '').slice(0, 6);

  const erase = async () => {
    setBusy(true);
    try {
      await resetWallet();
      setConfirmErase(false);
      setError(null);
      onErased();
    } finally {
      setBusy(false);
    }
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!isValidPin(pin)) {
      setError('PIN must be exactly 6 digits.');
      return;
    }
    if (mode === 'setup' && pin !== confirm) {
      setError('The two PINs do not match.');
      return;
    }
    setBusy(true);
    try {
      if (mode === 'setup') await pinVault.setUp(pin);
      else await pinVault.unlock(pin);
      await migrateLegacyRecords();
      setPin('');
      setConfirm('');
      onUnlocked();
    } catch (err: any) {
      setError(err.message || 'Could not unlock the wallet.');
      setPin('');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 flex items-center justify-center px-4 font-sans">
      <Card className="w-full max-w-sm bg-white border-slate-200 shadow-sm rounded-xl">
        <CardContent className="p-6 space-y-5">
          <div className="flex items-center gap-3">
            <div className="size-10 rounded-xl bg-blue-50 text-blue-600 flex items-center justify-center shrink-0">
              {mode === 'setup' ? <ShieldCheck className="size-5" /> : <Lock className="size-5" />}
            </div>
            <div>
              <h1 className="font-bold text-sm text-slate-900">
                {mode === 'setup' ? 'Create a wallet PIN' : 'Unlock your wallet'}
              </h1>
              <p className="text-xs text-slate-500 mt-0.5">
                {mode === 'setup'
                  ? 'Your credentials are encrypted on this device with this 6-digit PIN.'
                  : 'Enter your 6-digit PIN to open your credentials.'}
              </p>
            </div>
          </div>

          <form onSubmit={submit} className="space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="wallet-pin" className="text-xs font-semibold text-slate-700">
                PIN
              </Label>
              <Input
                id="wallet-pin"
                type="password"
                inputMode="numeric"
                autoComplete="off"
                autoFocus
                value={pin}
                onChange={(e) => setPin(digits(e.target.value))}
                placeholder="6 digits"
                className="text-center tracking-[0.5em] font-mono"
              />
            </div>

            {mode === 'setup' && (
              <div className="space-y-1.5">
                <Label htmlFor="wallet-pin-confirm" className="text-xs font-semibold text-slate-700">
                  Confirm PIN
                </Label>
                <Input
                  id="wallet-pin-confirm"
                  type="password"
                  inputMode="numeric"
                  autoComplete="off"
                  value={confirm}
                  onChange={(e) => setConfirm(digits(e.target.value))}
                  placeholder="6 digits"
                  className="text-center tracking-[0.5em] font-mono"
                />
              </div>
            )}

            {error && <p className="text-xs text-red-600">{error}</p>}

            <Button type="submit" disabled={busy} className="w-full bg-blue-600 hover:bg-blue-700 text-white text-xs font-bold">
              {busy ? 'Working...' : mode === 'setup' ? 'Create PIN' : 'Unlock'}
            </Button>
          </form>

          {mode === 'setup' ? (
            <p className="text-[11px] text-slate-500 leading-relaxed">
              A forgotten PIN cannot be recovered. If that happens, you can erase the wallet from the unlock screen and
              claim your credentials again.
            </p>
          ) : confirmErase ? (
            <div className="space-y-2 rounded-lg border border-red-200 bg-red-50 p-3">
              <p className="text-[11px] text-red-800 leading-relaxed">
                This permanently deletes every credential, key and document stored on this device.
              </p>
              <div className="flex gap-2">
                <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => setConfirmErase(false)}>
                  Cancel
                </Button>
                <Button type="button" size="sm" disabled={busy} onClick={erase} className="bg-red-600 hover:bg-red-700 text-white">
                  Erase wallet
                </Button>
              </div>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setConfirmErase(true)}
              className="text-[11px] text-slate-500 underline underline-offset-2 hover:text-slate-700"
            >
              Forgot your PIN? Erase this wallet
            </button>
          )}
        </CardContent>
      </Card>
    </div>
  );
};
