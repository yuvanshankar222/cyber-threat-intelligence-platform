import React, { useState } from 'react';
import { X, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../api';
import type { UserPublic } from '../types';

interface SecuritySettingsModalProps {
  user: UserPublic;
  onClose: () => void;
  onUserUpdated: (user: UserPublic) => void;
}

export function SecuritySettingsModal({ user, onClose, onUserUpdated }: SecuritySettingsModalProps) {
  const [setupData, setSetupData] = useState<{ secret: string; qrDataUrl: string } | null>(null);
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const startSetup = async () => {
    setBusy(true);
    setError(null);
    setSuccess(null);
    try {
      const res = await api.setup2fa();
      setSetupData({ secret: res.secret, qrDataUrl: res.qrDataUrl });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to initialize 2FA setup.');
    } finally {
      setBusy(false);
    }
  };

  const confirmEnable = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await api.enable2fa(code.trim());
      onUserUpdated(res.user);
      setSetupData(null);
      setCode('');
      setSuccess('Two-factor authentication is now enabled for your account.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Verification failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleDisable = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.disable2fa();
      onUserUpdated(res.user);
      setSuccess('Two-factor authentication has been disabled.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not disable 2FA.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="security-modal-title"
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-md p-6">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-[#0F4C81]" aria-hidden="true" />
            <h2 id="security-modal-title" className="text-lg font-semibold text-slate-900">
              Two-factor authentication (TOTP)
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close security settings"
            className="p-1 text-slate-500 hover:text-slate-900 cursor-pointer"
          >
            <X className="w-5 h-5" aria-hidden="true" />
          </button>
        </div>

        <p className="mt-2 text-xs text-slate-600">
          Account: <span className="font-mono">{user.email}</span> · Status:{' '}
          <strong className={user.totpEnabled ? 'text-emerald-700' : 'text-slate-700'}>
            {user.totpEnabled ? 'Enabled' : 'Not enabled'}
          </strong>
        </p>

        {error && (
          <p role="alert" className="mt-4 text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
            {error}
          </p>
        )}
        {success && (
          <p className="mt-4 text-xs text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-lg px-3 py-2">
            {success}
          </p>
        )}

        {user.totpEnabled ? (
          <div className="mt-6 space-y-4">
            <p className="text-sm text-slate-700">
              Your sign-in is protected by a time-based one-time password authenticator app.
            </p>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleDisable()}
              className="px-4 py-2 text-xs font-medium text-red-700 border border-red-300 rounded-lg hover:bg-red-50 cursor-pointer"
            >
              {busy ? 'Updating...' : 'Disable 2FA'}
            </button>
          </div>
        ) : setupData ? (
          <form onSubmit={confirmEnable} className="mt-5 space-y-4">
            <div className="flex flex-col items-center p-4 bg-slate-50 border border-slate-200 rounded-lg">
              <img
                src={setupData.qrDataUrl}
                alt="TOTP authenticator setup QR code"
                className="w-44 h-44 rounded bg-white p-1"
              />
              <p className="mt-3 text-[11px] text-slate-500">Manual entry key:</p>
              <code className="text-xs font-mono font-semibold text-slate-800 select-all break-all text-center">
                {setupData.secret}
              </code>
            </div>

            <div>
              <label htmlFor="enroll-totp-code" className="block text-xs font-medium text-slate-700 mb-1">
                Enter 6-digit code from app to confirm
              </label>
              <input
                id="enroll-totp-code"
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
                placeholder="123456"
                className="w-full px-3 py-2 font-mono text-base tracking-widest border border-slate-300 rounded-lg"
              />
            </div>

            <button
              type="submit"
              disabled={busy || code.length !== 6}
              className="w-full py-2 px-4 text-sm font-medium text-white bg-[#0F4C81] hover:bg-[#0D3E69] disabled:opacity-60 rounded-lg cursor-pointer"
            >
              {busy ? 'Verifying...' : 'Confirm & enable 2FA'}
            </button>
          </form>
        ) : (
          <div className="mt-6 space-y-4">
            <p className="text-sm text-slate-700">
              Scan a QR code with Google Authenticator, Authy, or 1Password to require a 6-digit code on every sign-in.
            </p>
            <button
              type="button"
              disabled={busy}
              onClick={() => void startSetup()}
              className="px-4 py-2 text-sm font-medium text-white bg-[#0F4C81] hover:bg-[#0D3E69] disabled:opacity-60 rounded-lg cursor-pointer"
            >
              {busy ? 'Generating QR...' : 'Set up authenticator app'}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
