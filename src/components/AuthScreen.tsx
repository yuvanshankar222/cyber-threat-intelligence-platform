import React, { useState } from 'react';
import { ShieldCheck, KeyRound, Lock } from 'lucide-react';
import { api, ApiError, setCsrfToken } from '../api';
import type { UserPublic } from '../types';

interface AuthScreenProps {
  setupRequired: boolean;
  requiresTotpPending: boolean;
  storageMode: 'mongodb' | 'in-memory-preview';
  pendingEmail?: string;
  onAuthenticated: (user: UserPublic) => void;
  onTotpRequired: (email: string) => void;
  onCancelTotp: () => void;
}

export function AuthScreen({
  setupRequired,
  requiresTotpPending,
  storageMode,
  pendingEmail,
  onAuthenticated,
  onTotpRequired,
  onCancelTotp,
}: AuthScreenProps) {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmitSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.setupAdmin({ name: name.trim(), email: email.trim(), password });
      setCsrfToken(res.csrfToken);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to create administrator account.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmitLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.login({ email: email.trim(), password });
      setCsrfToken(res.csrfToken);
      if (res.requiresTotp) {
        onTotpRequired(res.user.email);
      } else {
        onAuthenticated(res.user);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Sign-in failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSubmitTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.verify2fa(totpCode.trim());
      setCsrfToken(res.csrfToken);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Invalid verification code.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-[#F6F8FA]">
      {/* Left Institutional Brand Panel */}
      <div className="lg:w-[44%] bg-[#0F172A] text-slate-100 p-8 lg:p-14 flex flex-col justify-between">
        <div>
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-6 h-6 text-sky-400" aria-hidden="true" />
            <span className="text-xl font-semibold tracking-tight" style={{ fontFamily: 'var(--font-display)' }}>
              Sentinel Grid
            </span>
          </div>
          <h1
            className="mt-12 text-3xl lg:text-4xl font-semibold leading-tight text-white max-w-md"
            style={{ fontFamily: 'var(--font-display)' }}
          >
            Real-time threat feed aggregation and analyst triage.
          </h1>
          <p className="mt-4 text-sm leading-relaxed text-slate-300 max-w-md">
            Collect indicators from AlienVault OTX and AbuseIPDB, enrich with geolocation and WHOIS intelligence,
            classify with TF-IDF logistic regression, and respond to prioritized alerts.
          </p>
        </div>

        <div className="mt-12 pt-8 border-t border-slate-800 space-y-4 text-xs text-slate-300">
          <div className="flex items-baseline justify-between gap-4">
            <span className="font-medium text-white">Risk scoring model</span>
            <span className="font-mono text-slate-400 tabular-nums">40 / 35 / 15 / 10</span>
          </div>
          <div className="flex items-baseline justify-between gap-4">
            <span className="font-medium text-white">Access controls</span>
            <span className="text-slate-400">bcrypt · TOTP 2FA · RBAC · CSRF</span>
          </div>
          <div className="flex items-baseline justify-between gap-4">
            <span className="font-medium text-white">Database engine</span>
            <span className="text-slate-400">
              {storageMode === 'mongodb' ? 'MongoDB Atlas connected' : 'In-memory preview (Atlas URI unset)'}
            </span>
          </div>
        </div>
      </div>

      {/* Right Auth Form Panel */}
      <main className="flex-1 flex items-center justify-center p-6 sm:p-10 lg:p-16">
        <div className="w-full max-w-md bg-white border border-slate-200 rounded-xl p-8">
          {requiresTotpPending ? (
            <>
              <div className="flex items-center gap-2 text-[#0F4C81] text-sm font-medium">
                <KeyRound className="w-4 h-4" aria-hidden="true" />
                <span>Two-factor verification</span>
              </div>
              <h2 className="mt-2 text-2xl font-semibold text-slate-900">Enter authenticator code</h2>
              <p className="mt-1.5 text-sm text-slate-600">
                Enter the 6-digit TOTP code from your authenticator app for{' '}
                <span className="font-medium text-slate-900">{pendingEmail || 'your account'}</span>.
              </p>

              <form onSubmit={handleSubmitTotp} className="mt-6 space-y-4">
                <div>
                  <label htmlFor="totp-code" className="block text-sm font-medium text-slate-700 mb-1.5">
                    6-digit code
                  </label>
                  <input
                    id="totp-code"
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={6}
                    required
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ''))}
                    placeholder="000000"
                    className="w-full px-3.5 py-2.5 text-lg font-mono tracking-widest border border-slate-300 rounded-lg focus:border-[#0F4C81] focus:outline-none"
                  />
                </div>

                {error && (
                  <p role="alert" className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
                    {error}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={submitting || totpCode.length !== 6}
                  className="w-full py-2.5 px-4 bg-[#0F4C81] hover:bg-[#0D3E69] disabled:opacity-60 text-white text-sm font-medium rounded-lg transition-colors cursor-pointer"
                >
                  {submitting ? 'Verifying...' : 'Verify and continue'}
                </button>
                <button
                  type="button"
                  onClick={onCancelTotp}
                  className="w-full py-2 px-4 text-sm text-slate-600 hover:text-slate-900 cursor-pointer"
                >
                  Back to sign in
                </button>
              </form>
            </>
          ) : setupRequired ? (
            <>
              <div className="flex items-center gap-2 text-[#0F4C81] text-sm font-medium">
                <Lock className="w-4 h-4" aria-hidden="true" />
                <span>Initial setup</span>
              </div>
              <h2 className="mt-2 text-2xl font-semibold text-slate-900">Create administrator account</h2>
              <p className="mt-1.5 text-sm text-slate-600">
                No <code className="font-mono text-xs bg-slate-100 px-1 py-0.5 rounded">ADMIN_PASSWORD</code> is
                configured yet. Claim the first admin account to begin using Sentinel Grid.
              </p>

              <form onSubmit={handleSubmitSetup} className="mt-6 space-y-4">
                <div>
                  <label htmlFor="setup-name" className="block text-sm font-medium text-slate-700 mb-1.5">
                    Full name
                  </label>
                  <input
                    id="setup-name"
                    type="text"
                    required
                    minLength={2}
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Alex Morgan"
                    className="w-full px-3.5 py-2 text-sm border border-slate-300 rounded-lg focus:border-[#0F4C81] focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="setup-email" className="block text-sm font-medium text-slate-700 mb-1.5">
                    Work email
                  </label>
                  <input
                    id="setup-email"
                    type="email"
                    required
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="admin@organization.org"
                    className="w-full px-3.5 py-2 text-sm border border-slate-300 rounded-lg focus:border-[#0F4C81] focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="setup-password" className="block text-sm font-medium text-slate-700 mb-1.5">
                    Password (minimum 10 characters)
                  </label>
                  <input
                    id="setup-password"
                    type="password"
                    required
                    minLength={10}
                    autoComplete="new-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Create a strong password"
                    className="w-full px-3.5 py-2 text-sm border border-slate-300 rounded-lg focus:border-[#0F4C81] focus:outline-none"
                  />
                </div>

                {error && (
                  <p role="alert" className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
                    {error}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={submitting}
                  className="w-full py-2.5 px-4 bg-[#0F4C81] hover:bg-[#0D3E69] disabled:opacity-60 text-white text-sm font-medium rounded-lg transition-colors cursor-pointer"
                >
                  {submitting ? 'Creating account...' : 'Create admin & open dashboard'}
                </button>
              </form>
            </>
          ) : (
            <>
              <h2 className="text-2xl font-semibold text-slate-900">Sign in to Sentinel Grid</h2>
              <p className="mt-1.5 text-sm text-slate-600">
                Use your analyst credentials. Sessions use secure HTTP-only cookies with CSRF verification.
              </p>

              <form onSubmit={handleSubmitLogin} className="mt-6 space-y-4">
                <div>
                  <label htmlFor="login-email" className="block text-sm font-medium text-slate-700 mb-1.5">
                    Email address
                  </label>
                  <input
                    id="login-email"
                    type="email"
                    required
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="analyst@organization.org"
                    className="w-full px-3.5 py-2 text-sm border border-slate-300 rounded-lg focus:border-[#0F4C81] focus:outline-none"
                  />
                </div>
                <div>
                  <label htmlFor="login-password" className="block text-sm font-medium text-slate-700 mb-1.5">
                    Password
                  </label>
                  <input
                    id="login-password"
                    type="password"
                    required
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter password"
                    className="w-full px-3.5 py-2 text-sm border border-slate-300 rounded-lg focus:border-[#0F4C81] focus:outline-none"
                  />
                </div>

                {error && (
                  <p role="alert" className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
                    {error}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={submitting}
                  className="w-full py-2.5 px-4 bg-[#0F4C81] hover:bg-[#0D3E69] disabled:opacity-60 text-white text-sm font-medium rounded-lg transition-colors cursor-pointer"
                >
                  {submitting ? 'Signing in...' : 'Sign in'}
                </button>
              </form>
            </>
          )}
        </div>
      </main>
    </div>
  );
}
