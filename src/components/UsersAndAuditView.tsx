import React, { useCallback, useEffect, useState } from 'react';
import { Trash2, UserPlus } from 'lucide-react';
import { api, ApiError } from '../api';
import type { AuditLogRecord, Role, UserPublic } from '../types';

interface UsersAndAuditViewProps {
  currentUserId: string;
}

export function UsersAndAuditView({ currentUserId }: UsersAndAuditViewProps) {
  const [users, setUsers] = useState<UserPublic[]>([]);
  const [logs, setLogs] = useState<AuditLogRecord[]>([]);
  const [logSearch, setLogSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<Role>('analyst');
  const [creating, setCreating] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [uRes, aRes] = await Promise.all([api.listUsers(), api.listAuditLogs(120)]);
      setUsers(uRes.users);
      setLogs(aRes.logs);
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load users and audit log.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setStatusMsg(null);
    setCreating(true);
    try {
      const res = await api.createUser({ name: name.trim(), email: email.trim(), password, role });
      setUsers((prev) => [...prev, res.user].sort((a, b) => a.email.localeCompare(b.email)));
      setName('');
      setEmail('');
      setPassword('');
      setRole('analyst');
      setStatusMsg(`Created ${res.user.role} account for ${res.user.email}.`);
      const aRes = await api.listAuditLogs(120);
      setLogs(aRes.logs);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to create user.');
    } finally {
      setCreating(false);
    }
  };

  const handleRoleChange = async (userId: string, newRole: Role) => {
    setError(null);
    try {
      const res = await api.updateUser(userId, { role: newRole });
      setUsers((prev) => prev.map((u) => (u.id === userId ? res.user : u)));
      setStatusMsg(`Updated role for ${res.user.email} to ${newRole}.`);
      const aRes = await api.listAuditLogs(120);
      setLogs(aRes.logs);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update role.');
    }
  };

  const handleDelete = async (user: UserPublic) => {
    setError(null);
    try {
      await api.deleteUser(user.id);
      setUsers((prev) => prev.filter((u) => u.id !== user.id));
      setStatusMsg(`Removed user ${user.email}.`);
      const aRes = await api.listAuditLogs(120);
      setLogs(aRes.logs);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to delete user.');
    }
  };

  const filteredLogs = logs.filter((entry) => {
    const q = logSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      entry.action.toLowerCase().includes(q) ||
      entry.actorEmail.toLowerCase().includes(q) ||
      (entry.details || '').toLowerCase().includes(q)
    );
  });

  if (loading) {
    return <div className="h-64 bg-white border border-slate-200 rounded-lg animate-pulse" />;
  }

  return (
    <div className="space-y-6">
      {error && (
        <div role="alert" className="bg-red-50 border border-red-200 rounded-lg px-4 py-3 text-sm text-red-700">
          {error}
        </div>
      )}
      {statusMsg && (
        <div className="bg-emerald-50 border border-emerald-200 rounded-lg px-4 py-3 text-sm text-emerald-800">
          {statusMsg}
        </div>
      )}

      {/* Create User Form */}
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <h2 className="text-base font-semibold text-slate-900">Add user account</h2>
        <p className="text-xs text-slate-500 mt-0.5">
          Roles enforced on the server: Admin (users, model, everything), Analyst (collect, enrich, handle alerts),
          Read-only (view and export).
        </p>

        <form onSubmit={handleCreateUser} className="mt-4 grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
          <div>
            <label htmlFor="new-user-name" className="block text-xs font-medium text-slate-700 mb-1">
              Name
            </label>
            <input
              id="new-user-name"
              type="text"
              required
              minLength={2}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Sam Patel"
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
            />
          </div>
          <div>
            <label htmlFor="new-user-email" className="block text-xs font-medium text-slate-700 mb-1">
              Email
            </label>
            <input
              id="new-user-email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="sam@org.example"
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
            />
          </div>
          <div>
            <label htmlFor="new-user-password" className="block text-xs font-medium text-slate-700 mb-1">
              Password (10+ chars)
            </label>
            <input
              id="new-user-password"
              type="password"
              required
              minLength={10}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Temporary password"
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg"
            />
          </div>
          <div>
            <label htmlFor="new-user-role" className="block text-xs font-medium text-slate-700 mb-1">
              Role
            </label>
            <select
              id="new-user-role"
              value={role}
              onChange={(e) => setRole(e.target.value as Role)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white"
            >
              <option value="analyst">Analyst</option>
              <option value="readonly">Read-only</option>
              <option value="admin">Admin</option>
            </select>
          </div>
          <button
            type="submit"
            disabled={creating}
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-sm font-medium text-white bg-[#0F4C81] hover:bg-[#0D3E69] disabled:opacity-60 rounded-lg cursor-pointer whitespace-nowrap"
          >
            <UserPlus className="w-4 h-4" aria-hidden="true" />
            {creating ? 'Adding...' : 'Add user'}
          </button>
        </form>
      </section>

      {/* Users Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-100">
          <h2 className="text-base font-semibold text-slate-900">Team accounts ({users.length})</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <th className="py-3 px-6">Name</th>
                <th className="py-3 px-4">Email</th>
                <th className="py-3 px-4">Role</th>
                <th className="py-3 px-4">2FA</th>
                <th className="py-3 px-4">Last login</th>
                <th className="py-3 px-6 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {users.map((u) => (
                <tr key={u.id} className="hover:bg-slate-50">
                  <td className="py-3 px-6 font-medium text-slate-900">
                    {u.name} {u.id === currentUserId && <span className="text-slate-400 font-normal">(you)</span>}
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-700">{u.email}</td>
                  <td className="py-3 px-4">
                    <select
                      aria-label={`Change role for ${u.email}`}
                      disabled={u.id === currentUserId}
                      value={u.role}
                      onChange={(e) => void handleRoleChange(u.id, e.target.value as Role)}
                      className="px-2 py-1 text-xs border border-slate-300 rounded bg-white disabled:opacity-60"
                    >
                      <option value="admin">admin</option>
                      <option value="analyst">analyst</option>
                      <option value="readonly">readonly</option>
                    </select>
                  </td>
                  <td className="py-3 px-4 text-slate-600">{u.totpEnabled ? 'Enabled' : 'Not enabled'}</td>
                  <td className="py-3 px-4 font-mono text-slate-500 tabular-nums">
                    {u.lastLoginAt ? new Date(u.lastLoginAt).toISOString().slice(0, 16).replace('T', ' ') : 'Never'}
                  </td>
                  <td className="py-3 px-6 text-right">
                    {u.id !== currentUserId && (
                      <button
                        type="button"
                        onClick={() => void handleDelete(u)}
                        aria-label={`Delete user ${u.email}`}
                        className="inline-flex items-center gap-1 px-2 py-1 text-xs text-red-700 hover:bg-red-50 rounded cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        Remove
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Audit Log */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-100 flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-base font-semibold text-slate-900">Audit log</h2>
          <input
            type="search"
            aria-label="Filter audit log"
            value={logSearch}
            onChange={(e) => setLogSearch(e.target.value)}
            placeholder="Filter by action, user, or details..."
            className="px-3 py-1.5 text-xs border border-slate-300 rounded-lg w-64"
          />
        </div>
        <div className="overflow-x-auto max-h-[380px]">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="sticky top-0 bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="py-2.5 px-6">Timestamp (UTC)</th>
                <th className="py-2.5 px-4">Actor</th>
                <th className="py-2.5 px-4">Action</th>
                <th className="py-2.5 px-6">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-8 px-6 text-center text-slate-500">
                    No matching audit entries.
                  </td>
                </tr>
              ) : (
                filteredLogs.map((entry) => (
                  <tr key={entry.id}>
                    <td className="py-2.5 px-6 font-mono text-slate-500 tabular-nums whitespace-nowrap">
                      {new Date(entry.timestamp).toISOString().slice(0, 19).replace('T', ' ')}
                    </td>
                    <td className="py-2.5 px-4 text-slate-700 whitespace-nowrap">
                      {entry.actorEmail} · {entry.actorRole}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-900 whitespace-nowrap">{entry.action}</td>
                    <td className="py-2.5 px-6 text-slate-600">{entry.details || '—'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
