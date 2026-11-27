import React, { useState, useEffect } from 'react';
import { Users, UserPlus, Shield, UserCheck, AlertCircle, CheckCircle } from 'lucide-react';
import { fetchAdminUsers, createAdminUser, updateUserRole, assignCaseInvestigator } from '../services/api';

export default function AdminWorkspace({ cases, onCaseUpdated }) {
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [statusMsg, setStatusMsg] = useState(null);
  const [errorMsg, setErrorMsg] = useState(null);

  // New user form state
  const [newUsername, setNewUsername] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState('INVESTIGATOR');
  const [isSubmitting, setIsSubmitting] = useState(false);

  // Case assignment state
  const [selectedCaseId, setSelectedCaseId] = useState(cases[0]?.id || '');
  const [targetUserId, setTargetUserId] = useState('');

  useEffect(() => {
    loadUsers();
  }, []);

  const loadUsers = async () => {
    try {
      setLoading(true);
      const data = await fetchAdminUsers();
      setUsers(data);
      if (data.length > 0 && !targetUserId) {
        setTargetUserId(data[0].id);
      }
    } catch (err) {
      setErrorMsg(err.message || 'Failed to load user list');
    } finally {
      setLoading(false);
    }
  };

  const handleCreateUser = async (e) => {
    e.preventDefault();
    setIsSubmitting(true);
    setStatusMsg(null);
    setErrorMsg(null);

    try {
      await createAdminUser({
        username: newUsername,
        email: newEmail,
        password: newPassword,
        role: newRole,
      });
      setStatusMsg(`User '${newUsername}' provisioned successfully with role ${newRole}.`);
      setNewUsername('');
      setNewEmail('');
      setNewPassword('');
      await loadUsers();
    } catch (err) {
      setErrorMsg(err.message || 'Failed to create user');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleRoleChange = async (userId, role) => {
    try {
      await updateUserRole(userId, role);
      setStatusMsg(`User role updated to ${role}.`);
      await loadUsers();
    } catch (err) {
      setErrorMsg(err.message || 'Role update failed');
    }
  };

  const handleAssignCase = async (e) => {
    e.preventDefault();
    if (!selectedCaseId || !targetUserId) return;
    try {
      const updated = await assignCaseInvestigator(selectedCaseId, targetUserId);
      setStatusMsg(`Case ${updated.case_number} successfully assigned.`);
      if (onCaseUpdated) onCaseUpdated(updated);
    } catch (err) {
      setErrorMsg(err.message || 'Case assignment failed');
    }
  };

  return (
    <div className="space-y-6">
      {/* Title */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex items-center justify-between shadow-sm">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-lg bg-cyan-950/80 border border-cyan-800 text-cyan-400">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-white tracking-wide">
              ForensiQ Administration &amp; Identity Management
            </h2>
            <p className="text-xs text-slate-400 font-mono">
              Role-Based Access Control • Investigator Case Assignment • Account Supervision
            </p>
          </div>
        </div>
      </div>

      {statusMsg && (
        <div className="p-3 bg-emerald-950/60 border border-emerald-500/40 rounded-lg flex items-center gap-2 text-emerald-300 text-xs">
          <CheckCircle className="w-4 h-4 shrink-0 text-emerald-400" />
          <span>{statusMsg}</span>
        </div>
      )}

      {errorMsg && (
        <div className="p-3 bg-red-950/60 border border-red-500/40 rounded-lg flex items-center gap-2 text-red-300 text-xs">
          <AlertCircle className="w-4 h-4 shrink-0 text-red-400" />
          <span>{errorMsg}</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left: User Roster & Role Update */}
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              <Users className="w-4 h-4 text-cyan-400" />
              <span>Agency Investigator Roster</span>
            </h3>
            <span className="text-xs font-mono text-slate-400">{users.length} Active Accounts</span>
          </div>

          {loading ? (
            <div className="py-8 text-center text-slate-500 font-mono text-xs">Loading user roster...</div>
          ) : (
            <div className="divide-y divide-slate-800/60 overflow-x-auto">
              {users.map((u) => (
                <div key={u.id} className="py-3 flex items-center justify-between gap-4 text-xs">
                  <div className="min-w-0">
                    <div className="font-semibold text-slate-200 flex items-center gap-2">
                      <span>{u.username}</span>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono border ${
                        u.role === 'ADMIN'
                          ? 'bg-purple-950/60 text-purple-300 border-purple-800'
                          : u.role === 'REVIEWER'
                          ? 'bg-amber-950/60 text-amber-300 border-amber-800'
                          : 'bg-cyan-950/60 text-cyan-300 border-cyan-800'
                      }`}>
                        {u.role}
                      </span>
                    </div>
                    <p className="text-slate-500 text-[11px] truncate font-mono">{u.email}</p>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <select
                      value={u.role}
                      onChange={(e) => handleRoleChange(u.id, e.target.value)}
                      className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-slate-300 text-xs focus:border-cyan-500"
                    >
                      <option value="INVESTIGATOR">INVESTIGATOR</option>
                      <option value="REVIEWER">REVIEWER</option>
                      <option value="ADMIN">ADMIN</option>
                    </select>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Right: Provision Account & Assign Case */}
        <div className="space-y-6">
          {/* Form 1: Provision Account */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <h3 className="text-sm font-bold text-white flex items-center gap-2 pb-2 border-b border-slate-800">
              <UserPlus className="w-4 h-4 text-cyan-400" />
              <span>Provision User Account</span>
            </h3>

            <form onSubmit={handleCreateUser} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Username</label>
                <input
                  type="text"
                  required
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  placeholder="analyst_smith"
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-slate-200"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Email</label>
                <input
                  type="email"
                  required
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  placeholder="smith@agency.gov"
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-slate-200"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Password</label>
                <input
                  type="password"
                  required
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="Min 8 chars, 1 digit, 1 upper"
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-slate-200"
                />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Assigned Role</label>
                <select
                  value={newRole}
                  onChange={(e) => setNewRole(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-slate-200"
                >
                  <option value="INVESTIGATOR">Investigator (Case Operations)</option>
                  <option value="REVIEWER">Reviewer (Lead & Audit Examiner)</option>
                  <option value="ADMIN">Administrator (System Supervision)</option>
                </select>
              </div>

              <button
                type="submit"
                disabled={isSubmitting}
                className="w-full py-2 bg-cyan-600 hover:bg-cyan-500 text-white rounded font-medium transition disabled:opacity-50"
              >
                {isSubmitting ? 'Provisioning...' : 'Provision Account'}
              </button>
            </form>
          </div>

          {/* Form 2: Assign Case to Investigator */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <h3 className="text-sm font-bold text-white flex items-center gap-2 pb-2 border-b border-slate-800">
              <UserCheck className="w-4 h-4 text-cyan-400" />
              <span>Assign Case Ownership</span>
            </h3>

            <form onSubmit={handleAssignCase} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1">Select Case</label>
                <select
                  value={selectedCaseId}
                  onChange={(e) => setSelectedCaseId(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-slate-200"
                >
                  {cases.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.case_number} - {c.title.substring(0, 30)}...
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Assign to Investigator</label>
                <select
                  value={targetUserId}
                  onChange={(e) => setTargetUserId(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-1.5 text-slate-200"
                >
                  {users.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.username} ({u.role})
                    </option>
                  ))}
                </select>
              </div>

              <button
                type="submit"
                className="w-full py-2 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 rounded font-medium transition"
              >
                Assign Case
              </button>
            </form>
          </div>
        </div>
      </div>
    </div>
  );
}
