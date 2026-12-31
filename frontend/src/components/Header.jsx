import React from 'react';
import {
  Shield,
  Activity,
  UserCheck,
  LogOut,
  CheckCircle2,
  Database,
  SlidersHorizontal,
  BookOpen,
  Terminal,
  ChevronRight
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { formatCaseDisplayLabel } from '../utils/investigationExplainer';

import { AVAILABILITY_LABELS } from '../utils/serverAvailability';

export default function Header({
  systemStatus,
  availabilityState = null,
  onRetryAvailability = null,
  activeCase,
  evidenceCount = 0,
  isTechnicalView = false,
  onToggleTechnicalView
}) {
  const isHealthy =
    availabilityState === 'READY' ||
    (!availabilityState && (
      systemStatus?.status === 'ready' ||
      systemStatus?.status === 'healthy' ||
      systemStatus?.status === 'ok'
    ));
  const showRetry =
    Boolean(onRetryAvailability) &&
    ['UNAVAILABLE', 'DB_UNAVAILABLE', 'RATE_LIMITED'].includes(availabilityState);
  const statusLabel = availabilityState
    ? (availabilityState === 'READY'
      ? 'READY'
      : availabilityState === 'WAKING'
        ? 'WAKING'
        : availabilityState === 'DB_UNAVAILABLE'
          ? 'DB WAIT'
          : availabilityState === 'RATE_LIMITED'
            ? 'LIMITED'
            : availabilityState === 'CHECKING'
              ? 'CHECK'
              : 'OFFLINE')
    : (isHealthy ? 'READY' : 'DEGRADED');
  const statusTitle = availabilityState
    ? `Server Status: ${AVAILABILITY_LABELS[availabilityState] || availabilityState}`
    : `System Status: ${isHealthy ? 'Operational' : 'Degraded'}`;
  const statusColor = isHealthy
    ? 'text-emerald-400'
    : (availabilityState === 'WAKING' || availabilityState === 'CHECKING' || availabilityState === 'DB_UNAVAILABLE' || availabilityState === 'RATE_LIMITED')
      ? 'text-amber-400'
      : 'text-rose-400';
  const { currentUser, logout } = useAuth();

  return (
    <header className="bg-slate-950/95 border-b border-slate-800/80 px-4 sm:px-6 py-2.5 flex items-center justify-between gap-2 lg:gap-4 sticky top-0 z-40 shadow-sm backdrop-blur-md min-w-0 w-full">
      {/* 1. LEFT: ForensiQ Shield Logo & Brand */}
      <div className="flex items-center space-x-3 shrink-0">
        <div className="bg-cyan-950/70 border border-cyan-500/30 p-1.5 rounded-lg text-cyan-400 flex items-center justify-center shrink-0">
          <Shield className="w-5 h-5 text-cyan-400" />
        </div>
        <div className="flex flex-col">
          <div className="flex items-center space-x-2">
            <span className="text-base font-extrabold tracking-wider text-slate-100 uppercase font-sans">
              ForensiQ
            </span>
            <span className="hidden xl:inline-block text-[9px] text-cyan-400 font-mono font-medium tracking-widest border border-cyan-500/25 bg-cyan-950/60 px-1.5 py-0.2 rounded">
              ENTERPRISE WORKSTATION
            </span>
          </div>
          <p className="text-[10px] text-slate-400 font-sans tracking-tight hidden xl:block">
            Digital Forensic Artifact Correlation and Investigation Platform
          </p>
        </div>
      </div>

      {/* 2. CENTER: Responsive Active Case Context Strip */}
      {activeCase ? (
        <div className="hidden md:flex flex-1 items-center gap-2 lg:gap-2.5 bg-slate-900/90 border border-slate-800/90 px-2.5 lg:px-3 py-1 rounded-lg text-xs font-mono min-w-0 max-w-[330px] lg:max-w-[440px] xl:max-w-2xl">
          {/* Active Case Display Label (Simplified vs Technical in Expert View) */}
          <div className="flex items-center space-x-1.5 min-w-0 flex-1 overflow-hidden">
            <div className="w-1.5 h-1.5 rounded-full bg-cyan-400 shrink-0 animate-pulse" />
            <span className="text-slate-400 text-[11px] shrink-0">CASE:</span>
            <span
              className="text-cyan-300 font-semibold tracking-tight text-[11px] truncate"
              title={`${formatCaseDisplayLabel(activeCase)} (${activeCase.case_number})`}
            >
              {isTechnicalView ? activeCase.case_number : formatCaseDisplayLabel(activeCase)}
            </span>
          </div>

          <span className="text-slate-700 shrink-0">|</span>

          {/* Status Badge */}
          <span className="px-1.5 py-0.2 rounded text-[9px] font-mono font-semibold bg-slate-800 text-slate-300 border border-slate-700/80 shrink-0">
            {activeCase.status || 'ACTIVE'}
          </span>

          <span className="text-slate-700 shrink-0 hidden xl:inline">|</span>

          {/* Evidence Artifact Count */}
          <div className="hidden xl:flex items-center space-x-1 text-slate-300 shrink-0 text-[11px]">
            <Database className="w-3 h-3 text-slate-400" />
            <span className="text-slate-200 font-semibold">{evidenceCount}</span>
            <span className="text-slate-400 text-[9px]">ARTIFACTS</span>
          </div>

          <span className="text-slate-700 shrink-0 hidden xl:inline">|</span>

          {/* Evidence Integrity Assurance (accurate for mixed cloud / metadata-only / restricted cases) */}
          <div
            className="hidden xl:flex items-center space-x-1 text-emerald-400 shrink-0 text-[10px]"
            title="Source SHA-256 fingerprints are recorded. Some items are metadata-only or restricted local-only and are not stored in cloud storage."
          >
            <CheckCircle2 className="w-3 h-3 text-emerald-400" />
            <span className="text-emerald-300 font-medium">HASHES RECORDED</span>
          </div>
        </div>
      ) : (
        <div className="hidden md:flex items-center space-x-2 text-xs font-mono text-slate-500 bg-slate-900/60 border border-slate-800/60 px-2.5 py-1 rounded shrink-0">
          <span className="text-[11px]">NO ACTIVE CASE</span>
        </div>
      )}

      {/* 3. RIGHT: Controls, View Mode, Health & Session */}
      <div className="flex items-center space-x-2 shrink-0">
        {/* View Mode Toggle: Simplified View (default) vs Forensic Expert View */}
        {onToggleTechnicalView && (
          <button
            onClick={onToggleTechnicalView}
            className={`flex items-center space-x-1.5 text-xs px-2.5 py-1 rounded-md border font-sans transition-colors ${
              isTechnicalView
                ? 'bg-amber-950/70 text-amber-300 border-amber-800/80 hover:bg-amber-900/60'
                : 'bg-cyan-950/60 text-cyan-300 border-cyan-800/70 hover:bg-cyan-900/50'
            }`}
            title="Switch between Simplified View (plain-English investigation explanations) and Forensic Expert View (raw hashes, metadata, provenance, and parser diagnostics)"
          >
            {isTechnicalView ? (
              <>
                <Terminal className="w-3 h-3 text-amber-400 shrink-0" />
                <span className="text-[10px] font-mono font-bold tracking-tight">EXPERT VIEW</span>
              </>
            ) : (
              <>
                <BookOpen className="w-3 h-3 text-cyan-400 shrink-0" />
                <span className="text-[10px] font-sans font-bold tracking-tight">SIMPLIFIED VIEW</span>
              </>
            )}
          </button>
        )}

        {/* System Health Status Indicator */}
        <div
          className="flex items-center space-x-1.5 bg-slate-900 border border-slate-800/90 px-2 py-1 rounded-md text-[11px] font-mono"
          title={statusTitle}
          aria-live="polite"
        >
          <Activity className={`w-3 h-3 shrink-0 ${statusColor}`} />
          <span className="text-slate-400 text-[10px]">SYS:</span>
          <span className={`font-semibold text-[10px] ${statusColor}`}>
            {statusLabel}
          </span>
          {showRetry && (
            <button
              type="button"
              onClick={onRetryAvailability}
              className="ml-1 px-1.5 py-0.2 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 text-[9px] font-mono transition-colors"
              title="Retry server availability check"
            >
              RETRY
            </button>
          )}
        </div>

        {/* User Identity & Role Pill */}
        <div className="flex items-center space-x-1.5 bg-slate-900 border border-slate-800/90 text-slate-200 px-2.5 py-1 rounded-md font-mono text-[11px] max-w-[160px] truncate">
          <UserCheck className="w-3 h-3 text-cyan-400 shrink-0" />
          <span className="font-medium text-slate-200 truncate" title={currentUser ? currentUser.username : 'OFFLINE'}>
            {currentUser ? currentUser.username : 'OFFLINE'}
          </span>
          {currentUser?.role && (
            <span className="hidden sm:inline-block text-[9px] text-cyan-300 bg-cyan-950/90 px-1 rounded border border-cyan-800/80 shrink-0">
              {currentUser.role}
            </span>
          )}
        </div>

        {/* Secure Logout / Session Exit Button */}
        {currentUser && (
          <button
            onClick={logout}
            title="Sign out of workstation session"
            className="flex items-center space-x-1 text-xs text-rose-400 hover:text-rose-300 bg-rose-950/30 hover:bg-rose-900/40 border border-rose-900/50 px-2 py-1 rounded-md transition-colors font-mono"
          >
            <LogOut className="w-3 h-3 shrink-0" />
            <span className="hidden sm:inline text-[10px] font-bold">EXIT</span>
          </button>
        )}
      </div>
    </header>
  );
}
