import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { SiemboxApiClient } from './api/client';
import type {
  AuthStatusResponse,
  ConsoleViewId,
  LoginRequest,
  Principal,
  SiemTabId,
} from './types';
import {
  IconExplorer,
  IconLock,
  IconMenu,
  IconMetrics,
  IconOnboarding,
  IconOverview,
  IconScans,
  IconSearch,
  IconSiem,
  IconTraces,
} from './components/Icons';
import { CommandPalette } from './components/CommandPalette';
import { AuthModal } from './components/AuthModal';
import { Drawer } from './components/Dialog';
import { Tooltip } from './components/Tooltip';
import { ToastHost, toast } from './components/ToastHost';
import { OverviewView } from './views/OverviewView';
import { ExplorerView } from './views/ExplorerView';
import { TracesView } from './views/TracesView';
import { MetricsView } from './views/MetricsView';
import { SiemView } from './views/SiemView';
import { ScansView } from './views/ScansView';
import { OnboardingView } from './views/OnboardingView';
import './styles/console.css';

export function App() {
  const api = useMemo(() => new SiemboxApiClient(), []);

  const [booting, setBooting] = useState(true);
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [principal, setPrincipal] = useState<Principal | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [chordArmed, setChordArmed] = useState(false);
  const chordTimerRef = useRef<number | null>(null);

  // Navigation & cross-view deep-link state
  const [activeView, setActiveView] = useState<ConsoleViewId>('overview');
  const [explorerQuery, setExplorerQuery] = useState<string | undefined>(undefined);
  const [traceServiceFilter, setTraceServiceFilter] = useState<string | undefined>(undefined);
  const [focusedTraceId, setFocusedTraceId] = useState<string | null>(null);
  const [siemNav, setSiemNav] = useState<{
    tab: SiemTabId;
    severity?: string;
    technique?: string;
  }>({ tab: 'signals' });

  const bootstrapAuth = useCallback(async () => {
    setBooting(true);
    try {
      const status = await api.getAuthStatus();
      api.configureDemo(status.demo_enabled, status.demo_api_key);
      setAuthStatus(status);
      setPrincipal(status.principal);
      if (!status.principal && !status.demo_enabled) {
        setAuthModalOpen(true);
      }
    } catch {
      api.configureDemo(true);
      setAuthStatus({ demo_enabled: true, single_org: true, principal: null });
    } finally {
      setBooting(false);
    }
  }, [api]);

  useEffect(() => {
    void bootstrapAuth();
  }, [bootstrapAuth]);

  const isDemoMode = Boolean(
    principal?.is_demo ||
      principal?.scope === 'readonly_demo' ||
      (!principal && authStatus?.demo_enabled)
  );
  const authRequiredGate = Boolean(!booting && !principal && !authStatus?.demo_enabled);

  // Real Linear/Raycast keyboard router: Ctrl/Cmd+K, 1–6 views, G+O/E/T/M/S/K chords, / search, Escape
  useEffect(() => {
    const clearChord = () => {
      setChordArmed(false);
      if (chordTimerRef.current !== null) {
        window.clearTimeout(chordTimerRef.current);
        chordTimerRef.current = null;
      }
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        clearChord();
        setPaletteOpen((prev) => !prev);
        return;
      }

      if (e.key === 'Escape') {
        clearChord();
        if (paletteOpen) {
          e.preventDefault();
          setPaletteOpen(false);
          return;
        }
        if (authModalOpen && !authRequiredGate) {
          e.preventDefault();
          setAuthModalOpen(false);
          return;
        }
      }

      if (paletteOpen || authModalOpen || authRequiredGate || mobileNavOpen) return;

      const target = e.target;
      if (
        target instanceof HTMLElement &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable ||
          target.getAttribute('role') === 'combobox' ||
          Boolean(target.closest('[role="listbox"]')))
      ) {
        if (e.key === 'Escape' && target.getAttribute('role') !== 'combobox') target.blur();
        return;
      }

      if (e.metaKey || e.ctrlKey || e.altKey) return;

      const key = e.key.toLowerCase();
      if (chordArmed) {
        const chordMap: Record<string, ConsoleViewId> = {
          o: 'overview',
          e: 'explorer',
          t: 'traces',
          m: 'metrics',
          s: 'siem',
          c: 'scans',
          k: 'onboarding',
        };
        clearChord();
        const nextView = chordMap[key];
        if (nextView) {
          e.preventDefault();
          setActiveView(nextView);
        }
        return;
      }

      if (key === 'g') {
        setChordArmed(true);
        chordTimerRef.current = window.setTimeout(clearChord, 650);
        return;
      }

      const directView: Record<string, ConsoleViewId> = {
        '1': 'overview',
        '2': 'explorer',
        '3': 'traces',
        '4': 'metrics',
        '5': 'siem',
        '6': 'scans',
        '7': 'onboarding',
      };
      if (directView[key]) {
        e.preventDefault();
        setActiveView(directView[key]);
        return;
      }

      if (e.key === '/' && activeView === 'explorer') {
        const input = document.querySelector<HTMLInputElement>('input[aria-label="SiQL Query"]');
        if (input) {
          e.preventDefault();
          input.focus();
        }
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      if (chordTimerRef.current !== null) window.clearTimeout(chordTimerRef.current);
    };
  }, [paletteOpen, authModalOpen, authRequiredGate, mobileNavOpen, chordArmed, activeView]);

  const handleLogin = async (req: LoginRequest) => {
    const res = await api.login(req);
    setPrincipal(res.principal);
    setAuthModalOpen(false);
    toast.success(`Signed in to ${res.principal.tenant_id}`);
  };

  const handleLogout = async () => {
    await api.logout();
    await bootstrapAuth();
    toast.info('Signed out');
  };

  const jumpToTrace = useCallback((traceId: string) => {
    setFocusedTraceId(traceId);
    setActiveView('traces');
  }, []);

  const jumpToTracesByService = useCallback((service?: string) => {
    setFocusedTraceId(null);
    setTraceServiceFilter(service);
    setActiveView('traces');
  }, []);

  const pivotToExplorer = useCallback((query: string) => {
    setExplorerQuery(query);
    setActiveView('explorer');
  }, []);

  const jumpToSiem = useCallback(
    (opts: { tab: SiemTabId; severity?: string; technique?: string }) => {
      setSiemNav(opts);
      setActiveView('siem');
    },
    []
  );

  const navItems: Array<{
    id: ConsoleViewId;
    label: string;
    shortcut: string;
    icon: React.ReactNode;
  }> = [
    { id: 'overview', label: 'Overview', shortcut: '1', icon: <IconOverview /> },
    { id: 'explorer', label: 'Explorer', shortcut: '2', icon: <IconExplorer /> },
    { id: 'traces', label: 'Traces', shortcut: '3', icon: <IconTraces /> },
    { id: 'metrics', label: 'Metrics', shortcut: '4', icon: <IconMetrics /> },
    { id: 'siem', label: 'SIEM', shortcut: '5', icon: <IconSiem /> },
    { id: 'scans', label: 'Scans', shortcut: '6', icon: <IconScans /> },
    { id: 'onboarding', label: 'Onboarding', shortcut: '7', icon: <IconOnboarding /> },
  ];

  const renderNavBody = (onSelect?: () => void) => (
    <>
      <div className="sbx-brand">
        <div className="sbx-brand-logo">
          <span className="sbx-brand-mark">SB</span>
          <span>Siembox</span>
        </div>
        <span className="sbx-version-tag">v1.3</span>
      </div>

      <nav className="sbx-nav">
        {navItems.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`sbx-nav-btn ${activeView === item.id ? 'active' : ''}`}
            onClick={() => {
              setActiveView(item.id);
              onSelect?.();
            }}
          >
            <span className="sbx-nav-label">
              {item.icon}
              <span>{item.label}</span>
            </span>
            <span className="sbx-kbd">{item.shortcut}</span>
          </button>
        ))}
      </nav>

      <div className="sbx-rail-footer">
        <div className="sbx-shortcut-row">
          <span>Switch view</span>
          <span className="sbx-kbd">1–7</span>
        </div>
        <div className="sbx-shortcut-row">
          <span>Jump chord</span>
          <span className="sbx-kbd">G + key</span>
        </div>
        <div className="sbx-shortcut-row">
          <span>Commands</span>
          <span className="sbx-kbd">Ctrl+K</span>
        </div>
      </div>
    </>
  );

  return (
    <div className="sbx-shell">
      <aside className="sbx-rail" aria-label="Primary Navigation">
        {renderNavBody()}
      </aside>

      <Drawer
        open={mobileNavOpen}
        onClose={() => setMobileNavOpen(false)}
        ariaLabel="Navigation Drawer"
        side="left"
      >
        <div className="sbx-drawer-nav">{renderNavBody(() => setMobileNavOpen(false))}</div>
      </Drawer>

      <div className="sbx-main">
        <header className="sbx-topbar">
          <div className="sbx-topbar-left">
            <button
              type="button"
              className="sbx-btn sbx-btn-xs sbx-mobile-menu-btn"
              aria-label="Open navigation menu"
              onClick={() => setMobileNavOpen(true)}
            >
              <IconMenu size={14} />
            </button>
            <span className="sbx-tenant-pill">
              <strong>{principal?.tenant_id ?? 'demo'}</strong>
            </span>
            {isDemoMode && <span className="sbx-demo-banner">READ-ONLY DEMO</span>}
            {chordArmed && (
              <span className="sbx-chord-pill" role="status">
                G … (O / E / T / M / S / C / K)
              </span>
            )}
          </div>

          <div className="sbx-topbar-right">
            <Tooltip content="Search views, presets, and auth" shortcut="Ctrl+K" side="bottom" align="right">
              <button
                type="button"
                className="sbx-btn"
                onClick={() => setPaletteOpen(true)}
                aria-label="Open Command Palette"
              >
                <IconSearch size={13} /> Commands <span className="sbx-kbd">Ctrl+K</span>
              </button>
            </Tooltip>

            {isDemoMode || !principal ? (
              <button
                type="button"
                className="sbx-btn sbx-btn-primary"
                onClick={() => setAuthModalOpen(true)}
              >
                <IconLock size={12} /> Sign in
              </button>
            ) : (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                  {principal.email ?? principal.scope}
                </span>
                <button type="button" className="sbx-btn sbx-btn-xs" onClick={() => void handleLogout()}>
                  Sign out
                </button>
              </div>
            )}
          </div>
        </header>

        <main className="sbx-content">
          {booting ? (
            <div style={{ padding: 36, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 8, color: 'var(--text-muted)' }}>
              <span className="sbx-spinner" aria-hidden="true" />
              <span>Loading workspace…</span>
            </div>
          ) : (
            <>
              {activeView === 'overview' && (
                <OverviewView
                  api={api}
                  onJumpToSiem={jumpToSiem}
                  onJumpToTraces={jumpToTracesByService}
                  onPivotExplorer={pivotToExplorer}
                />
              )}
              {activeView === 'explorer' && (
                <ExplorerView
                  api={api}
                  initialQuery={explorerQuery}
                  onJumpToTrace={jumpToTrace}
                />
              )}
              {activeView === 'traces' && (
                <TracesView
                  api={api}
                  initialService={traceServiceFilter}
                  focusedTraceId={focusedTraceId}
                  onPivotExplorer={pivotToExplorer}
                />
              )}
              {activeView === 'metrics' && (
                <MetricsView api={api} onJumpToTrace={jumpToTrace} />
              )}
              {activeView === 'siem' && (
                <SiemView
                  api={api}
                  initialTab={siemNav.tab}
                  initialSeverity={siemNav.severity}
                  initialTechnique={siemNav.technique}
                  onJumpToTrace={jumpToTrace}
                  onPivotExplorer={pivotToExplorer}
                />
              )}
              {activeView === 'scans' && (
                <ScansView
                  api={api}
                  onPivotExplorer={pivotToExplorer}
                  onJumpToTraces={jumpToTracesByService}
                  onJumpToSiem={jumpToSiem}
                />
              )}
              {activeView === 'onboarding' && (
                <OnboardingView
                  api={api}
                  principal={principal}
                  isDemo={isDemoMode}
                  onOpenAuthModal={() => setAuthModalOpen(true)}
                />
              )}
            </>
          )}
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onNavigate={(view) => setActiveView(view)}
        onNavigateSiem={(tab) => jumpToSiem({ tab })}
        onRunSiqlPreset={(q) => pivotToExplorer(q)}
        onOpenAuthModal={() => setAuthModalOpen(true)}
      />

      <AuthModal
        open={authModalOpen || authRequiredGate}
        required={authRequiredGate}
        onClose={() => setAuthModalOpen(false)}
        onLogin={handleLogin}
      />

      <ToastHost />
    </div>
  );
}

export default App;
