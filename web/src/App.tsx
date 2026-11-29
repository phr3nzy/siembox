import React, { useCallback, useEffect, useMemo, useState } from 'react';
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
  IconMetrics,
  IconOnboarding,
  IconOverview,
  IconSearch,
  IconSiem,
  IconTraces,
} from './components/Icons';
import { CommandPalette } from './components/CommandPalette';
import { AuthModal } from './components/AuthModal';
import { OverviewView } from './views/OverviewView';
import { ExplorerView } from './views/ExplorerView';
import { TracesView } from './views/TracesView';
import { MetricsView } from './views/MetricsView';
import { SiemView } from './views/SiemView';
import { OnboardingView } from './views/OnboardingView';
import './styles/console.css';

export function App() {
  const api = useMemo(() => new SiemboxApiClient(), []);

  const [booting, setBooting] = useState(true);
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [principal, setPrincipal] = useState<Principal | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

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
      // Allow graceful offline/demo fallback
      api.configureDemo(true);
      setAuthStatus({ demo_enabled: true, single_org: true, principal: null });
    } finally {
      setBooting(false);
    }
  }, [api]);

  useEffect(() => {
    void bootstrapAuth();
  }, [bootstrapAuth]);

  // Global Cmd+K / Ctrl+K shortcut
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const handleLogin = async (req: LoginRequest) => {
    const res = await api.login(req);
    setPrincipal(res.principal);
    setAuthModalOpen(false);
  };

  const handleLogout = async () => {
    await api.logout();
    await bootstrapAuth();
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

  const isDemoMode = Boolean(
    principal?.is_demo ||
      principal?.scope === 'readonly_demo' ||
      (!principal && authStatus?.demo_enabled)
  );
  const authRequiredGate = Boolean(!booting && !principal && !authStatus?.demo_enabled);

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
    { id: 'onboarding', label: 'Onboarding', shortcut: '6', icon: <IconOnboarding /> },
  ];

  return (
    <div className="sbx-shell">
      {/* Left Navigation Rail */}
      <aside className="sbx-rail" aria-label="Primary Navigation">
        <div className="sbx-brand">
          <div className="sbx-brand-logo">
            <span className="sbx-brand-mark">SB</span>
            <span>Siembox</span>
          </div>
          <span className="sbx-version-tag">v1.0</span>
        </div>

        <nav className="sbx-nav">
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`sbx-nav-btn ${activeView === item.id ? 'active' : ''}`}
              onClick={() => setActiveView(item.id)}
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
          <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
            <span className="sbx-dot-live" />
            <span className="mono">WAL + HotRing Ready</span>
          </div>
          <div className="mono" style={{ fontSize: 10.5 }}>
            Single-binary Go O11y + SIEM
          </div>
        </div>
      </aside>

      {/* Main Console Viewport */}
      <div className="sbx-main">
        <header className="sbx-topbar">
          <div className="sbx-topbar-left">
            <span className="sbx-tenant-pill">
              tenant: <strong>{principal?.tenant_id ?? 'demo'}</strong>
            </span>
            {isDemoMode && (
              <span className="sbx-demo-banner">
                READ-ONLY DEMO WORKSPACE
              </span>
            )}
          </div>

          <div className="sbx-topbar-right">
            <button
              type="button"
              className="sbx-btn"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open Command Palette"
            >
              <IconSearch size={13} /> Command Palette <span className="sbx-kbd">Ctrl+K</span>
            </button>

            {isDemoMode || !principal ? (
              <button
                type="button"
                className="sbx-btn sbx-btn-primary"
                onClick={() => setAuthModalOpen(true)}
              >
                <IconLock size={13} /> Sign In
              </button>
            ) : (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                  {principal.email ?? principal.scope}
                </span>
                <button type="button" className="sbx-btn sbx-btn-xs" onClick={() => void handleLogout()}>
                  Sign Out
                </button>
              </div>
            )}
          </div>
        </header>

        <main className="sbx-content">
          {booting ? (
            <div style={{ padding: 36, textAlign: 'center', color: 'var(--text-muted)' }}>
              Initializing Siembox Operator Console...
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
    </div>
  );
}

export default App;
