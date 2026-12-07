import React, { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Button } from '@ui-sdk/react/button';
import { OverlayHost } from '@ui-sdk/react/overlays';
import { SiemboxApiClient } from './api/client';
import {
  mountConsoleAgent,
  recordAgentTelemetry,
  updateConsoleAgentContext,
} from './agent/consoleAgent';
import type {
  AuthStatusResponse,
  CommandFocus,
  ConsoleViewId,
  LoginRequest,
  Principal,
  ScansTabId,
  SettingsSectionId,
  SiemTabId,
} from './types';
import {
  buildConsoleUrl,
  parseConsoleUrl,
  type ConsoleRouteState,
} from './utils/router';
import { SIEMBOX_VERSION } from '@siembox/ui/dom';
import { formatPlatformShortcut } from './utils/format';
import {
  IconChevronDown,
  IconClose,
  IconCommand,
  IconExplorer,
  IconLock,
  IconMenu,
  IconMetrics,
  IconOnboarding,
  IconOverview,
  IconScans,
  IconSearch,
  IconSettings,
  IconSiem,
  IconTraces,
  SiemboxLogo,
} from '@siembox/ui/react';
import {
  ErrorBoundary,
  TimeRangePicker,
  TimeRangeProvider,
} from './components/shared';
import { CommandPalette } from './components/CommandPalette';
import { AuthModal } from './components/AuthModal';
const SettingsModal = lazy(() =>
  import('./components/SettingsModal').then((m) => ({ default: m.SettingsModal }))
);
const SetupWizardModal = lazy(() =>
  import('./components/SetupWizardModal').then((m) => ({ default: m.SetupWizardModal }))
);
import { Drawer } from '@siembox/ui/react';
import { Tooltip } from '@siembox/ui/react';
import { ToastHost, toast } from '@siembox/ui/react';
import {
  Menu,
  MenuContent,
  MenuGroup,
  MenuItem,
  MenuSeparator,
  MenuTrigger,
  Popover,
  PopoverArrow,
  PopoverClose,
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger,
  useRovingFocus,
} from '@siembox/ui/react';
import { WorkspaceSkeleton } from '@siembox/ui/react';
import type { PostureRouteSync } from './views/PostureView';
import type { ExplorerRouteSync } from './views/ExplorerView';
import type { TracesRouteSync } from './views/TracesView';
import type { SiemRouteSync } from './views/SiemView';
import type { ScansRouteSync } from './views/ScansView';

const PostureView = lazy(() =>
  import('./views/PostureView').then((m) => ({ default: m.PostureView }))
);
const OverviewView = lazy(() =>
  import('./views/OverviewView').then((m) => ({ default: m.OverviewView }))
);
const ExplorerView = lazy(() =>
  import('./views/ExplorerView').then((m) => ({ default: m.ExplorerView }))
);
const TracesView = lazy(() =>
  import('./views/TracesView').then((m) => ({ default: m.TracesView }))
);
const MetricsView = lazy(() =>
  import('./views/MetricsView').then((m) => ({ default: m.MetricsView }))
);
const SiemView = lazy(() =>
  import('./views/SiemView').then((m) => ({ default: m.SiemView }))
);
const ScansView = lazy(() =>
  import('./views/ScansView').then((m) => ({ default: m.ScansView }))
);
const OnboardingView = lazy(() =>
  import('./views/OnboardingView').then((m) => ({ default: m.OnboardingView }))
);
import './styles/console.css';

interface ConsoleNavItem {
  id: ConsoleViewId;
  label: string;
  shortcut: string;
  icon: React.ReactNode;
}

function ConsoleNavList({
  items,
  activeView,
  onSelectView,
  onAfterSelect,
  ariaLabel,
}: {
  items: ConsoleNavItem[];
  activeView: ConsoleViewId;
  onSelectView: (view: ConsoleViewId, instant?: boolean) => void;
  onAfterSelect?: () => void;
  ariaLabel: string;
}) {
  const roving = useRovingFocus({
    orientation: 'vertical',
    loop: true,
    remember: true,
    defaultStop: activeView,
  });
  const keyboardNavRef = useRef(false);

  return (
    <nav className="sbx-nav" aria-label={ariaLabel}>
      {items.map((item) => {
        const isActive = activeView === item.id;
        const itemProps = roving.getItemProps<HTMLElement>(item.id, {
          preferred: isActive,
        });
        return (
          <Button
            key={item.id}
            className={`sbx-nav-btn ${isActive ? 'active' : ''}`}
            aria-current={isActive ? 'page' : undefined}
            {...itemProps}
            onKeyDown={(e) => {
              itemProps.onKeyDown?.(e);
              if (e.key === 'Enter' || e.key === ' ') {
                keyboardNavRef.current = true;
              }
            }}
            onPointerDown={() => {
              keyboardNavRef.current = false;
            }}
            onClick={() => {
              const viaKeyboard = keyboardNavRef.current;
              keyboardNavRef.current = false;
              roving.remember(item.id);
              onSelectView(item.id, viaKeyboard);
              onAfterSelect?.();
            }}
          >
            <span className="sbx-nav-label">
              {item.icon}
              <span>{item.label}</span>
            </span>
            <kbd className="sbx-kbd">{item.shortcut}</kbd>
          </Button>
        );
      })}
    </nav>
  );
}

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

  // URL-driven stateful routing & transition trigger state
  const [route, setRoute] = useState<ConsoleRouteState>(() => {
    const parsed = parseConsoleUrl(window.location.pathname, window.location.search);
    if (window.location.pathname.toLowerCase().startsWith('/command')) {
      window.history.replaceState(null, '', buildConsoleUrl(parsed));
    }
    return parsed;
  });
  const routeRef = useRef<ConsoleRouteState>(route);
  routeRef.current = route;

  const [settingsOpen, setSettingsOpen] = useState(() =>
    Boolean(route.settingsOpen || (route.view === 'siem' && route.siemTab === 'webhooks'))
  );
  const [settingsSection, setSettingsSection] = useState<SettingsSectionId>(() =>
    route.siemTab === 'webhooks' ? 'alerts' : (route.settingsSection ?? 'alerts')
  );
  const [wizardOpen, setWizardOpen] = useState(false);
  const wizardCheckedRef = useRef<string | null>(null);
  const [stageInstant, setStageInstant] = useState(false);

  const commitRoute = useCallback(
    (
      updater: ConsoleRouteState | ((prev: ConsoleRouteState) => ConsoleRouteState),
      opts?: { replace?: boolean; instant?: boolean }
    ) => {
      if (opts?.instant !== undefined) {
        setStageInstant(opts.instant);
      }
      const prev = routeRef.current;
      const next = typeof updater === 'function' ? updater(prev) : updater;
      routeRef.current = next;
      setRoute(next);
      const targetUrl = buildConsoleUrl(next);
      const currentUrl = `${window.location.pathname}${window.location.search}`;
      if (targetUrl !== currentUrl) {
        if (opts?.replace) {
          window.history.replaceState(null, '', targetUrl);
        } else {
          window.history.pushState(null, '', targetUrl);
        }
      }
    },
    []
  );

  // Sync browser Back / Forward history navigation
  useEffect(() => {
    const onPopState = () => {
      setStageInstant(false);
      const parsed = parseConsoleUrl(window.location.pathname, window.location.search);
      if (window.location.pathname.toLowerCase().startsWith('/command')) {
        window.history.replaceState(null, '', buildConsoleUrl(parsed));
      }
      routeRef.current = parsed;
      setRoute(parsed);
      if (parsed.settingsOpen || (parsed.view === 'siem' && parsed.siemTab === 'webhooks')) {
        setSettingsOpen(true);
        setSettingsSection(
          parsed.siemTab === 'webhooks' ? 'alerts' : (parsed.settingsSection ?? 'alerts')
        );
      } else {
        setSettingsOpen(false);
      }
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const isDemoMode = Boolean(
    principal?.is_demo ||
      principal?.scope === 'readonly_demo' ||
      (!principal && authStatus?.demo_enabled)
  );
  const authRequiredGate = Boolean(!booting && !principal && !authStatus?.demo_enabled);
  const settingsActive = settingsOpen && !authRequiredGate;
  const [settingsMounted, setSettingsMounted] = useState(settingsActive);
  const [wizardMounted, setWizardMounted] = useState(wizardOpen);

  useEffect(() => {
    if (settingsActive && !settingsMounted) {
      setSettingsMounted(true);
    }
  }, [settingsActive, settingsMounted]);

  useEffect(() => {
    if (wizardOpen && !wizardMounted) {
      setWizardMounted(true);
    }
  }, [wizardOpen, wizardMounted]);

  const isDemoRef = useRef(isDemoMode);
  isDemoRef.current = isDemoMode;
  const authGateRef = useRef(authRequiredGate);
  authGateRef.current = authRequiredGate;

  useEffect(() => {
    const unmount = mountConsoleAgent({
      readOnly: () => authGateRef.current,
      isDemo: () => isDemoRef.current,
      context: {
        view: route.view,
        routePath: `${window.location.pathname}${window.location.search}`,
        isDemo: isDemoMode,
      },
    });
    return unmount;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const openModals: string[] = [];
    if (paletteOpen) openModals.push('command-palette');
    if (settingsOpen && !authRequiredGate) openModals.push('settings');
    if (wizardOpen) openModals.push('setup-wizard');
    if (authModalOpen || authRequiredGate) openModals.push('auth');
    if (mobileNavOpen) openModals.push('mobile-nav');

    updateConsoleAgentContext({
      view: route.view,
      routePath: `${window.location.pathname}${window.location.search}`,
      isDemo: isDemoMode,
      openModals,
      tenantId: principal?.tenant_id,
      role: principal?.role,
      scope: principal?.scope,
      settingsSection,
    });
  }, [
    route.view,
    isDemoMode,
    paletteOpen,
    settingsOpen,
    settingsSection,
    wizardOpen,
    authModalOpen,
    authRequiredGate,
    mobileNavOpen,
    principal,
  ]);

  const prevViewRef = useRef<ConsoleViewId | null>(null);
  useEffect(() => {
    if (prevViewRef.current !== route.view) {
      prevViewRef.current = route.view;
      recordAgentTelemetry({
        kind: 'view',
        name: route.view,
        detail: {
          routePath: `${window.location.pathname}${window.location.search}`,
          isDemo: isDemoMode,
        },
      });
    }
  }, [route.view, isDemoMode]);

  const prevModalsKeyRef = useRef('');
  useEffect(() => {
    const active: string[] = [];
    if (paletteOpen) active.push('command-palette');
    if (settingsOpen && !authRequiredGate) active.push('settings');
    if (wizardOpen) active.push('setup-wizard');
    if (authModalOpen || authRequiredGate) active.push('auth');
    if (mobileNavOpen) active.push('mobile-nav');
    const key = active.join(',');
    if (key !== prevModalsKeyRef.current) {
      prevModalsKeyRef.current = key;
      recordAgentTelemetry({
        kind: 'modal',
        name: key || 'none',
        detail: { openModals: active },
      });
    }
  }, [paletteOpen, settingsOpen, authRequiredGate, wizardOpen, authModalOpen, mobileNavOpen]);

  const openSettings = useCallback(
    (section?: SettingsSectionId) => {
      if (authRequiredGate) return;
      setWizardOpen(false);
      if (section) setSettingsSection(section);
      setSettingsOpen(true);
    },
    [authRequiredGate]
  );

  const handleSettingsSectionChange = useCallback(
    (next: SettingsSectionId) => {
      setSettingsSection(next);
      if (window.location.pathname.toLowerCase().startsWith('/settings')) {
        commitRoute(
          (prev) => ({
            ...prev,
            settingsOpen: true,
            settingsSection: next,
          }),
          { replace: true }
        );
      }
    },
    [commitRoute]
  );

  const closeSettings = useCallback(() => {
    setSettingsOpen(false);
    const path = window.location.pathname.toLowerCase();
    if (path.startsWith('/settings')) {
      commitRoute(
        (prev) => ({
          ...prev,
          settingsOpen: false,
          settingsSection: undefined,
        }),
        { replace: true }
      );
    } else if (path.startsWith('/siem/webhooks')) {
      commitRoute(
        (prev) => ({
          ...prev,
          view: 'siem',
          siemTab: 'signals',
          settingsOpen: false,
          settingsSection: undefined,
        }),
        { replace: true }
      );
    }
  }, [commitRoute]);

  const navigateView = useCallback(
    (view: ConsoleViewId, instant = false) => {
      commitRoute({ view }, { replace: false, instant });
    },
    [commitRoute]
  );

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

  // Auto-open First-Run Guided Setup Wizard once for authenticated non-demo owners/admins when onboarding_completed === false
  useEffect(() => {
    if (booting || !principal || isDemoMode) return;
    const role = (principal.role ?? '').toLowerCase();
    const isAdmin =
      role === 'owner' || role === 'admin' || (!principal.user_id && principal.scope === 'admin');
    if (!isAdmin) return;
    const key = `${principal.tenant_id}:${principal.user_id ?? principal.key_id ?? principal.scope}`;
    if (wizardCheckedRef.current === key) return;
    wizardCheckedRef.current = key;

    let cancelled = false;
    api
      .getSettings()
      .then((res) => {
        if (
          !cancelled &&
          res?.tenant_settings?.onboarding_completed === false &&
          !window.location.pathname.toLowerCase().startsWith('/settings')
        ) {
          setWizardOpen(true);
        }
      })
      .catch(() => {
        // Non-fatal: keep console interactive if settings endpoint is unavailable.
      });
    return () => {
      cancelled = true;
    };
  }, [api, booting, principal, isDemoMode]);

  // Exit native browser fullscreen when any global modal opens so browser Top Layer cannot hide dialogs.
  useEffect(() => {
    if (
      (settingsOpen || paletteOpen || wizardOpen || authModalOpen || authRequiredGate) &&
      typeof document !== 'undefined' &&
      document.fullscreenElement &&
      typeof document.exitFullscreen === 'function'
    ) {
      void document.exitFullscreen().catch(() => {});
    }
  }, [settingsOpen, paletteOpen, wizardOpen, authModalOpen, authRequiredGate]);

  // Real Linear/Raycast keyboard router: Ctrl/Cmd+K, Ctrl/Cmd+,, 1–8 views, G+P/O/E/T/M/S/C/K chords, / search, Escape
  useEffect(() => {
    const clearChord = () => {
      setChordArmed(false);
      if (chordTimerRef.current !== null) {
        window.clearTimeout(chordTimerRef.current);
        chordTimerRef.current = null;
      }
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (authRequiredGate) return;

      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        clearChord();
        closeSettings();
        setWizardOpen(false);
        setPaletteOpen((prev) => !prev);
        return;
      }

      if ((e.metaKey || e.ctrlKey) && e.key === ',') {
        e.preventDefault();
        clearChord();
        setPaletteOpen(false);
        setWizardOpen(false);
        if (settingsOpen) {
          closeSettings();
        } else {
          setSettingsOpen(true);
        }
        return;
      }

      if (e.key === 'Escape') {
        clearChord();
        if (e.defaultPrevented) return;
        if (paletteOpen) {
          e.preventDefault();
          setPaletteOpen(false);
          return;
        }
        if (wizardOpen) {
          e.preventDefault();
          setWizardOpen(false);
          return;
        }
        if (settingsOpen) {
          e.preventDefault();
          closeSettings();
          return;
        }
        if (mobileNavOpen) {
          e.preventDefault();
          setMobileNavOpen(false);
          return;
        }
        if (authModalOpen && !authRequiredGate) {
          e.preventDefault();
          setAuthModalOpen(false);
          return;
        }
      }

      if (paletteOpen || authModalOpen || authRequiredGate || mobileNavOpen || settingsOpen || wizardOpen) {
        return;
      }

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
        if (e.key === 'Escape' && target.getAttribute('aria-expanded') !== 'true') target.blur();
        return;
      }

      if (e.metaKey || e.ctrlKey || e.altKey) return;

      const key = e.key.toLowerCase();
      if (chordArmed) {
        const chordMap: Record<string, ConsoleViewId> = {
          p: 'posture',
          v: 'posture',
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
          navigateView(nextView, true);
        }
        return;
      }

      if (key === 'g') {
        setChordArmed(true);
        chordTimerRef.current = window.setTimeout(clearChord, 650);
        return;
      }

      const directView: Record<string, ConsoleViewId> = {
        '1': 'posture',
        '2': 'overview',
        '3': 'explorer',
        '4': 'traces',
        '5': 'metrics',
        '6': 'siem',
        '7': 'scans',
        '8': 'onboarding',
      };
      if (directView[key]) {
        e.preventDefault();
        navigateView(directView[key], true);
        return;
      }

      if (e.key === '/') {
        const inputs = Array.from(
          document.querySelectorAll<HTMLInputElement>('[data-view-search="true"], .sbx-siql-input')
        );
        const input = inputs.find((el) => {
          if (el.disabled) return false;
          if (typeof el.checkVisibility === 'function' && !el.checkVisibility()) return false;
          const hasLayout = document.body.offsetHeight > 0 || document.documentElement.clientHeight > 0;
          return !hasLayout || el.offsetParent !== null;
        });
        if (input) {
          e.preventDefault();
          e.stopPropagation();
          const prevVal = input.value;
          const blockSlash = (ev: Event) => {
            const ch = (ev as InputEvent).data ?? (ev as KeyboardEvent).key;
            if (ch === '/') {
              ev.preventDefault();
              ev.stopPropagation();
            }
          };
          const stripLeakedSlash = () => {
            if (input.value === `${prevVal}/`) {
              const setter = Object.getOwnPropertyDescriptor(
                HTMLInputElement.prototype,
                'value'
              )?.set;
              if (setter) {
                setter.call(input, prevVal);
                input.dispatchEvent(new Event('input', { bubbles: true }));
              }
            }
          };
          window.addEventListener('keypress', blockSlash, { capture: true });
          window.addEventListener('beforeinput', blockSlash, { capture: true });
          input.addEventListener('input', stripLeakedSlash, { capture: true, once: true });
          window.setTimeout(() => {
            window.removeEventListener('keypress', blockSlash, { capture: true });
            window.removeEventListener('beforeinput', blockSlash, { capture: true });
            input.removeEventListener('input', stripLeakedSlash, { capture: true });
          }, 200);
          window.requestAnimationFrame(() => input.focus());
        }
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      if (chordTimerRef.current !== null) window.clearTimeout(chordTimerRef.current);
    };
  }, [
    paletteOpen,
    authModalOpen,
    authRequiredGate,
    mobileNavOpen,
    settingsOpen,
    wizardOpen,
    chordArmed,
    navigateView,
    closeSettings,
  ]);

  const handleLogin = async (req: LoginRequest) => {
    const res = await api.login(req);
    wizardCheckedRef.current = null;
    setPrincipal(res.principal);
    setAuthModalOpen(false);
    toast.success(`Signed in to ${res.principal.tenant_id}`);
  };

  const handleLogout = async () => {
    await api.logout();
    wizardCheckedRef.current = null;
    setWizardOpen(false);
    setSettingsOpen(false);
    await bootstrapAuth();
    toast.info('Signed out');
  };

  // Cross-view stateful routed pivots (pushState so Back/Forward retraces steps)
  const jumpToTrace = useCallback(
    (traceId: string, spanId?: string) => {
      commitRoute(
        {
          view: 'traces',
          tracesMode: 'waterfall',
          tracesTab: 'spans',
          traceId,
          spanId,
        },
        { replace: false, instant: false }
      );
    },
    [commitRoute]
  );

  const jumpToTracesByService = useCallback(
    (service?: string, mode: 'waterfall' | 'topology' = 'waterfall') => {
      commitRoute(
        {
          view: 'traces',
          tracesMode: mode,
          traceService: service,
        },
        { replace: false, instant: false }
      );
    },
    [commitRoute]
  );

  const pivotToExplorer = useCallback(
    (query: string, instant = false) => {
      commitRoute(
        {
          view: 'explorer',
          explorerQuery: query,
          explorerTail: false,
        },
        { replace: false, instant }
      );
    },
    [commitRoute]
  );

  const jumpToSiem = useCallback(
    (
      opts: {
        tab: SiemTabId;
        severity?: string;
        status?: string;
        technique?: string;
        filter?: string;
        caseId?: string;
        ruleId?: string;
      },
      instant = false
    ) => {
      if (opts.tab === 'webhooks') {
        openSettings('alerts');
        return;
      }
      commitRoute(
        {
          view: 'siem',
          siemTab: opts.tab,
          siemSeverity: opts.severity,
          siemStatus: opts.status,
          siemTechnique: opts.technique,
          siemFilter: opts.filter,
          siemCaseId: opts.caseId,
          siemRuleId: opts.ruleId,
        },
        { replace: false, instant }
      );
    },
    [commitRoute, openSettings]
  );

  const jumpToMetrics = useCallback(
    (metricName?: string, instant = false) => {
      commitRoute(
        {
          view: 'metrics',
          metricName,
        },
        { replace: false, instant }
      );
    },
    [commitRoute]
  );

  const jumpToScans = useCallback(
    (
      opts?: {
        tab?: ScansTabId;
        severity?: string;
        category?: string;
        scanner?: string;
        runtime?: boolean;
      },
      instant = false
    ) => {
      commitRoute(
        {
          view: 'scans',
          scansTab: opts?.tab ?? 'findings',
          scansSeverity: opts?.severity,
          scansCategory: opts?.category,
          scansScanner: opts?.scanner,
          scansRuntime: opts?.runtime,
        },
        { replace: false, instant }
      );
    },
    [commitRoute]
  );

  const jumpToCommand = useCallback(
    (opts?: { asset?: string; storyId?: string; focus?: CommandFocus }, instant = false) => {
      commitRoute(
        {
          view: 'posture',
          commandAsset: opts?.asset,
          commandStoryId: opts?.storyId,
          commandFocus: opts?.focus,
        },
        { replace: false, instant }
      );
    },
    [commitRoute]
  );

  // Per-view URL state synchronizers
  const syncCommandRoute = useCallback(
    (next: PostureRouteSync) => {
      commitRoute(
        (prev) => ({
          ...prev,
          view: 'posture',
          commandAsset:
            next.asset === null
              ? undefined
              : next.asset !== undefined
              ? next.asset
              : prev.commandAsset,
          commandStoryId:
            next.storyId === null
              ? undefined
              : next.storyId !== undefined
              ? next.storyId
              : prev.commandStoryId,
          commandFocus:
            next.focus === null
              ? undefined
              : next.focus !== undefined
              ? next.focus
              : prev.commandFocus,
          commandRange: next.range !== undefined ? next.range : prev.commandRange,
        }),
        { replace: next.replace ?? false }
      );
    },
    [commitRoute]
  );

  const syncExplorerRoute = useCallback(
    (next: ExplorerRouteSync) => {
      commitRoute(
        (prev) => ({
          ...prev,
          view: 'explorer',
          explorerQuery: next.query !== undefined ? next.query : prev.explorerQuery,
          explorerRange: next.range !== undefined ? next.range : prev.explorerRange,
          explorerLimit: next.limit !== undefined ? next.limit : prev.explorerLimit,
          explorerTail: next.tail !== undefined ? next.tail : prev.explorerTail,
          explorerTailSignal:
            next.tailSignal !== undefined ? next.tailSignal : prev.explorerTailSignal,
          explorerTailFilter:
            next.tailFilter !== undefined ? next.tailFilter : prev.explorerTailFilter,
        }),
        { replace: next.replace ?? true }
      );
    },
    [commitRoute]
  );

  const syncTracesRoute = useCallback(
    (next: TracesRouteSync) => {
      commitRoute(
        (prev) => ({
          ...prev,
          view: 'traces',
          tracesMode: next.mode !== undefined ? next.mode : prev.tracesMode,
          traceId:
            next.traceId === null
              ? undefined
              : next.traceId !== undefined
              ? next.traceId
              : prev.traceId,
          spanId:
            next.spanId === null
              ? undefined
              : next.spanId !== undefined
              ? next.spanId
              : prev.spanId,
          tracesTab: next.tab !== undefined ? next.tab : prev.tracesTab,
          traceService: next.service !== undefined ? next.service : prev.traceService,
          traceStatus: next.status !== undefined ? next.status : prev.traceStatus,
          traceMinMs: next.minMs !== undefined ? next.minMs : prev.traceMinMs,
        }),
        { replace: next.replace ?? false }
      );
    },
    [commitRoute]
  );

  const syncMetricsRoute = useCallback(
    (next: { name: string; step: string; quantiles: boolean }) => {
      commitRoute(
        (prev) => ({
          ...prev,
          view: 'metrics',
          metricName: next.name,
          metricStep: next.step,
          metricQuantiles: next.quantiles,
        }),
        { replace: true }
      );
    },
    [commitRoute]
  );

  const syncSiemRoute = useCallback(
    (next: SiemRouteSync) => {
      commitRoute(
        (prev) => ({
          ...prev,
          view: 'siem',
          siemTab: next.tab !== undefined ? next.tab : prev.siemTab,
          siemSeverity: next.severity !== undefined ? next.severity : prev.siemSeverity,
          siemStatus: next.status !== undefined ? next.status : prev.siemStatus,
          siemTechnique:
            next.technique === null
              ? undefined
              : next.technique !== undefined
              ? next.technique
              : prev.siemTechnique,
          siemFilter: next.filter !== undefined ? next.filter : prev.siemFilter,
          siemCaseId:
            next.caseId === null
              ? undefined
              : next.caseId !== undefined
              ? next.caseId
              : prev.siemCaseId,
          siemRuleId:
            next.ruleId === null
              ? undefined
              : next.ruleId !== undefined
              ? next.ruleId
              : prev.siemRuleId,
        }),
        { replace: next.replace ?? false }
      );
    },
    [commitRoute]
  );

  const syncScansRoute = useCallback(
    (next: ScansRouteSync) => {
      commitRoute(
        (prev) => ({
          ...prev,
          view: 'scans',
          scansTab: next.tab !== undefined ? next.tab : prev.scansTab,
          scansStatus: next.status !== undefined ? next.status : prev.scansStatus,
          scansSeverity: next.severity !== undefined ? next.severity : prev.scansSeverity,
          scansScanner: next.scanner !== undefined ? next.scanner : prev.scansScanner,
          scansBranch: next.branch !== undefined ? next.branch : prev.scansBranch,
          scansCategory: next.category !== undefined ? next.category : prev.scansCategory,
          scansRuntime: next.runtime !== undefined ? next.runtime : prev.scansRuntime,
          scansFilter: next.filter !== undefined ? next.filter : prev.scansFilter,
          scansFindingId:
            next.findingId === null
              ? undefined
              : next.findingId !== undefined
              ? next.findingId
              : prev.scansFindingId,
          scansSnippet: next.snippet !== undefined ? next.snippet : prev.scansSnippet,
        }),
        { replace: next.replace ?? false }
      );
    },
    [commitRoute]
  );

  const navItems: Array<{
    id: ConsoleViewId;
    label: string;
    shortcut: string;
    icon: React.ReactNode;
  }> = [
    { id: 'posture', label: 'Posture', shortcut: '1', icon: <IconCommand /> },
    { id: 'overview', label: 'Overview', shortcut: '2', icon: <IconOverview /> },
    { id: 'explorer', label: 'Explorer', shortcut: '3', icon: <IconExplorer /> },
    { id: 'traces', label: 'Traces', shortcut: '4', icon: <IconTraces /> },
    { id: 'metrics', label: 'Metrics', shortcut: '5', icon: <IconMetrics /> },
    { id: 'siem', label: 'SIEM', shortcut: '6', icon: <IconSiem /> },
    { id: 'scans', label: 'Scans', shortcut: '7', icon: <IconScans /> },
    { id: 'onboarding', label: 'Onboarding', shortcut: '8', icon: <IconOnboarding /> },
  ];

  const activeView = route.view;

  const renderNavBody = (onSelect?: () => void, variant: 'rail' | 'drawer' = 'rail') => (
    <>
      <div className="sbx-brand">
        <div className="sbx-brand-logo">
          <SiemboxLogo size={22} alt="" />
          <span>Siembox</span>
        </div>
        <span className="sbx-version-tag">{SIEMBOX_VERSION}</span>
      </div>

      <ConsoleNavList
        items={navItems}
        activeView={activeView}
        ariaLabel={variant === 'drawer' ? 'Mobile console views' : 'Console views'}
        onSelectView={(view, instant) => navigateView(view, Boolean(instant))}
        onAfterSelect={onSelect}
      />

      <div className="sbx-rail-footer">
        <Button
          className="sbx-nav-btn sbx-rail-settings-btn"
          aria-label={variant === 'drawer' ? 'Open Settings from Drawer' : 'Open Settings'}
          onClick={() => {
            openSettings();
            onSelect?.();
          }}
        >
          <span className="sbx-nav-label">
            <IconSettings size={14} />
            <span>Settings</span>
          </span>
          <kbd className="sbx-kbd" aria-hidden="true">
            {formatPlatformShortcut('Ctrl+,')}
          </kbd>
        </Button>
      </div>
    </>
  );

  const isAuthenticated = Boolean(principal && !isDemoMode);

  return (
    <TimeRangeProvider>
    <div className="sbx-shell">
      <a href="#sbx-main-content" className="sbx-skip-link">
        Skip to main content
      </a>

      <aside className="sbx-rail" aria-label="Primary Navigation">
        {renderNavBody(undefined, 'rail')}
      </aside>

      <Drawer
        open={mobileNavOpen}
        onClose={() => setMobileNavOpen(false)}
        ariaLabel="Navigation Drawer"
        side="left"
      >
        <div className="sbx-drawer-nav">
          {renderNavBody(() => setMobileNavOpen(false), 'drawer')}
        </div>
      </Drawer>

      <div className="sbx-main">
        <header className="sbx-topbar">
          <div className="sbx-topbar-left">
            <Button
              className="sbx-btn sbx-btn-xs sbx-mobile-menu-btn"
              aria-label="Open navigation menu"
              aria-expanded={mobileNavOpen}
              onClick={() => setMobileNavOpen(true)}
            >
              <IconMenu size={15} />
            </Button>

            <Popover>
              <PopoverTrigger
                render={
                  <button
                    type="button"
                    className="sbx-tenant-pill sbx-tenant-trigger"
                    aria-label={`Workspace ${principal?.tenant_id ?? 'demo'}`}
                  >
                    <strong>{principal?.tenant_id ?? 'demo'}</strong>
                  </button>
                }
              />
              <PopoverContent side="bottom" align="start" className="sbx-topbar-popover">
                <PopoverArrow />
                <div className="sbx-topbar-popover-head">
                  <PopoverTitle>
                    Workspace <span className="mono">{principal?.tenant_id ?? 'demo'}</span>
                  </PopoverTitle>
                  <PopoverClose aria-label="Close workspace details">
                    <IconClose size={11} />
                  </PopoverClose>
                </div>
                <PopoverDescription>
                  {isDemoMode
                    ? 'Read-only demo workspace with sample telemetry. Sign in to modify settings.'
                    : 'Authenticated workspace session.'}
                </PopoverDescription>
                <div className="sbx-ui-card-meta" style={{ marginTop: 8 }}>
                  <div className="sbx-ui-card-row">
                    <span>Access mode</span>
                    <span className="mono">{isDemoMode ? 'Read-Only Demo' : 'Authenticated'}</span>
                  </div>
                  <div className="sbx-ui-card-row">
                    <span>Role</span>
                    <span className="mono">{principal?.role ?? principal?.scope ?? 'demo-guest'}</span>
                  </div>
                  <div className="sbx-ui-card-row">
                    <span>Principal</span>
                    <span className="mono">{principal?.email ?? principal?.scope ?? 'demo-guest'}</span>
                  </div>
                </div>
                <div className="sbx-topbar-popover-actions">
                  {isDemoMode && (
                    <Button
                      className="sbx-btn sbx-btn-xs sbx-btn-primary"
                      onClick={() => setAuthModalOpen(true)}
                    >
                      <IconLock size={11} /> Sign in
                    </Button>
                  )}
                  <Button
                    className="sbx-btn sbx-btn-xs"
                    onClick={() => setWizardOpen(true)}
                    disabled={authRequiredGate}
                  >
                    Guided Setup
                  </Button>
                </div>
              </PopoverContent>
            </Popover>

            {isDemoMode && <span className="sbx-demo-banner">READ-ONLY DEMO</span>}

            {chordArmed && (
              <span className="sbx-chord-pill" role="status">
                G … (P / O / E / T / M / S / C / K)
              </span>
            )}
          </div>

          <div className="sbx-topbar-right">
            <TimeRangePicker ariaLabel="Global time window" />

            <Tooltip
              content="Search views, presets, and auth"
              shortcut={formatPlatformShortcut('Ctrl+K')}
              side="bottom"
              align="right"
            >
              <Button
                className="sbx-btn"
                onClick={() => setPaletteOpen(true)}
                aria-label="Open Command Palette"
              >
                <IconSearch size={13} />
                <span className="sbx-topbar-cmd-label">Command</span>
                <kbd className="sbx-kbd" aria-hidden="true">
                  {formatPlatformShortcut('Ctrl+K')}
                </kbd>
              </Button>
            </Tooltip>

            {!isAuthenticated ? (
              <Button
                className="sbx-btn sbx-btn-primary"
                onClick={() => setAuthModalOpen(true)}
              >
                <IconLock size={12} /> Sign in
              </Button>
            ) : (
              <Menu>
                <MenuTrigger
                  className="sbx-btn sbx-topbar-user"
                  aria-label={`Account menu for ${principal?.email ?? principal?.scope ?? 'user'}`}
                >
                  <span className="mono sbx-topbar-user-email">
                    {principal?.email ?? principal?.scope}
                  </span>
                  <IconChevronDown size={12} aria-hidden="true" />
                </MenuTrigger>
                <MenuContent align="end" sideOffset={6}>
                  <MenuGroup>
                    <MenuItem onSelect={() => setWizardOpen(true)} disabled={authRequiredGate}>
                      Guided Setup
                    </MenuItem>
                    <MenuSeparator />
                    <MenuItem destructive onSelect={() => void handleLogout()}>
                      Sign out
                    </MenuItem>
                  </MenuGroup>
                </MenuContent>
              </Menu>
            )}
          </div>
        </header>

        <main id="sbx-main-content" tabIndex={-1} className="sbx-content">
          {booting || authRequiredGate ? (
            <WorkspaceSkeleton />
          ) : (
            <ErrorBoundary resetKey={activeView}>
              <Suspense fallback={<WorkspaceSkeleton />}>
              <div
                key={`${principal?.tenant_id ?? 'anon'}:${isDemoMode ? 'demo' : 'live'}:${activeView}`}
                data-testid={`view-stage-${activeView}`}
                className="sbx-view-stage"
                data-instant={stageInstant ? 'true' : 'false'}
              >
                {activeView === 'posture' && (
                  <PostureView
                    api={api}
                    isDemo={isDemoMode}
                    initialAsset={route.commandAsset}
                    initialStoryId={route.commandStoryId}
                    initialFocus={route.commandFocus}
                    initialRange={route.commandRange}
                    onSyncRoute={syncCommandRoute}
                    onJumpToTrace={jumpToTrace}
                    onJumpToTracesByService={jumpToTracesByService}
                    onPivotExplorer={(q) => pivotToExplorer(q, false)}
                    onJumpToSiem={(opts) => jumpToSiem(opts, false)}
                    onJumpToScans={(opts) => jumpToScans(opts, false)}
                  />
                )}
                {activeView === 'overview' && (
                  <OverviewView
                    api={api}
                    onJumpToSiem={(opts) => jumpToSiem(opts, false)}
                    onJumpToTraces={jumpToTracesByService}
                    onPivotExplorer={(q) => pivotToExplorer(q, false)}
                    onJumpToMetrics={(name) => jumpToMetrics(name, false)}
                    onJumpToScans={(opts) => jumpToScans(opts, false)}
                    onJumpToPosture={(opts) => jumpToCommand(opts, false)}
                  />
                )}
                {activeView === 'explorer' && (
                  <ExplorerView
                    api={api}
                    initialQuery={route.explorerQuery}
                    initialRange={route.explorerRange}
                    initialLimit={route.explorerLimit}
                    initialTail={route.explorerTail}
                    initialTailSignal={route.explorerTailSignal}
                    initialTailFilter={route.explorerTailFilter}
                    onSyncRoute={syncExplorerRoute}
                    onJumpToTrace={jumpToTrace}
                  />
                )}
                {activeView === 'traces' && (
                  <TracesView
                    api={api}
                    initialMode={route.tracesMode}
                    initialTab={route.tracesTab}
                    initialService={route.traceService}
                    initialStatus={route.traceStatus}
                    initialMinMs={route.traceMinMs}
                    focusedTraceId={route.traceId ?? null}
                    focusedSpanId={route.spanId ?? null}
                    onSyncRoute={syncTracesRoute}
                    onPivotExplorer={(q) => pivotToExplorer(q, false)}
                  />
                )}
                {activeView === 'metrics' && (
                  <MetricsView
                    api={api}
                    initialName={route.metricName}
                    initialStep={route.metricStep}
                    initialShowQuantiles={route.metricQuantiles}
                    onSyncRoute={syncMetricsRoute}
                    onJumpToTrace={jumpToTrace}
                  />
                )}
                {activeView === 'siem' && (
                  <SiemView
                    api={api}
                    principal={principal}
                    isDemo={isDemoMode}
                    initialTab={route.siemTab === 'webhooks' ? 'signals' : (route.siemTab ?? 'signals')}
                    initialSeverity={route.siemSeverity}
                    initialStatus={route.siemStatus}
                    initialTechnique={route.siemTechnique}
                    initialFilter={route.siemFilter}
                    initialCaseId={route.siemCaseId}
                    initialRuleId={route.siemRuleId}
                    onSyncRoute={syncSiemRoute}
                    onJumpToTrace={jumpToTrace}
                    onPivotExplorer={(q) => pivotToExplorer(q, false)}
                    onOpenSettings={openSettings}
                  />
                )}
                {activeView === 'scans' && (
                  <ScansView
                    api={api}
                    isDemo={isDemoMode}
                    initialTab={route.scansTab}
                    initialStatus={route.scansStatus}
                    initialSeverity={route.scansSeverity}
                    initialScanner={route.scansScanner}
                    initialBranch={route.scansBranch}
                    initialCategory={route.scansCategory}
                    initialRuntime={route.scansRuntime}
                    initialFilter={route.scansFilter}
                    initialFindingId={route.scansFindingId}
                    initialSnippet={route.scansSnippet}
                    onSyncRoute={syncScansRoute}
                    onPivotExplorer={(q) => pivotToExplorer(q, false)}
                    onJumpToTraces={jumpToTracesByService}
                    onJumpToSiem={(opts) => jumpToSiem(opts, false)}
                  />
                )}
                {activeView === 'onboarding' && (
                  <OnboardingView
                    api={api}
                    principal={principal}
                    isDemo={isDemoMode}
                    initialSnippet={route.onboardingSnippet}
                    onSyncRoute={(snippet) =>
                      commitRoute(
                        (prev) => ({
                          ...prev,
                          view: 'onboarding',
                          onboardingSnippet: snippet,
                        }),
                        { replace: true }
                      )
                    }
                    onOpenAuthModal={() => setAuthModalOpen(true)}
                    onOpenWizard={() => setWizardOpen(true)}
                    onOpenSettings={openSettings}
                  />
                )}
              </div>
            </Suspense>
            </ErrorBoundary>
          )}
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        isAuthenticated={isAuthenticated}
        onClose={() => setPaletteOpen(false)}
        onNavigate={(view) => navigateView(view, true)}
        onNavigateCommand={(focus) => jumpToCommand({ focus }, true)}
        onNavigateSiem={(tab) => jumpToSiem({ tab }, true)}
        onRunSiqlPreset={(q) => pivotToExplorer(q, true)}
        onOpenAuthModal={() => setAuthModalOpen(true)}
        onLogout={() => void handleLogout()}
        onOpenSettings={() => openSettings()}
        onOpenSetupWizard={() => setWizardOpen(true)}
      />

      {settingsMounted && (
        <Suspense fallback={null}>
          <SettingsModal
            open={settingsActive}
            initialSection={settingsSection}
            api={api}
            principal={principal}
            isDemo={isDemoMode}
            onClose={closeSettings}
            onSectionChange={handleSettingsSectionChange}
            onOpenWizard={() => {
              closeSettings();
              setWizardOpen(true);
            }}
            onPivotExplorer={(q) => {
              closeSettings();
              pivotToExplorer(q, false);
            }}
          />
        </Suspense>
      )}

      {wizardMounted && (
        <Suspense fallback={null}>
          <SetupWizardModal
            open={wizardOpen}
            api={api}
            principal={principal}
            isDemo={isDemoMode}
            onClose={() => setWizardOpen(false)}
            onComplete={() => {
              setWizardOpen(false);
              navigateView('posture', false);
            }}
          />
        </Suspense>
      )}

      <AuthModal
        open={authModalOpen || authRequiredGate}
        required={authRequiredGate}
        singleOrg={authStatus?.single_org ?? true}
        isAuthenticated={isAuthenticated}
        onClose={() => setAuthModalOpen(false)}
        onLogin={handleLogin}
      />

      <OverlayHost />
      <ToastHost />
    </div>
    </TimeRangeProvider>
  );
}

export default App;
