import type {
  CommandFocus,
  CommandRange,
  ConsoleViewId,
  ScansTabId,
  SettingsSectionId,
  SiemTabId,
  SignalType,
} from '../types';

export type ScansCiSnippetTab = 'cli' | 'gitlab' | 'github' | 'curl';

export type OnboardingSnippetTab =
  | 'otel'
  | 'sdk'
  | 'ci_scans'
  | 'curl'
  | 'vector'
  | 'rsyslog';

export interface ConsoleRouteState {
  view: ConsoleViewId;
  // Command Center
  commandAsset?: string;
  commandStoryId?: string;
  commandFocus?: CommandFocus;
  commandRange?: CommandRange;
  // Explorer
  explorerQuery?: string;
  explorerRange?: string;
  explorerLimit?: number;
  explorerTail?: boolean;
  explorerTailSignal?: SignalType;
  explorerTailFilter?: string;
  // Traces & Service Map
  tracesMode?: 'waterfall' | 'topology';
  traceId?: string;
  spanId?: string;
  tracesTab?: 'spans' | 'logs';
  traceService?: string;
  traceStatus?: string;
  traceMinMs?: string;
  // Metrics
  metricName?: string;
  metricStep?: string;
  metricQuantiles?: boolean;
  // SIEM
  siemTab?: SiemTabId;
  siemSeverity?: string;
  siemStatus?: string;
  siemTechnique?: string;
  siemFilter?: string;
  siemCaseId?: string;
  siemRuleId?: string;
  // Scans
  scansTab?: ScansTabId;
  scansStatus?: string;
  scansSeverity?: string;
  scansScanner?: string;
  scansBranch?: string;
  scansCategory?: string;
  scansRuntime?: boolean;
  scansFilter?: string;
  scansFindingId?: string;
  scansSnippet?: ScansCiSnippetTab;
  // Onboarding
  onboardingSnippet?: OnboardingSnippetTab;
  // Global Settings modal route alias (/settings or /settings/<section>)
  settingsOpen?: boolean;
  settingsSection?: SettingsSectionId;
}

const VALID_SETTINGS_SECTIONS = new Set<SettingsSectionId>([
  'alerts',
  'repos',
  'cloud',
  'storage',
  'users',
  'agents',
  'keys',
]);

const VALID_SIEM_TABS = new Set<SiemTabId>([
  'signals',
  'mitre',
  'entities',
  'rules',
  'cases',
  'webhooks',
]);
const VALID_SCANS_TABS = new Set<ScansTabId>(['findings', 'runs', 'ci']);
const VALID_SCANS_SNIPPETS = new Set<ScansCiSnippetTab>(['cli', 'gitlab', 'github', 'curl']);
const VALID_SIGNALS = new Set<SignalType>([
  'logs',
  'spans',
  'metrics',
  'signals',
  'findings',
  'stories',
  'audit',
]);
const VALID_COMMAND_RANGES = new Set<CommandRange>(['1h', '24h', '7d']);
const VALID_COMMAND_FOCUS = new Set<CommandFocus>(['toxic', 'stories', 'anomalies', 'drift']);
const VALID_SNIPPETS = new Set<OnboardingSnippetTab>([
  'otel',
  'sdk',
  'ci_scans',
  'curl',
  'vector',
  'rsyslog',
]);

export function parseConsoleUrl(pathname: string, search: string): ConsoleRouteState {
  const segments = pathname
    .split('/')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const qs = new URLSearchParams(search);

  const root = segments[0] ?? 'overview';
  const sub = segments[1] ?? '';

  if (root === '' || root === 'overview') {
    return { view: 'overview' };
  }

  if (root === 'posture' || root === 'command') {
    const rawRange = (qs.get('range') ?? '').toLowerCase() as CommandRange;
    const rawFocus = (qs.get('focus') ?? '').toLowerCase() as CommandFocus;
    const asset = qs.get('asset')?.trim() || undefined;
    const story = qs.get('story')?.trim() || undefined;
    return {
      view: 'posture',
      ...(asset ? { commandAsset: asset } : {}),
      ...(story ? { commandStoryId: story } : {}),
      ...(VALID_COMMAND_FOCUS.has(rawFocus) ? { commandFocus: rawFocus } : {}),
      ...(VALID_COMMAND_RANGES.has(rawRange) ? { commandRange: rawRange } : {}),
    };
  }

  if (root === 'explorer') {
    const rawLimit = Number(qs.get('limit') ?? '');
    const rawSig = (qs.get('signal') ?? '') as SignalType;
    return {
      view: 'explorer',
      explorerQuery: qs.get('q') ?? undefined,
      explorerRange: qs.get('range') ?? undefined,
      explorerLimit: Number.isFinite(rawLimit) && rawLimit > 0 ? rawLimit : undefined,
      explorerTail: qs.get('tail') === '1',
      explorerTailSignal: VALID_SIGNALS.has(rawSig) ? rawSig : undefined,
      explorerTailFilter: qs.get('filter') ?? undefined,
    };
  }

  if (root === 'traces') {
    const modeParam = qs.get('mode') ?? sub;
    const tabParam = qs.get('tab');
    return {
      view: 'traces',
      tracesMode: modeParam === 'topology' || modeParam === 'map' ? 'topology' : 'waterfall',
      traceId: qs.get('trace') ?? undefined,
      spanId: qs.get('span') ?? undefined,
      tracesTab: tabParam === 'logs' ? 'logs' : 'spans',
      traceService: qs.get('service') ?? undefined,
      traceStatus: qs.get('status') ?? undefined,
      traceMinMs: qs.get('min_ms') ?? undefined,
    };
  }

  if (root === 'metrics') {
    const qParam = qs.get('quantiles');
    return {
      view: 'metrics',
      metricName: qs.get('name') ?? undefined,
      metricStep: qs.get('step') ?? undefined,
      metricQuantiles: qParam === null ? undefined : qParam !== '0' && qParam !== 'false',
    };
  }

  if (root === 'siem') {
    const rawTab = (sub || qs.get('tab') || 'signals') as SiemTabId;
    const siemTab: SiemTabId = VALID_SIEM_TABS.has(rawTab) ? rawTab : 'signals';
    return {
      view: 'siem',
      siemTab,
      siemSeverity: qs.get('severity') ?? undefined,
      siemStatus: qs.get('status') ?? undefined,
      siemTechnique: qs.get('technique') ?? undefined,
      siemFilter: qs.get('q') ?? undefined,
      siemCaseId: qs.get('case') ?? undefined,
      siemRuleId: qs.get('rule') ?? undefined,
    };
  }

  if (root === 'scans') {
    const rawTab = (sub || qs.get('tab') || 'findings') as ScansTabId;
    const scansTab: ScansTabId = VALID_SCANS_TABS.has(rawTab) ? rawTab : 'findings';
    const rawSnip = (qs.get('snippet') ?? '') as ScansCiSnippetTab;
    return {
      view: 'scans',
      scansTab,
      scansStatus: qs.get('status') ?? undefined,
      scansSeverity: qs.get('severity') ?? undefined,
      scansScanner: qs.get('scanner') ?? undefined,
      scansBranch: qs.get('branch') ?? undefined,
      scansCategory: qs.get('category') ?? undefined,
      scansRuntime: qs.get('runtime') === '1',
      scansFilter: qs.get('q') ?? undefined,
      scansFindingId: qs.get('finding') ?? undefined,
      scansSnippet: VALID_SCANS_SNIPPETS.has(rawSnip) ? rawSnip : undefined,
    };
  }

  if (root === 'settings') {
    const rawSec = (sub || qs.get('section') || 'alerts').toLowerCase() as SettingsSectionId;
    return {
      view: 'posture',
      settingsOpen: true,
      settingsSection: VALID_SETTINGS_SECTIONS.has(rawSec) ? rawSec : 'alerts',
    };
  }

  if (root === 'onboarding') {
    const rawSnip = (qs.get('snippet') ?? '') as OnboardingSnippetTab;
    return {
      view: 'onboarding',
      onboardingSnippet: VALID_SNIPPETS.has(rawSnip) ? rawSnip : undefined,
    };
  }

  return { view: 'overview' };
}

export function buildConsoleUrl(route: ConsoleRouteState): string {
  const qs = new URLSearchParams();
  let path = '/';

  if (route.settingsOpen) {
    const sec =
      route.settingsSection && route.settingsSection !== 'alerts'
        ? route.settingsSection
        : undefined;
    return sec ? `/settings/${sec}` : '/settings';
  }

  switch (route.view) {
    case 'posture': {
      path = '/posture';
      if (route.commandAsset?.trim()) qs.set('asset', route.commandAsset.trim());
      if (route.commandStoryId?.trim()) qs.set('story', route.commandStoryId.trim());
      if (route.commandFocus && VALID_COMMAND_FOCUS.has(route.commandFocus)) {
        qs.set('focus', route.commandFocus);
      }
      if (route.commandRange && route.commandRange !== '24h' && VALID_COMMAND_RANGES.has(route.commandRange)) {
        qs.set('range', route.commandRange);
      }
      break;
    }
    case 'overview': {
      path = '/';
      break;
    }
    case 'explorer': {
      path = '/explorer';
      if (route.explorerQuery?.trim()) qs.set('q', route.explorerQuery.trim());
      if (route.explorerRange && route.explorerRange !== 'all') {
        qs.set('range', route.explorerRange);
      }
      if (route.explorerLimit && route.explorerLimit !== 200) {
        qs.set('limit', String(route.explorerLimit));
      }
      if (route.explorerTail) {
        qs.set('tail', '1');
        if (route.explorerTailSignal && route.explorerTailSignal !== 'logs') {
          qs.set('signal', route.explorerTailSignal);
        }
        if (route.explorerTailFilter?.trim()) {
          qs.set('filter', route.explorerTailFilter.trim());
        }
      }
      break;
    }
    case 'traces': {
      path = '/traces';
      if (route.tracesMode === 'topology') qs.set('mode', 'topology');
      if (route.traceId) qs.set('trace', route.traceId);
      if (route.spanId) qs.set('span', route.spanId);
      if (route.tracesTab === 'logs') qs.set('tab', 'logs');
      if (route.traceService?.trim()) qs.set('service', route.traceService.trim());
      if (route.traceStatus && route.traceStatus !== 'all') qs.set('status', route.traceStatus);
      if (route.traceMinMs?.trim()) qs.set('min_ms', route.traceMinMs.trim());
      break;
    }
    case 'metrics': {
      path = '/metrics';
      if (route.metricName) qs.set('name', route.metricName);
      if (route.metricStep && route.metricStep !== '1m') qs.set('step', route.metricStep);
      if (route.metricQuantiles === false) qs.set('quantiles', '0');
      break;
    }
    case 'siem': {
      const tab = route.siemTab && route.siemTab !== 'signals' ? route.siemTab : undefined;
      path = tab ? `/siem/${tab}` : '/siem';
      if (route.siemSeverity && route.siemSeverity !== 'all') {
        qs.set('severity', route.siemSeverity);
      }
      if (route.siemStatus && route.siemStatus !== 'all') {
        qs.set('status', route.siemStatus);
      }
      if (route.siemTechnique) qs.set('technique', route.siemTechnique);
      if (route.siemFilter?.trim()) qs.set('q', route.siemFilter.trim());
      if (route.siemCaseId) qs.set('case', route.siemCaseId);
      if (route.siemRuleId) qs.set('rule', route.siemRuleId);
      break;
    }
    case 'scans': {
      const tab = route.scansTab && route.scansTab !== 'findings' ? route.scansTab : undefined;
      path = tab ? `/scans/${tab}` : '/scans';
      if (route.scansStatus && route.scansStatus !== 'open') {
        qs.set('status', route.scansStatus);
      }
      if (route.scansSeverity && route.scansSeverity !== 'all') {
        qs.set('severity', route.scansSeverity);
      }
      if (route.scansScanner && route.scansScanner !== 'all') {
        qs.set('scanner', route.scansScanner);
      }
      if (route.scansBranch && route.scansBranch !== 'default') {
        qs.set('branch', route.scansBranch);
      }
      if (route.scansCategory && route.scansCategory !== 'all') {
        qs.set('category', route.scansCategory);
      }
      if (route.scansRuntime) qs.set('runtime', '1');
      if (route.scansFilter?.trim()) qs.set('q', route.scansFilter.trim());
      if (route.scansFindingId) qs.set('finding', route.scansFindingId);
      if (route.scansTab === 'ci' && route.scansSnippet && route.scansSnippet !== 'cli') {
        qs.set('snippet', route.scansSnippet);
      }
      break;
    }
    case 'onboarding': {
      path = '/onboarding';
      if (route.onboardingSnippet && route.onboardingSnippet !== 'otel') {
        qs.set('snippet', route.onboardingSnippet);
      }
      break;
    }
  }

  const queryStr = qs.toString();
  return queryStr ? `${path}?${queryStr}` : path;
}
