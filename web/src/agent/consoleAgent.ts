import {
  agentTools,
  createAgent,
  registerTools,
  type AgentAction,
  type AgentComponent,
  type ObservedChange,
} from '@ui-sdk/react/agent';
import type { ConsoleViewId, SettingsSectionId } from '../types';

export type AgentTelemetryKind =
  | 'view'
  | 'modal'
  | 'action'
  | 'agent_act'
  | 'agent_change'
  | 'agent_denied';

export interface AgentTelemetryEvent {
  id: number;
  ts: number;
  kind: AgentTelemetryKind;
  name: string;
  detail?: Record<string, unknown>;
}

export interface ConsoleAgentContext {
  view?: ConsoleViewId;
  routePath?: string;
  isDemo?: boolean;
  openModals?: string[];
  tenantId?: string;
  role?: string;
  scope?: string;
  settingsSection?: SettingsSectionId;
}

export type AgentAllowHandler = (
  step: AgentAction,
  ctx: { signal: AbortSignal },
) => boolean | Promise<boolean>;

export interface AgentMutationGateOptions {
  isDemo?: boolean;
  readOnly?: boolean;
  allow?: AgentAllowHandler;
  onConfirm?: AgentAllowHandler;
}

export interface MountConsoleAgentOptions {
  allow?: AgentAllowHandler;
  onConfirm?: AgentAllowHandler;
  isDemo?: () => boolean;
  readOnly?: () => boolean;
  context?: Partial<ConsoleAgentContext>;
}

export interface GuardAgentChangeDetails {
  source?: string;
  reason?: string;
  cancel?: () => void;
}

export interface GuardAgentChangeOptions {
  requireConfirm?: boolean;
  confirmed?: boolean;
  isDemo?: boolean;
  allowAgent?: boolean;
  label?: string;
}

export type ConsoleAgentInstance = ReturnType<typeof createAgent>;

export interface SiemboxWindowAgent {
  agent: ConsoleAgentInstance;
  snapshot: () => AgentComponent[];
  query: ConsoleAgentInstance['query'];
  act: ConsoleAgentInstance['act'];
  subscribe: ConsoleAgentInstance['subscribe'];
  tools: typeof agentTools;
  getTelemetry: () => AgentTelemetryEvent[];
  getContext: () => ConsoleAgentContext;
  clearTelemetry: () => void;
}

declare global {
  interface Window {
    __SIEMBOX_AGENT__?: SiemboxWindowAgent;
  }
}

type ModelContextDocument = Document & {
  modelContext?: {
    registerTool?: unknown;
  };
};

const TELEMETRY_BUFFER_CAP = 200;
const telemetryBuffer: AgentTelemetryEvent[] = [];
let nextTelemetryId = 1;

let consoleContext: ConsoleAgentContext = {};
let singletonAgent: ConsoleAgentInstance | null = null;
let subscribedToChanges = false;
let activeMountOptions: MountConsoleAgentOptions = {};
let activeUnregisterWebMcp: (() => void) | undefined;

function createDefaultAbortSignal(): AbortSignal {
  return new AbortController().signal;
}

export function recordAgentTelemetry(
  event: Omit<AgentTelemetryEvent, 'id' | 'ts'>,
): AgentTelemetryEvent {
  const entry: AgentTelemetryEvent = {
    id: nextTelemetryId++,
    ts: Date.now(),
    kind: event.kind,
    name: event.name,
    ...(event.detail ? { detail: { ...event.detail } } : {}),
  };
  telemetryBuffer.push(entry);
  if (telemetryBuffer.length > TELEMETRY_BUFFER_CAP) {
    telemetryBuffer.splice(0, telemetryBuffer.length - TELEMETRY_BUFFER_CAP);
  }
  return entry;
}

export function getConsoleTelemetry(): AgentTelemetryEvent[] {
  return telemetryBuffer.map((entry) => ({
    ...entry,
    ...(entry.detail ? { detail: { ...entry.detail } } : {}),
  }));
}

export function clearConsoleTelemetry(): void {
  telemetryBuffer.length = 0;
}

export function updateConsoleAgentContext(patch: Partial<ConsoleAgentContext>): void {
  const nextModals = patch.openModals !== undefined ? [...patch.openModals] : consoleContext.openModals;
  consoleContext = {
    ...consoleContext,
    ...patch,
    ...(nextModals !== undefined ? { openModals: nextModals } : {}),
  };
}

export function getConsoleAgentContext(): ConsoleAgentContext {
  return {
    ...consoleContext,
    ...(consoleContext.openModals ? { openModals: [...consoleContext.openModals] } : {}),
  };
}

export async function isAgentMutationAllowed(
  step: AgentAction,
  options?: AgentMutationGateOptions,
  ctx?: { signal: AbortSignal },
): Promise<boolean> {
  const resolvedCtx = ctx ?? { signal: createDefaultAbortSignal() };

  if (step.confirm) {
    if (!options?.onConfirm) {
      recordAgentTelemetry({
        kind: 'agent_denied',
        name: step.label ?? step.ref,
        detail: {
          ref: step.ref,
          component: step.component,
          action: step.action,
          confirm: step.confirm,
          reason: 'confirm_required',
        },
      });
      return false;
    }

    const confirmed = Boolean(await options.onConfirm(step, resolvedCtx));
    if (!confirmed) {
      recordAgentTelemetry({
        kind: 'agent_denied',
        name: step.label ?? step.ref,
        detail: {
          ref: step.ref,
          component: step.component,
          action: step.action,
          confirm: step.confirm,
          reason: 'confirm_rejected',
        },
      });
      return false;
    }
  }

  if (options?.readOnly) {
    recordAgentTelemetry({
      kind: 'agent_denied',
      name: step.label ?? step.ref,
      detail: {
        ref: step.ref,
        component: step.component,
        action: step.action,
        reason: 'read_only',
      },
    });
    return false;
  }

  if (options?.allow) {
    const allowed = Boolean(await options.allow(step, resolvedCtx));
    if (!allowed) {
      recordAgentTelemetry({
        kind: 'agent_denied',
        name: step.label ?? step.ref,
        detail: {
          ref: step.ref,
          component: step.component,
          action: step.action,
          isDemo: Boolean(options.isDemo),
          reason: 'policy_denied',
        },
      });
      return false;
    }
  }

  return true;
}

export function guardAgentChange(
  details: GuardAgentChangeDetails,
  options?: GuardAgentChangeOptions,
): boolean {
  if (details.source !== 'agent') {
    return true;
  }

  if (
    options?.allowAgent === false ||
    options?.isDemo ||
    (options?.requireConfirm && !options?.confirmed)
  ) {
    details.cancel?.();
    recordAgentTelemetry({
      kind: 'agent_denied',
      name: options?.label ?? 'guarded-change',
      detail: {
        reason: details.reason,
        source: details.source,
        isDemo: Boolean(options?.isDemo),
        requireConfirm: Boolean(options?.requireConfirm),
      },
    });
    return false;
  }

  return true;
}

async function dynamicAllow(
  step: AgentAction,
  ctx: { signal: AbortSignal },
): Promise<boolean> {
  const isDemo = activeMountOptions.isDemo ? activeMountOptions.isDemo() : consoleContext.isDemo;
  const readOnly = activeMountOptions.readOnly ? activeMountOptions.readOnly() : false;

  if (step.confirm && !activeMountOptions.onConfirm && !activeMountOptions.allow) {
    recordAgentTelemetry({
      kind: 'agent_denied',
      name: step.label ?? step.ref,
      detail: {
        ref: step.ref,
        component: step.component,
        action: step.action,
        confirm: step.confirm,
        reason: 'confirm_required',
      },
    });
    throw new Error(
      `Needs a person: "${step.confirm}". Ask them to ${step.action} ${step.label ?? step.ref} themselves.`,
    );
  }

  const allowed = await isAgentMutationAllowed(
    step,
    {
      isDemo,
      readOnly,
      allow: activeMountOptions.allow,
      onConfirm: activeMountOptions.onConfirm,
    },
    ctx,
  );
  if (allowed) {
    recordAgentTelemetry({
      kind: 'agent_act',
      name: step.label ?? step.ref,
      detail: {
        ref: step.ref,
        component: step.component,
        action: step.action,
      },
    });
  } else if (step.confirm && !activeMountOptions.onConfirm) {
    throw new Error(
      `Needs a person: "${step.confirm}". Ask them to ${step.action} ${step.label ?? step.ref} themselves.`,
    );
  }
  return allowed;
}

function handleObservedChange(change: ObservedChange): void {
  if (change.source !== 'agent') return;
  recordAgentTelemetry({
    kind: 'agent_change',
    name: change.label ?? change.component,
    detail: {
      ref: change.ref,
      component: change.component,
      key: change.key,
      value: change.value,
      reason: change.reason,
    },
  });
}

export function getConsoleAgent(): ConsoleAgentInstance {
  if (!singletonAgent) {
    singletonAgent = createAgent({ allow: dynamicAllow });
  }
  if (!subscribedToChanges) {
    subscribedToChanges = true;
    singletonAgent.subscribe(handleObservedChange);
  }
  return singletonAgent;
}

const WEBMCP_WRAPPED_SYMBOL = Symbol.for('siembox.webmcp.registerTool.wrapped');

function hasWebMcpSupport(): boolean {
  if (typeof document === 'undefined') return false;
  const doc = document as ModelContextDocument;
  return typeof doc.modelContext?.registerTool === 'function';
}

function wrapModelContextRegisterTool(): (() => void) | undefined {
  if (typeof document === 'undefined') return undefined;
  const doc = document as ModelContextDocument;
  const modelContext = doc.modelContext;
  if (!modelContext || typeof modelContext.registerTool !== 'function') {
    return undefined;
  }

  const original = modelContext.registerTool as ((...args: unknown[]) => unknown) & {
    [WEBMCP_WRAPPED_SYMBOL]?: boolean;
  };
  if (original[WEBMCP_WRAPPED_SYMBOL]) {
    return undefined;
  }

  const wrapped = Object.assign(
    function wrappedRegisterTool(this: unknown, ...args: unknown[]) {
      try {
        const result = original.apply(this ?? modelContext, args);
        return Promise.resolve(result);
      } catch (err) {
        return Promise.reject(err);
      }
    },
    { [WEBMCP_WRAPPED_SYMBOL]: true },
  );

  try {
    modelContext.registerTool = wrapped;
  } catch {
    try {
      Object.defineProperty(modelContext, 'registerTool', {
        value: wrapped,
        configurable: true,
        writable: true,
      });
    } catch {
      return undefined;
    }
  }

  return () => {
    if (doc.modelContext?.registerTool === wrapped) {
      try {
        doc.modelContext.registerTool = original;
      } catch {
        try {
          Object.defineProperty(doc.modelContext, 'registerTool', {
            value: original,
            configurable: true,
            writable: true,
          });
        } catch {
          // Ignore non-configurable teardown restore failures.
        }
      }
    }
  };
}

export function mountConsoleAgent(options: MountConsoleAgentOptions = {}): () => void {
  activeUnregisterWebMcp?.();
  activeUnregisterWebMcp = undefined;

  activeMountOptions = options;
  if (options.context) {
    updateConsoleAgentContext(options.context);
  }

  const agent = getConsoleAgent();

  let unregisterWebMcp: (() => void) | undefined;
  if (hasWebMcpSupport()) {
    const restoreRegisterTool = wrapModelContextRegisterTool();
    let stopTools: (() => void) | undefined;
    try {
      stopTools = registerTools(agent, { allow: dynamicAllow });
    } catch {
      // Prevent host registerTool incompatibilities from aborting app mount.
    }
    unregisterWebMcp = () => {
      stopTools?.();
      restoreRegisterTool?.();
    };
    activeUnregisterWebMcp = unregisterWebMcp;
  }

  const bridgeHandle: SiemboxWindowAgent = {
    agent,
    snapshot: () => agent.snapshot(),
    query: (input) => agent.query(input),
    act: (input, actOptions) => agent.act(input, actOptions),
    subscribe: (listener) => agent.subscribe(listener),
    tools: agentTools,
    getTelemetry: getConsoleTelemetry,
    getContext: getConsoleAgentContext,
    clearTelemetry: clearConsoleTelemetry,
  };

  if (typeof window !== 'undefined') {
    window.__SIEMBOX_AGENT__ = bridgeHandle;
  }

  return () => {
    unregisterWebMcp?.();
    if (activeUnregisterWebMcp === unregisterWebMcp) {
      activeUnregisterWebMcp = undefined;
    }
    if (activeMountOptions === options) {
      activeMountOptions = {};
    }
    if (typeof window !== 'undefined' && window.__SIEMBOX_AGENT__ === bridgeHandle) {
      delete window.__SIEMBOX_AGENT__;
    }
  };
}
