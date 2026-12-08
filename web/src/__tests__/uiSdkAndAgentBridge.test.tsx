import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import { useState } from 'react';
import { OverlayHost } from '@ui-sdk/react/overlays';
import { App } from '../App';
import { SiemboxApiClient } from '../api/client';
import { SettingsModal } from '../components/SettingsModal';
import { SetupWizardModal } from '../components/SetupWizardModal';
import { SiemView } from '../views/SiemView';
import { CommandPalette } from '../components/CommandPalette';
import {
  AlertDialog,
  AlertDialogBackdrop,
  AlertDialogClose,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
} from '@siembox/ui/react';
import { AuthModal } from '../components/AuthModal';
import { Popover, PopoverClose, PopoverContent, PopoverTitle, PopoverTrigger } from '@siembox/ui/react';
import { HoverCard, HoverCardContent, HoverCardTrigger } from '@siembox/ui/react';
import {
  Menu,
  MenuCheckboxItem,
  MenuContent,
  MenuItem,
  MenuRadioGroup,
  MenuRadioItem,
  MenuSub,
  MenuSubContent,
  MenuSubTrigger,
  MenuTrigger,
} from '@siembox/ui/react';
import { Tabs, TabsList, TabsPanel, TabsTab } from '@siembox/ui/react';
import {
  Resizable,
  ResizableHandle,
  ResizablePanel,
  resizableStorageKey,
} from '@siembox/ui/react';
import {
  ScrollArea,
  ScrollAreaContent,
  ScrollAreaScrollToEnd,
  ScrollAreaScrollbar,
  ScrollAreaThumb,
  ScrollAreaViewport,
} from '@siembox/ui/react';
import {
  DataGrid,
  DataGridBody,
  DataGridCell,
  DataGridCheckbox,
  DataGridColumn,
  DataGridDragHandle,
  DataGridEmpty,
  DataGridHeader,
  DataGridHeaderRow,
  DataGridRow,
  VirtualList,
  useReorder,
  useRovingFocus,
  useSelection,
  useTypeahead,
  type DataGridSortDirection,
} from '@siembox/ui/react';
import {
  clearConsoleTelemetry,
  getConsoleAgentContext,
  getConsoleTelemetry,
  guardAgentChange,
  isAgentMutationAllowed,
  mountConsoleAgent,
  updateConsoleAgentContext,
} from '../agent/consoleAgent';

function createShellFetchMock() {
  return vi.fn(async (input: RequestInfo | URL) => {
    const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(raw, 'http://localhost');
    const json = (payload: unknown, status = 200) =>
      new Response(JSON.stringify(payload), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    if (url.pathname === '/api/v1/auth/status') {
      return json({
        auth_required: false,
        demo_enabled: true,
        single_org: true,
        onboarding_completed: true,
        user: { id: 'usr-demo', email: 'demo@siembox.dev', role: 'viewer' },
      });
    }
    if (url.pathname === '/api/v1/posture' || url.pathname === '/api/v1/command/state') {
      return json({
        generated_at_ns: 1700000000000000000,
        pillars: [],
        toxic_combinations: [],
        stories: [],
        nodes: [],
        edges: [],
      });
    }
    return json({});
  });
}

describe('Shared @ui-sdk Primitives (components/ui/* & Upgraded Primitives)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
  });

  it('Popover stops propagation on trigger and closes via PopoverClose and document Escape', async () => {
    const onParentClick = vi.fn();
    render(
      <div onClick={onParentClick}>
        <Popover>
          <PopoverTrigger
            stopPropagation
            render={<button type="button">Inspect Source</button>}
          />
          <PopoverContent>
            <PopoverTitle>Source Metadata</PopoverTitle>
            <div>prod-otel-collector</div>
            <PopoverClose render={<button type="button">Close Popover</button>} />
          </PopoverContent>
        </Popover>
      </div>,
    );

    const trigger = screen.getByRole('button', { name: 'Inspect Source' });
    fireEvent.click(trigger);
    expect(onParentClick).not.toHaveBeenCalled();
    expect(await screen.findByText('Source Metadata')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Close Popover' }));
    await waitFor(() => {
      expect(screen.queryByText('Source Metadata')).not.toBeInTheDocument();
    });

    fireEvent.click(trigger);
    expect(await screen.findByText('Source Metadata')).toBeInTheDocument();
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByText('Source Metadata')).not.toBeInTheDocument();
    });
  });

  it('HoverCard opens on pointerEnter and keyboard focus and closes on Escape', async () => {
    render(
      <HoverCard delay={20} closeDelay={10}>
        <HoverCardTrigger render={<button type="button">CVE-2026-1001</button>} />
        <HoverCardContent>
          <div>CVSS 9.8 Critical</div>
        </HoverCardContent>
      </HoverCard>,
    );

    const trigger = screen.getByRole('button', { name: 'CVE-2026-1001' });
    fireEvent.pointerEnter(trigger, { pointerType: 'mouse' });
    expect(await screen.findByText('CVSS 9.8 Critical')).toBeInTheDocument();

    fireEvent.pointerLeave(trigger, { pointerType: 'mouse', clientX: 500, clientY: 500 });
    await waitFor(() => {
      expect(screen.queryByText('CVSS 9.8 Critical')).not.toBeInTheDocument();
    });

    await act(async () => {
      await Promise.resolve();
    });
    fireEvent.keyDown(document, { key: 'Tab' });
    trigger.focus();
    expect(await screen.findByText('CVSS 9.8 Critical')).toBeInTheDocument();

    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByText('CVSS 9.8 Critical')).not.toBeInTheDocument();
    });
  });

  it('Menu supports items, checkbox toggles, radio groups, and nested submenus', async () => {
    function MenuHarness() {
      const [includeNoise, setIncludeNoise] = useState(false);
      const [windowSize, setWindowSize] = useState('15m');
      const [lastAction, setLastAction] = useState('none');
      return (
        <div>
          <span data-testid="menu-state">{`${includeNoise}:${windowSize}:${lastAction}`}</span>
          <Menu>
            <MenuTrigger render={<button type="button">Row Actions</button>} />
            <MenuContent>
              <MenuItem onSelect={() => setLastAction('pivot')}>Pivot to Traces</MenuItem>
              <MenuCheckboxItem
                value="include-info"
                checked={includeNoise}
                onCheckedChange={(next) => setIncludeNoise(next)}
              >
                Include Info Events
              </MenuCheckboxItem>
              <MenuRadioGroup value={windowSize} onValueChange={(next) => setWindowSize(next)}>
                <MenuRadioItem value="15m">15m window</MenuRadioItem>
                <MenuRadioItem value="1h">1h window</MenuRadioItem>
              </MenuRadioGroup>
              <MenuSub>
                <MenuSubTrigger>Export As</MenuSubTrigger>
                <MenuSubContent>
                  <MenuItem onSelect={() => setLastAction('json')}>Export JSON</MenuItem>
                </MenuSubContent>
              </MenuSub>
            </MenuContent>
          </Menu>
        </div>
      );
    }

    render(<MenuHarness />);
    const trigger = screen.getByRole('button', { name: 'Row Actions' });
    fireEvent.click(trigger);

    const checkItem = await screen.findByRole('menuitemcheckbox', { name: 'Include Info Events' });
    fireEvent.click(checkItem);
    expect(screen.getByTestId('menu-state')).toHaveTextContent('true:15m:none');

    const radio1h = await screen.findByRole('menuitemradio', { name: '1h window' });
    fireEvent.click(radio1h);
    expect(screen.getByTestId('menu-state')).toHaveTextContent('true:1h:none');

    if (!screen.queryByRole('menuitem', { name: 'Export As' })) {
      fireEvent.click(trigger);
    }
    const subTrigger = await screen.findByRole('menuitem', { name: 'Export As' });
    fireEvent.pointerEnter(subTrigger, { pointerType: 'mouse' });
    fireEvent.click(subTrigger);
    const exportJson = await screen.findByRole('menuitem', { name: 'Export JSON' });
    fireEvent.click(exportJson);
    expect(screen.getByTestId('menu-state')).toHaveTextContent('true:1h:json');
  });

  it('Tabs supports roving arrow focus in automatic and manual activation modes', () => {
    render(
      <div>
        <Tabs defaultValue="a" activation="automatic">
          <TabsList aria-label="Auto Tabs">
            <TabsTab value="a">Alpha</TabsTab>
            <TabsTab value="b">Beta</TabsTab>
          </TabsList>
          <TabsPanel value="a">Panel Alpha</TabsPanel>
          <TabsPanel value="b">Panel Beta</TabsPanel>
        </Tabs>
        <Tabs defaultValue="m1" activation="manual">
          <TabsList aria-label="Manual Tabs">
            <TabsTab value="m1">One</TabsTab>
            <TabsTab value="m2">Two</TabsTab>
          </TabsList>
          <TabsPanel value="m1">Manual One</TabsPanel>
          <TabsPanel value="m2">Manual Two</TabsPanel>
        </Tabs>
      </div>,
    );

    const alpha = screen.getByRole('tab', { name: 'Alpha' });
    const beta = screen.getByRole('tab', { name: 'Beta' });
    act(() => {
      alpha.focus();
      fireEvent.keyDown(alpha, { key: 'ArrowRight' });
    });
    expect(document.activeElement).toBe(beta);
    expect(beta).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText('Panel Beta')).toBeInTheDocument();

    const one = screen.getByRole('tab', { name: 'One' });
    const two = screen.getByRole('tab', { name: 'Two' });
    expect(one).toHaveAttribute('aria-selected', 'true');
    act(() => {
      one.focus();
      fireEvent.keyDown(one, { key: 'ArrowRight' });
    });
    expect(document.activeElement).toBe(two);
    expect(one).toHaveAttribute('aria-selected', 'true');
    act(() => {
      fireEvent.click(two);
    });
    expect(two).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText('Manual Two')).toBeInTheDocument();
  });

  it('Resizable resizes panels via keyboard arrows and persists layout with autoSaveId', async () => {
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
      if (this.getAttribute('data-slot') === 'resizable-panel') {
        return { left: 0, top: 0, right: 500, bottom: 400, width: 500, height: 400, x: 0, y: 0, toJSON: () => ({}) } as DOMRect;
      }
      return { left: 0, top: 0, right: 1000, bottom: 400, width: 1000, height: 400, x: 0, y: 0, toJSON: () => ({}) } as DOMRect;
    });

    const autoSaveId = 'm4-test-split';
    render(
      <Resizable autoSaveId={autoSaveId} orientation="horizontal">
        <ResizablePanel id="left" defaultSize={60} minSize={30} maxSize={80}>
          Left Pane
        </ResizablePanel>
        <ResizableHandle aria-label="Resize split panes" />
        <ResizablePanel id="right" defaultSize={40} minSize={20} maxSize={70}>
          Right Pane
        </ResizablePanel>
      </Resizable>,
    );

    const handle = screen.getByRole('separator', { name: 'Resize split panes' });
    await waitFor(() => {
      expect(handle).toHaveAttribute('aria-valuenow', '60');
    });
    handle.focus();
    fireEvent.keyDown(handle, { key: 'ArrowRight' });
    fireEvent.keyUp(handle, { key: 'ArrowRight' });
    expect(Number(handle.getAttribute('aria-valuenow'))).toBeGreaterThan(60);
    await waitFor(() => {
      expect(localStorage.getItem(resizableStorageKey(autoSaveId))).not.toBeNull();
    });
  });

  it('ScrollArea renders viewport, content, scrollbar, thumb, and ScrollToEnd control', () => {
    render(
      <ScrollArea type="always">
        <ScrollAreaViewport style={{ height: 120 }}>
          <ScrollAreaContent>
            <div>Line 1</div>
            <div>Line 2</div>
          </ScrollAreaContent>
        </ScrollAreaViewport>
        <ScrollAreaScrollbar orientation="vertical">
          <ScrollAreaThumb />
        </ScrollAreaScrollbar>
        <ScrollAreaScrollToEnd aria-label="Jump to latest">Latest</ScrollAreaScrollToEnd>
      </ScrollArea>,
    );

    expect(screen.getByText('Line 1')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Jump to latest' })).toBeInTheDocument();
  });

  it('DataGrid supports sorting, multi-select checkboxes, Ctrl+A, roving focus, typeahead, reorder, and Empty slot', () => {
    function GridHarness() {
      const [rows, setRows] = useState([
        { id: 'r1', name: 'Alpha Alert' },
        { id: 'r2', name: 'Bravo Alert' },
        { id: 'r3', name: 'Charlie Alert' },
      ]);
      const [selected, setSelected] = useState<string[]>([]);
      const [sort, setSort] = useState<{ key: string | null; direction: DataGridSortDirection }>({
        key: null,
        direction: 'none',
      });

      return (
        <div>
          <span data-testid="grid-selected">{selected.join(',')}</span>
          <span data-testid="grid-order">{rows.map((r) => r.id).join(',')}</span>
          <DataGrid
            multiple
            reorderable
            value={selected}
            onValueChange={setSelected}
            order={rows.map((r) => r.id)}
            onOrderChange={(nextOrder) => {
              setRows((prev) =>
                nextOrder
                  .map((id) => prev.find((r) => r.id === id))
                  .filter((r): r is { id: string; name: string } => Boolean(r)),
              );
            }}
            sortKey={sort.key}
            sortDir={sort.direction}
            onSortChange={setSort}
            aria-label="Test DataGrid"
          >
            <DataGridHeader>
              <DataGridHeaderRow>
                <DataGridColumn value="name" sortable>
                  Name
                </DataGridColumn>
              </DataGridHeaderRow>
            </DataGridHeader>
            <DataGridBody>
              {rows.map((row) => (
                <DataGridRow key={row.id} value={row.id} preferred={row.id === 'r1'}>
                  <DataGridCell>
                    <DataGridCheckbox value={row.id} aria-label={`Select ${row.name}`} />
                  </DataGridCell>
                  <DataGridCell>
                    <DataGridDragHandle value={row.id} aria-label={`Reorder ${row.name}`} />
                  </DataGridCell>
                  <DataGridCell>{row.name}</DataGridCell>
                </DataGridRow>
              ))}
            </DataGridBody>
          </DataGrid>
          <DataGrid aria-label="Empty Grid">
            <DataGridEmpty>No alerts found</DataGridEmpty>
          </DataGrid>
        </div>
      );
    }

    render(<GridHarness />);

    const col = screen.getByRole('columnheader', { name: 'Name' });
    expect(col).toHaveAttribute('aria-sort', 'none');
    fireEvent.click(col);
    expect(col).toHaveAttribute('aria-sort', 'ascending');
    fireEvent.click(col);
    expect(col).toHaveAttribute('aria-sort', 'descending');
    fireEvent.click(col);
    expect(col).toHaveAttribute('aria-sort', 'none');

    const cb1 = screen.getByRole('checkbox', { name: 'Select Alpha Alert' });
    fireEvent.click(cb1);
    expect(screen.getByTestId('grid-selected')).toHaveTextContent('r1');

    const grid = screen.getByRole('grid', { name: 'Test DataGrid' });
    expect(grid.querySelector('[data-slot="data-grid-header-row"]')).toBeInTheDocument();
    expect(grid.querySelector('[data-slot="data-grid-drag-handle"]')).toBeInTheDocument();
    fireEvent.keyDown(grid, { key: 'a', ctrlKey: true });
    expect(screen.getByTestId('grid-selected')).toHaveTextContent('r1,r2,r3');

    const row1 = screen.getByRole('row', { name: /Alpha Alert/i });
    const row2 = screen.getByRole('row', { name: /Bravo Alert/i });
    const row3 = screen.getByRole('row', { name: /Charlie Alert/i });
    row1.focus();
    fireEvent.keyDown(row1, { key: 'ArrowDown' });
    expect(document.activeElement).toBe(row2);

    // Typeahead jumps to Charlie Alert
    fireEvent.keyDown(row2, { key: 'c' });
    expect(document.activeElement).toBe(row3);

    // Keyboard reorder on DataGridRow (Space grabs, ArrowDown moves, Space commits drop) + DataGridDragHandle aria-pressed
    const handle1 = screen.getByRole('button', { name: 'Reorder Alpha Alert' });
    expect(handle1).toHaveAttribute('aria-pressed', 'false');
    act(() => {
      row1.focus();
      fireEvent.keyDown(row1, { key: ' ' });
    });
    expect(handle1).toHaveAttribute('aria-pressed', 'true');
    act(() => {
      fireEvent.keyDown(row1, { key: 'ArrowDown' });
      fireEvent.keyDown(row1, { key: ' ' });
    });
    expect(screen.getByTestId('grid-order')).toHaveTextContent('r2,r1,r3');
    expect(handle1).toHaveAttribute('aria-pressed', 'false');

    expect(screen.getByRole('status')).toHaveTextContent('No alerts found');
  });

  it('VirtualList, useTypeahead, useRovingFocus, useSelection, and useReorder operate cleanly', () => {
    function HooksHarness() {
      const typeahead = useTypeahead(500);
      const [taMatch, setTaMatch] = useState(-1);
      const roving = useRovingFocus({ orientation: 'horizontal', defaultStop: 'item1' });
      const selection = useSelection({ order: ['item1', 'item2', 'item3'], multiple: true, defaultValue: [] });
      const reorder = useReorder({ defaultValue: ['item1', 'item2', 'item3'] });
      const vRows = Array.from({ length: 40 }, (_, i) => ({ id: `row-${i}`, label: `Event ${i}` }));

      return (
        <div>
          <span data-testid="hook-state">
            {`${taMatch}|${selection.selected.join(',')}|${reorder.order.join(',')}`}
          </span>
          <button
            type="button"
            onClick={() => setTaMatch(typeahead.search('g', ['Alpha', 'Gamma', 'Omega'], 0))}
          >
            Run Typeahead
          </button>
          <button type="button" {...roving.getItemProps('item1')}>
            Stop 1
          </button>
          <button type="button" {...roving.getItemProps('item2')}>
            Stop 2
          </button>
          <button type="button" onClick={() => selection.choose('item1')}>
            Choose Item 1
          </button>
          <button type="button" onClick={() => selection.extend('item3')}>
            Extend Item 3
          </button>
          <button type="button" onClick={() => reorder.move('item3', 0)}>
            Move Item 3 First
          </button>
          <VirtualList
            rows={vRows}
            estimateSize={28}
            height={140}
            getRowKey={(_, r) => r.id}
            renderRow={(row) => <span>{row.label}</span>}
          />
        </div>
      );
    }

    render(<HooksHarness />);
    fireEvent.click(screen.getByRole('button', { name: 'Run Typeahead' }));
    fireEvent.click(screen.getByRole('button', { name: 'Choose Item 1' }));
    fireEvent.click(screen.getByRole('button', { name: 'Extend Item 3' }));
    fireEvent.click(screen.getByRole('button', { name: 'Move Item 3 First' }));
    expect(screen.getByTestId('hook-state')).toHaveTextContent('1|item1,item2,item3|item3,item1,item2');

    const stop1 = screen.getByRole('button', { name: 'Stop 1' });
    const stop2 = screen.getByRole('button', { name: 'Stop 2' });
    stop1.focus();
    fireEvent.keyDown(stop1, { key: 'ArrowRight' });
    expect(document.activeElement).toBe(stop2);

    expect(screen.getByText('Event 0')).toBeInTheDocument();
  });

  it('AlertDialog auto-injects data-agent-confirm, PasswordInput toggles visibility & redaction attr, and CommandPalette supports CommandPage drilldown + ad-hoc SiQL', async () => {
    const onRunSiqlPreset = vi.fn();
    const onClose = vi.fn();

    const { unmount: unmountDialog } = render(
      <AlertDialog open={true}>
        <AlertDialogBackdrop />
        <AlertDialogContent aria-label="Confirm Purge">
          <AlertDialogTitle>Confirm Purge</AlertDialogTitle>
          <AlertDialogDescription>Deletes archived segments.</AlertDialogDescription>
          <AlertDialogClose value="cancel">Cancel</AlertDialogClose>
          <AlertDialogClose value="confirm">Purge Now</AlertDialogClose>
        </AlertDialogContent>
      </AlertDialog>,
    );

    const confirmBtn = screen.getByRole('button', { name: 'Purge Now' });
    expect(confirmBtn).toHaveAttribute('data-agent-confirm', 'Purge Now');
    unmountDialog();

    const { unmount: unmountAuth } = render(
      <AuthModal
        open={true}
        required={false}
        singleOrg={false}
        onClose={vi.fn()}
        onLogin={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    const pwInput = screen.getByLabelText('Password') as HTMLInputElement;
    expect(pwInput).toHaveAttribute('data-agent-secret', '');
    expect(pwInput.type).toBe('password');
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Show or hide password credential' }));
    });
    expect(pwInput.type).toBe('text');
    unmountAuth();

    render(
      <CommandPalette
        open={true}
        onClose={onClose}
        onNavigate={vi.fn()}
        onNavigateSiem={vi.fn()}
        onRunSiqlPreset={onRunSiqlPreset}
        onOpenAuthModal={vi.fn()}
      />,
    );

    // Drill down into SIQL presets page and back
    const drillOpt = await screen.findByRole('option', { name: /Browse SIQL Presets & Templates/i });
    fireEvent.click(drillOpt);
    const backBtn = await screen.findByRole('button', { name: 'Back to root commands' });
    fireEvent.click(backBtn);

    // Type ad-hoc SiQL query and run it
    const searchInput = screen.getByPlaceholderText(/Search commands, views, or SiQL/i);
    fireEvent.change(searchInput, { target: { value: 'logs | where severity == "error"' } });
    const adhocOpt = await screen.findByRole('option', { name: /logs \| where severity == "error"/i });
    fireEvent.click(adhocOpt);
    expect(onRunSiqlPreset).toHaveBeenCalledWith('logs | where severity == "error"');
  });
});

describe('Agent Bridge (consoleAgent.ts, WebMCP & Safety Guards)', () => {
  beforeEach(() => {
    clearConsoleTelemetry();
    updateConsoleAgentContext({ view: 'posture', isDemo: false, openModals: [] });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    delete (document as Document & { modelContext?: unknown }).modelContext;
    clearConsoleTelemetry();
  });

  it('mounts window.__SIEMBOX_AGENT__, discovers/redacts secrets, executes act() + telemetry, and unmounts cleanly', async () => {
    const unmount = mountConsoleAgent({
      context: { view: 'explorer', routePath: '/explorer', isDemo: false },
    });

    expect(window.__SIEMBOX_AGENT__).toBeDefined();
    expect(getConsoleAgentContext().view).toBe('explorer');

    function AgentSurface() {
      const [role, setRole] = useState('analyst');
      return (
        <div>
          <AuthModal
            open={true}
            required={false}
            singleOrg={false}
            onClose={vi.fn()}
            onLogin={vi.fn().mockResolvedValue(undefined)}
          />
          <Tabs value={role} onValueChange={(next) => { if (next) setRole(next); }}>
            <TabsList aria-label="Agent Role Tabs">
              <TabsTab value="analyst">Analyst View</TabsTab>
              <TabsTab value="operator">Operator View</TabsTab>
            </TabsList>
            <TabsPanel value="analyst">Analyst Active</TabsPanel>
            <TabsPanel value="operator">Operator Active</TabsPanel>
          </Tabs>
        </div>
      );
    }

    render(<AgentSurface />);
    const pwInput = screen.getByLabelText('Password') as HTMLInputElement;
    await act(async () => {
      fireEvent.change(pwInput, { target: { value: 'super-secret-password-999' } });
    });

    const snap = window.__SIEMBOX_AGENT__!.snapshot();
    const serialized = JSON.stringify(snap);
    expect(serialized).not.toContain('super-secret-password-999');

    const tabsHit = await window.__SIEMBOX_AGENT__!.query({ kind: 'tabs' });
    expect(Array.isArray(tabsHit)).toBe(true);
    expect((tabsHit as Array<{ ref: string }>).length).toBeGreaterThanOrEqual(1);

    const tabsRef = (tabsHit as Array<{ ref: string }>)[0].ref;
    const actResult = await window.__SIEMBOX_AGENT__!.act({
      steps: [{ ref: tabsRef, action: 'setValue', args: ['operator'] }],
    });
    expect(actResult.ok).toBe(true);

    expect(await screen.findByText('Operator Active')).toBeInTheDocument();
    const telemetry = window.__SIEMBOX_AGENT__!.getTelemetry();
    expect(telemetry.some((e) => e.kind === 'agent_act')).toBe(true);

    window.__SIEMBOX_AGENT__!.clearTelemetry();
    expect(window.__SIEMBOX_AGENT__!.getTelemetry()).toHaveLength(0);

    unmount();
    expect(window.__SIEMBOX_AGENT__).toBeUndefined();
  });

  it('registers WebMCP tools via document.modelContext.registerTool and cleans up on unmount', () => {
    const signals: AbortSignal[] = [];
    const registerToolSpy = vi.fn((_tool: unknown, opts?: { signal?: AbortSignal }) => {
      if (opts?.signal) signals.push(opts.signal);
      return { ok: true };
    });
    Object.defineProperty(document, 'modelContext', {
      configurable: true,
      writable: true,
      value: { registerTool: registerToolSpy },
    });

    const unmount1 = mountConsoleAgent();
    expect(registerToolSpy).toHaveBeenCalled();
    const registeredNames = registerToolSpy.mock.calls.map(
      (call) => (call[0] as { name?: string })?.name,
    );
    expect(registeredNames).toEqual(expect.arrayContaining(['snapshot', 'query', 'act']));
    expect(signals.length).toBeGreaterThanOrEqual(3);
    expect(signals.every((s) => !s.aborted)).toBe(true);

    const unmount2 = mountConsoleAgent();
    expect(signals.slice(0, 3).every((s) => s.aborted)).toBe(true);
    unmount2();
    unmount1();
    expect(signals.every((s) => s.aborted)).toBe(true);
    expect(typeof (document as Document & { modelContext?: { registerTool?: unknown } }).modelContext?.registerTool).toBe('function');
  });

  it('enforces data-agent-confirm, isAgentMutationAllowed, and guardAgentChange safety boundaries', async () => {
    const unmount = mountConsoleAgent({
      context: { view: 'onboarding', isDemo: false },
    });

    render(
      <AlertDialog open={true}>
        <AlertDialogBackdrop />
        <AlertDialogContent aria-label="Destructive Confirm">
          <AlertDialogTitle>Destructive Confirm</AlertDialogTitle>
          <AlertDialogDescription>Revokes active token.</AlertDialogDescription>
          <AlertDialogClose value="confirm">Revoke Token</AlertDialogClose>
        </AlertDialogContent>
      </AlertDialog>,
    );

    const confirmDialogs = await window.__SIEMBOX_AGENT__!.query({ kind: 'alert-dialog' });
    expect(Array.isArray(confirmDialogs)).toBe(true);
    const dialogRef = (confirmDialogs as Array<{ ref: string }>)[0].ref;
    const actRes = await window.__SIEMBOX_AGENT__!.act({
      steps: [{ ref: dialogRef, action: 'press', args: ['Revoke Token'] }],
    });
    expect(actRes.ok).toBe(false);
    expect(actRes.error?.message).toMatch(/Needs a person/i);

    expect(getConsoleTelemetry().some((e) => e.kind === 'agent_denied')).toBe(true);

    const sampleStep = {
      ref: '@b1',
      component: 'button',
      action: 'press',
      args: [],
      label: 'Delete Webhook',
      confirm: 'Delete Webhook',
    };
    expect(await isAgentMutationAllowed(sampleStep)).toBe(false);
    expect(
      await isAgentMutationAllowed(sampleStep, { onConfirm: async () => false }),
    ).toBe(false);
    expect(
      await isAgentMutationAllowed(sampleStep, {
        onConfirm: async () => true,
        readOnly: true,
      }),
    ).toBe(false);
    expect(
      await isAgentMutationAllowed(sampleStep, {
        onConfirm: async () => true,
        allow: async () => false,
      }),
    ).toBe(false);
    expect(
      await isAgentMutationAllowed(sampleStep, {
        onConfirm: async () => true,
        allow: async () => true,
      }),
    ).toBe(true);

    const cancelHuman = vi.fn();
    expect(guardAgentChange({ source: 'pointer', cancel: cancelHuman }, { isDemo: true })).toBe(true);
    expect(cancelHuman).not.toHaveBeenCalled();

    const cancelDemoAgent = vi.fn();
    expect(
      guardAgentChange(
        { source: 'agent', reason: 'imperative', cancel: cancelDemoAgent },
        { isDemo: true, label: 'Demo Guard' },
      ),
    ).toBe(false);
    expect(cancelDemoAgent).toHaveBeenCalledTimes(1);

    const cancelUnconfirmed = vi.fn();
    expect(
      guardAgentChange(
        { source: 'agent', cancel: cancelUnconfirmed },
        { requireConfirm: true, confirmed: false, label: 'Confirm Guard' },
      ),
    ).toBe(false);
    expect(cancelUnconfirmed).toHaveBeenCalledTimes(1);

    unmount();
  });
});

describe('Console Shell Version Tag (App.tsx)', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('renders .sbx-version-tag as v3.2.1 inside the console rail', async () => {
    vi.stubGlobal('fetch', createShellFetchMock());
    window.history.replaceState(null, '', '/posture');
    const { container } = render(<App />);
    await screen.findByText(/READ-ONLY DEMO/i);

    const tag = container.querySelector('.sbx-version-tag');
    expect(tag).not.toBeNull();
    expect(tag).toHaveTextContent('v3.2.1');
    expect(window.__SIEMBOX_AGENT__).toBeDefined();
  });

  it('DataGrid ignores Space/Enter on interactive descendants and supports keyboard sorting on sortable columns', () => {
    const nestedClick = vi.fn();
    function KeyboardGridHarness() {
      const [selected, setSelected] = useState<string[]>([]);
      const [sort, setSort] = useState<{ key: string | null; direction: DataGridSortDirection }>({
        key: null,
        direction: 'none',
      });
      return (
        <DataGrid
          multiple
          value={selected}
          onValueChange={setSelected}
          sortKey={sort.key}
          sortDir={sort.direction}
          onSortChange={setSort}
          aria-label="Keyboard DataGrid"
        >
          <DataGridHeader>
            <DataGridHeaderRow>
              <DataGridColumn value="name" sortable>
                Name
              </DataGridColumn>
            </DataGridHeaderRow>
          </DataGridHeader>
          <DataGridBody>
            <DataGridRow value="r1">
              <DataGridCell>Alpha</DataGridCell>
              <DataGridCell>
                <button type="button" onClick={nestedClick}>
                  Inspect Row
                </button>
              </DataGridCell>
            </DataGridRow>
          </DataGridBody>
        </DataGrid>
      );
    }

    render(<KeyboardGridHarness />);
    const col = screen.getByRole('columnheader', { name: 'Name' });
    expect(col).toHaveAttribute('tabindex', '0');
    expect(col).toHaveAttribute('aria-sort', 'none');

    col.focus();
    fireEvent.keyDown(col, { key: 'Enter' });
    expect(col).toHaveAttribute('aria-sort', 'ascending');

    const spaceSortEv = new KeyboardEvent('keydown', { key: ' ', bubbles: true, cancelable: true });
    act(() => {
      col.dispatchEvent(spaceSortEv);
    });
    expect(spaceSortEv.defaultPrevented).toBe(true);
    expect(col).toHaveAttribute('aria-sort', 'descending');

    const row = screen.getByRole('row', { name: /Alpha/i });
    const nestedBtn = screen.getByRole('button', { name: 'Inspect Row' });
    nestedBtn.focus();

    const spaceChildEv = new KeyboardEvent('keydown', { key: ' ', bubbles: true, cancelable: true });
    nestedBtn.dispatchEvent(spaceChildEv);
    expect(spaceChildEv.defaultPrevented).toBe(false);
    expect(row).toHaveAttribute('aria-selected', 'false');

    const enterChildEv = new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
    nestedBtn.dispatchEvent(enterChildEv);
    expect(enterChildEv.defaultPrevented).toBe(false);
    expect(row).toHaveAttribute('aria-selected', 'false');
  });

  it('guards SettingsModal RBAC role Select against unconfirmed Agent Bridge mutation while allowing human updates', async () => {
    const patchCalls: Array<{ path: string; body: unknown }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const rawUrl =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(rawUrl, 'http://localhost');
      const method = (init?.method ?? 'GET').toUpperCase();
      const json = (payload: unknown) =>
        new Response(JSON.stringify(payload), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });

      if (url.pathname === '/api/v1/admin/users' && method === 'GET') {
        return json({
          users: [
            {
              id: 'u-owner',
              email: 'owner@siembox.local',
              role: 'owner',
              created_at: 1764350000000000000,
            },
            {
              id: 'u-admin',
              email: 'admin@siembox.local',
              role: 'admin',
              created_at: 1764350000000000000,
            },
          ],
        });
      }
      if (url.pathname.startsWith('/api/v1/admin/users/') && method === 'PATCH') {
        const body = typeof init?.body === 'string' ? JSON.parse(init.body) : init?.body;
        patchCalls.push({ path: url.pathname, body });
        return json({
          user: {
            id: 'u-admin',
            email: 'admin@siembox.local',
            role: (body as { role?: string })?.role ?? 'analyst',
            created_at: 1764350000000000000,
          },
        });
      }
      return json({});
    });
    vi.stubGlobal('fetch', fetchMock);

    const unmountAgent = mountConsoleAgent({
      context: { view: 'posture', isDemo: false },
    });

    const api = new SiemboxApiClient();
    render(
      <>
        <SettingsModal
          open={true}
          initialSection="users"
          api={api}
          principal={{
            tenant_id: 'acme',
            scope: 'admin',
            user_id: 'u-owner',
            email: 'owner@siembox.local',
            role: 'owner',
            is_demo: false,
            bootstrap_owner: true,
          }}
          isDemo={false}
          onClose={vi.fn()}
        />
        <OverlayHost />
      </>,
    );

    const roleSelect = await screen.findByRole('combobox', {
      name: /Role for admin@siembox\.local/i,
    });
    expect(roleSelect).toHaveAttribute('data-agent-confirm', 'Change RBAC role for admin@siembox.local');

    const selects = (await window.__SIEMBOX_AGENT__!.query({ kind: 'select' })) as Array<{
      ref: string;
      label?: string;
    }>;
    const adminRoleHit = selects.find((s) =>
      String(s.label ?? '').includes('Role for admin@siembox.local'),
    );
    expect(adminRoleHit).toBeTruthy();

    const actRes = await window.__SIEMBOX_AGENT__!.act({
      steps: [{ ref: adminRoleHit!.ref, action: 'setValue', args: ['analyst'] }],
    });
    expect(actRes.ok).toBe(false);
    expect(actRes.error?.message).toMatch(/Needs a person/i);
    expect(patchCalls).toHaveLength(0);

    // Human pointer selection still works normally
    fireEvent.click(roleSelect);
    fireEvent.click(await screen.findByRole('option', { name: /analyst/i }));
    await waitFor(() => {
      expect(patchCalls).toEqual([
        { path: '/api/v1/admin/users/u-admin', body: { role: 'analyst' } },
      ]);
    });

    unmountAgent();
  });

  it('guards SetupWizardModal Step 3 Add user against unconfirmed Agent Bridge act() while allowing human submit', async () => {
    const createUserCalls: Array<{ email: string; role: string }> = [];
    const nowNs = 1764350000000000000;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const rawUrl =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(rawUrl, 'http://localhost');
      const method = (init?.method ?? 'GET').toUpperCase();
      const json = (payload: unknown) =>
        new Response(JSON.stringify(payload), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });

      if (url.pathname === '/api/v1/settings') {
        return json({
          tenant_settings: {
            tenant_id: 'acme',
            workspace_name: 'Acme',
            onboarding_completed: false,
            retention_logs_days: 30,
            retention_spans_days: 30,
            retention_metrics_days: 90,
            quota_bytes: 10 * 1024 * 1024 * 1024,
            platform_quota_bytes: 50 * 1024 * 1024 * 1024,
            updated_at: nowNs,
          },
          instance_settings: {
            storage_backend: 'local',
            s3_endpoint: '',
            s3_region: 'auto',
            s3_bucket: '',
            s3_prefix: '',
            s3_path_style: true,
            object_cache_bytes: 1024 * 1024 * 1024,
            has_s3_credentials: false,
            updated_at: nowNs,
          },
          can_manage_storage: true,
          active_backend: 'local',
        });
      }
      if (url.pathname === '/api/v1/integrations') return json({ integrations: [] });
      if (url.pathname === '/api/v1/admin/users' && method === 'GET') {
        return json({
          users: [
            { id: 'u-owner', tenant_id: 'acme', email: 'owner@acme.dev', role: 'owner', created_at: nowNs },
          ],
        });
      }
      if (url.pathname === '/api/v1/admin/users' && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { email: string; role: string };
        createUserCalls.push({ email: body.email, role: body.role });
        return json({
          user: { id: 'u-new', tenant_id: 'acme', email: body.email, role: body.role, created_at: nowNs },
        });
      }
      return json({});
    });
    vi.stubGlobal('fetch', fetchMock);

    const unmountAgent = mountConsoleAgent({
      context: { view: 'posture', isDemo: false },
    });

    const api = new SiemboxApiClient();
    render(
      <SetupWizardModal
        open={true}
        api={api}
        principal={{
          tenant_id: 'acme',
          scope: 'admin',
          user_id: 'u-owner',
          email: 'owner@acme.dev',
          role: 'owner',
          is_demo: false,
          bootstrap_owner: true,
        }}
        isDemo={false}
        onClose={vi.fn()}
        onComplete={vi.fn()}
      />,
    );

    const step3Tab = await screen.findByTestId('wizard-step-tab-3');
    fireEvent.click(step3Tab);
    const emailInput = await screen.findByLabelText('Wizard User Email');
    const pwInput = screen.getByLabelText('Wizard User Password');
    fireEvent.change(emailInput, { target: { value: 'new-analyst@acme.dev' } });
    fireEvent.change(pwInput, { target: { value: 'SecurePass123!' } });

    const addBtn = screen.getByRole('button', { name: 'Add' });
    expect(addBtn).toHaveAttribute('data-agent-confirm', 'Create workspace user');

    const actRes = await window.__SIEMBOX_AGENT__!.act({
      steps: [{ ref: 'Add', action: 'press' }],
    });
    expect(actRes.ok).toBe(false);
    expect(actRes.error?.message).toMatch(/Needs a person/i);
    expect(createUserCalls).toHaveLength(0);

    fireEvent.click(addBtn);
    await waitFor(() => {
      expect(createUserCalls).toEqual([{ email: 'new-analyst@acme.dev', role: 'analyst' }]);
    });

    unmountAgent();
  });

  it('guards SettingsModal Connect Repository Provider & Connect Cloud Provider against unconfirmed Agent Bridge act() while allowing human submit', async () => {
    const createIntegrationCalls: Array<{ provider: string; name: string }> = [];
    const nowNs = 1764350000000000000;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const rawUrl =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(rawUrl, 'http://localhost');
      const method = (init?.method ?? 'GET').toUpperCase();
      const json = (payload: unknown) =>
        new Response(JSON.stringify(payload), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });

      if (url.pathname === '/api/v1/integrations' && method === 'GET') {
        return json({ integrations: [] });
      }
      if (url.pathname === '/api/v1/integrations' && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { provider: string; name: string };
        createIntegrationCalls.push({ provider: body.provider, name: body.name });
        return json({
          integration: {
            id: `int-${createIntegrationCalls.length}`,
            tenant_id: 'acme',
            provider: body.provider,
            name: body.name,
            status: 'connected',
            config: {},
            selected: [],
            discovered: [],
            has_secret: false,
            has_r2_keys: false,
            created_at: nowNs,
            updated_at: nowNs,
          },
        });
      }
      return json({});
    });
    vi.stubGlobal('fetch', fetchMock);

    const unmountAgent = mountConsoleAgent({
      context: { view: 'posture', isDemo: false },
    });

    const api = new SiemboxApiClient();
    render(
      <>
        <SettingsModal
          open={true}
          initialSection="repos"
          api={api}
          principal={{
            tenant_id: 'acme',
            scope: 'admin',
            user_id: 'u-owner',
            email: 'owner@acme.dev',
            role: 'owner',
            is_demo: false,
            bootstrap_owner: true,
          }}
          isDemo={false}
          onClose={vi.fn()}
        />
        <OverlayHost />
      </>,
    );

    const repoNameInput = await screen.findByLabelText('Repo Integration Name');
    fireEvent.change(repoNameInput, { target: { value: 'Acme GitHub Org' } });

    const connectRepoBtn = screen.getByRole('button', { name: 'Connect Repository Provider' });
    expect(connectRepoBtn).toHaveAttribute('data-agent-confirm', 'Connect repository provider');

    const repoActRes = await window.__SIEMBOX_AGENT__!.act({
      steps: [{ ref: 'Connect Repository Provider', action: 'press' }],
    });
    expect(repoActRes.ok).toBe(false);
    expect(repoActRes.error?.message).toMatch(/Needs a person/i);
    expect(createIntegrationCalls).toHaveLength(0);

    fireEvent.click(connectRepoBtn);
    await waitFor(() => {
      expect(createIntegrationCalls).toEqual([{ provider: 'github', name: 'Acme GitHub Org' }]);
    });

    fireEvent.click(screen.getByTestId('settings-tab-cloud'));
    const cloudNameInput = await screen.findByLabelText('Cloud Integration Name');
    fireEvent.change(cloudNameInput, { target: { value: 'AWS Prod eu-west-1' } });

    const connectCloudBtn = screen.getByRole('button', { name: 'Connect Cloud Provider' });
    expect(connectCloudBtn).toHaveAttribute('data-agent-confirm', 'Connect cloud provider');

    const cloudActRes = await window.__SIEMBOX_AGENT__!.act({
      steps: [{ ref: 'Connect Cloud Provider', action: 'press' }],
    });
    expect(cloudActRes.ok).toBe(false);
    expect(cloudActRes.error?.message).toMatch(/Needs a person/i);
    expect(createIntegrationCalls).toHaveLength(1);

    fireEvent.click(connectCloudBtn);
    await waitFor(() => {
      expect(createIntegrationCalls).toEqual([
        { provider: 'github', name: 'Acme GitHub Org' },
        { provider: 'aws', name: 'AWS Prod eu-west-1' },
      ]);
    });

    unmountAgent();
  });

  it('redirects SiemView initialTab="webhooks" to Settings -> Alerts and guards Add Webhook against unconfirmed Agent Bridge act() while allowing human submit', async () => {
    const createWebhookCalls: Array<{ name: string; url: string }> = [];
    const nowNs = 1764350000000000000;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const rawUrl =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const url = new URL(rawUrl, 'http://localhost');
      const method = (init?.method ?? 'GET').toUpperCase();
      const json = (payload: unknown) =>
        new Response(JSON.stringify(payload), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });

      if (url.pathname === '/api/v1/siem/signals') return json({ signals: [] });
      if (url.pathname === '/api/v1/siem/mitre') return json({ tactics: [] });
      if (url.pathname === '/api/v1/siem/entities') return json({ entities: [] });
      if (url.pathname === '/api/v1/siem/rules') return json({ rules: [] });
      if (url.pathname === '/api/v1/siem/cases') return json({ cases: [] });
      if (url.pathname === '/api/v1/admin/webhooks' && method === 'GET') {
        return json({ webhooks: [] });
      }
      if (url.pathname === '/api/v1/admin/webhooks' && method === 'POST') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { name: string; url: string };
        createWebhookCalls.push({ name: body.name, url: body.url });
        return json({
          webhook: {
            id: 'wh-new',
            tenant_id: 'acme',
            name: body.name,
            provider: 'slack',
            url: body.url,
            min_severity: 'high',
            events: ['attack_story'],
            enabled: true,
            created_at: nowNs,
          },
        });
      }
      return json({});
    });
    vi.stubGlobal('fetch', fetchMock);

    const unmountAgent = mountConsoleAgent({
      context: { view: 'siem', isDemo: false },
    });

    const api = new SiemboxApiClient();
    const onOpenSettings = vi.fn();
    const { unmount: unmountSiem } = render(
      <SiemView
        api={api}
        isDemo={false}
        initialTab="webhooks"
        onJumpToTrace={vi.fn()}
        onPivotExplorer={vi.fn()}
        onOpenSettings={onOpenSettings}
      />,
    );
    await waitFor(() => {
      expect(onOpenSettings).toHaveBeenCalledWith('alerts');
    });
    unmountSiem();

    render(
      <>
        <SettingsModal
          open={true}
          initialSection="alerts"
          api={api}
          principal={{
            tenant_id: 'acme',
            scope: 'admin',
            user_id: 'u-owner',
            email: 'owner@acme.dev',
            role: 'owner',
            is_demo: false,
            bootstrap_owner: true,
          }}
          isDemo={false}
          onClose={vi.fn()}
        />
        <OverlayHost />
      </>,
    );

    const whNameInput = await screen.findByLabelText('Settings Webhook Name');
    const whUrlInput = screen.getByLabelText('Settings Webhook URL');
    fireEvent.change(whNameInput, { target: { value: 'SOC Slack' } });
    fireEvent.change(whUrlInput, { target: { value: 'https://hooks.slack.com/services/T0/B0/XX' } });

    const addWebhookBtn = screen.getByRole('button', { name: 'Add Webhook' });
    expect(addWebhookBtn).toHaveAttribute('data-agent-confirm', 'Create alert webhook');

    const actRes = await window.__SIEMBOX_AGENT__!.act({
      steps: [{ ref: 'Add Webhook', action: 'press' }],
    });
    expect(actRes.ok).toBe(false);
    expect(actRes.error?.message).toMatch(/Needs a person/i);
    expect(createWebhookCalls).toHaveLength(0);

    fireEvent.click(addWebhookBtn);
    await waitFor(() => {
      expect(createWebhookCalls).toEqual([
        { name: 'SOC Slack', url: 'https://hooks.slack.com/services/T0/B0/XX' },
      ]);
    });

    unmountAgent();
  });
});
