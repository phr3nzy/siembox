import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, act, within } from '@testing-library/react';
import { useState } from 'react';
import { Select } from '../components/Select';
import { Switch } from '../components/Switch';
import {
  Tooltip,
  getTooltipOpenDelay,
  markTooltipClosed,
  resetTooltipWarmState,
} from '../components/Tooltip';
import { Modal, Drawer } from '../components/Dialog';
import { ToastHost, toast } from '../components/ToastHost';
import { CodeEditor } from '../components/CodeEditor';
import { ExpandableSegment } from '../components/ExpandableSegment';

describe('Custom Native Replacement Components & Motion Physics', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    resetTooltipWarmState();
    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' });
  });

  afterEach(() => {
    toast.dismiss();
    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' });
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('Select supports open state, align mapping, keyboard arrow navigation, type-ahead, outside press, and Escape', () => {
    function Harness() {
      const [val, setVal] = useState('15m');
      return (
        <div>
          <span data-testid="outside">outside</span>
          <Select
            ariaLabel="Time Range"
            align="right"
            value={val}
            onChange={setVal}
            options={[
              { value: '15m', label: 'Last 15m' },
              { value: '1h', label: 'Last 1h' },
              { value: '24h', label: 'Last 24h' },
              { value: 'all', label: 'All Time' },
            ]}
          />
        </div>
      );
    }

    render(<Harness />);
    const trigger = screen.getByRole('combobox', { name: /Time Range/i });

    expect(trigger).toHaveAttribute('aria-expanded', 'false');
    expect(trigger).toHaveAttribute('data-closed', '');
    expect(screen.queryByRole('listbox', { hidden: true })).toBeNull();

    // Keyboard open immediately mounts listbox with data-open="" and data-align="end"
    fireEvent.keyDown(trigger, { key: 'ArrowDown' });
    expect(trigger).toHaveAttribute('aria-expanded', 'true');
    const listbox = screen.getByRole('listbox', { name: /Time Range/i });
    expect(listbox).toHaveAttribute('data-open', '');
    expect(listbox).toHaveAttribute('data-align', 'end');

    // End -> Enter selects "All Time"
    fireEvent.keyDown(trigger, { key: 'End' });
    fireEvent.keyDown(trigger, { key: 'Enter' });
    expect(trigger).toHaveTextContent('All Time');
    expect(trigger).toHaveAttribute('aria-expanded', 'false');

    // Pointer click opens and closes on outside pointerdown
    fireEvent.click(trigger);
    const reopened = screen.getByRole('listbox', { name: /Time Range/i });
    expect(reopened).toHaveAttribute('data-open', '');
    expect(reopened).toHaveAttribute('data-align', 'end');

    fireEvent.pointerDown(screen.getByTestId('outside'));
    expect(trigger).toHaveAttribute('aria-expanded', 'false');

    // Escape closes without changing value
    fireEvent.keyDown(trigger, { key: 'ArrowDown' });
    fireEvent.keyDown(trigger, { key: 'Home' });
    fireEvent.keyDown(trigger, { key: 'Escape' });
    expect(trigger).toHaveAttribute('aria-expanded', 'false');
    expect(trigger).toHaveTextContent('All Time');
  });

  it('Switch toggles via click and label click with accessible role="switch"', () => {
    function Harness() {
      const [checked, setChecked] = useState(true);
      return <Switch checked={checked} onChange={setChecked} label="Overlay p95 / p99 Quantiles" />;
    }

    render(<Harness />);
    const sw = screen.getByRole('switch', { name: /Overlay p95/i });
    expect(sw).toHaveAttribute('aria-checked', 'true');

    fireEvent.click(sw);
    expect(sw).toHaveAttribute('aria-checked', 'false');

    fireEvent.click(screen.getByText('Overlay p95 / p99 Quantiles'));
    expect(sw).toHaveAttribute('aria-checked', 'true');

    fireEvent.click(sw);
    expect(sw).toHaveAttribute('aria-checked', 'false');
  });

  it('Tooltip state machine enforces 400ms cold delay and 0ms warm handoff within 500ms', () => {
    expect(getTooltipOpenDelay(1000)).toBe(400);
    markTooltipClosed(1000);
    expect(getTooltipOpenDelay(1200)).toBe(0);
    expect(getTooltipOpenDelay(1600)).toBe(400);
    resetTooltipWarmState();

    render(
      <div>
        <Tooltip content="Include filter" shortcut="F">
          <button type="button">Btn A</button>
        </Tooltip>
        <Tooltip content="Exclude filter">
          <button type="button">Btn B</button>
        </Tooltip>
      </div>
    );

    const btnA = screen.getByRole('button', { name: 'Btn A' });
    const btnB = screen.getByRole('button', { name: 'Btn B' });
    const tooltips = screen.getAllByRole('tooltip', { hidden: true });

    // Cold hover on Btn A waits 400ms
    fireEvent.pointerEnter(btnA, { pointerType: 'mouse' });
    expect(tooltips[0]).toHaveAttribute('data-closed', '');
    expect(tooltips[0]).toHaveAttribute('hidden', '');
    expect(tooltips[0]).not.toHaveAttribute('data-open');
    act(() => {
      vi.advanceTimersByTime(400);
    });
    expect(tooltips[0]).toHaveAttribute('data-open', '');
    expect(tooltips[0]).not.toHaveAttribute('hidden');
    expect(tooltips[0]).not.toHaveAttribute('data-instant');
    expect(tooltips[0].querySelector('[data-slot="tooltip-arrow"]')).toBeInTheDocument();

    // Leave A -> immediately hover B opens in 0ms (`data-instant=""`)
    fireEvent.pointerLeave(btnA, { pointerType: 'mouse' });
    fireEvent.pointerEnter(btnB, { pointerType: 'mouse' });
    expect(tooltips[1]).toHaveAttribute('data-open', '');
    expect(tooltips[1]).toHaveAttribute('data-instant', '');
  });

  it('Modal and Drawer honor Escape dismissal unless modal is required', () => {
    const onCloseReq = vi.fn();
    const { rerender } = render(
      <Modal open required onClose={onCloseReq} ariaLabel="Auth Gate">
        <div>Locked</div>
      </Modal>
    );
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onCloseReq).not.toHaveBeenCalled();

    const onCloseFree = vi.fn();
    rerender(
      <Modal open required={false} onClose={onCloseFree} ariaLabel="Auth Gate">
        <div>Unlocked</div>
      </Modal>
    );
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onCloseFree).toHaveBeenCalledTimes(1);

    const onCloseDrawer = vi.fn();
    render(
      <Drawer open onClose={onCloseDrawer} ariaLabel="Nav Drawer">
        <div>Nav Items</div>
      </Drawer>
    );
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onCloseDrawer).toHaveBeenCalledTimes(1);
  });

  it('ToastHost shows notifications, pauses on document.visibilityState hidden, and supports manual dismiss', () => {
    render(<ToastHost />);
    act(() => {
      toast.success('Rule saved', 1000);
    });
    const region = screen.getByRole('region', { name: 'Notifications' });
    expect(within(region).getByText('Rule saved')).toBeInTheDocument();

    // Simulate hidden tab
    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'hidden' });
    fireEvent(document, new Event('visibilitychange'));
    act(() => {
      vi.advanceTimersByTime(2500);
    });
    expect(within(region).getByText('Rule saved')).toBeInTheDocument();

    // Dismiss manually
    fireEvent.click(within(region).getByRole('button', { name: 'Dismiss notification' }));
    expect(within(region).queryByText('Rule saved')).not.toBeInTheDocument();

    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' });
  });

  it('Select flips upward near viewport bottom and cycles type-ahead on repeated keys', () => {
    function Harness() {
      const [val, setVal] = useState('10s');
      return (
        <Select
          ariaLabel="Rollup Step"
          value={val}
          onChange={setVal}
          options={[
            { value: '10s', label: '10s step' },
            { value: '1m', label: '1m step' },
            { value: '5m', label: '5m step' },
          ]}
        />
      );
    }

    const origClientHeight = Object.getOwnPropertyDescriptor(document.documentElement, 'clientHeight');
    Object.defineProperty(document.documentElement, 'clientHeight', { configurable: true, value: 800 });
    const origClientWidth = Object.getOwnPropertyDescriptor(document.documentElement, 'clientWidth');
    Object.defineProperty(document.documentElement, 'clientWidth', { configurable: true, value: 1200 });

    render(<Harness />);

    const trigger = screen.getByRole('combobox', { name: /Rollup Step/i });
    const triggerRect = {
      top: 740,
      bottom: 770,
      left: 20,
      right: 120,
      width: 100,
      height: 30,
      x: 20,
      y: 740,
      toJSON: () => ({}),
    } as DOMRect;
    const menuRect = {
      top: 0,
      bottom: 140,
      left: 0,
      right: 176,
      width: 176,
      height: 140,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    } as DOMRect;

    vi.spyOn(HTMLElement.prototype, 'offsetWidth', 'get').mockImplementation(function (this: HTMLElement) {
      if (this.getAttribute('role') === 'listbox') return 176;
      return 0;
    });
    vi.spyOn(HTMLElement.prototype, 'offsetHeight', 'get').mockImplementation(function (this: HTMLElement) {
      if (this.getAttribute('role') === 'listbox') return 140;
      return 0;
    });
    vi.spyOn(HTMLElement.prototype, 'getClientRects').mockImplementation(function (this: HTMLElement) {
      if (this === trigger) return [triggerRect] as unknown as DOMRectList;
      if (this.getAttribute('role') === 'listbox') return [menuRect] as unknown as DOMRectList;
      return [] as unknown as DOMRectList;
    });
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (this: HTMLElement) {
      if (this === trigger) return triggerRect;
      if (this.getAttribute('role') === 'listbox') return menuRect;
      return { top: 0, bottom: 0, left: 0, right: 0, width: 0, height: 0, x: 0, y: 0, toJSON: () => ({}) } as DOMRect;
    });

    fireEvent.click(trigger);
    const menu = screen.getByRole('listbox', { name: /Rollup Step/i });
    expect(menu).toHaveAttribute('data-side', 'top');

    // Repeated '1' cycles from '10s step' to '1m step'
    fireEvent.keyDown(trigger, { key: '1' });
    fireEvent.keyDown(trigger, { key: '1' });
    fireEvent.keyDown(trigger, { key: 'Enter' });
    expect(trigger).toHaveTextContent('1m step');

    if (origClientHeight) {
      Object.defineProperty(document.documentElement, 'clientHeight', origClientHeight);
    }
    if (origClientWidth) {
      Object.defineProperty(document.documentElement, 'clientWidth', origClientWidth);
    }
  });

  it('Tooltip attaches aria-describedby, clamps near right edge, and closes on Escape', async () => {
    const origClientWidth = Object.getOwnPropertyDescriptor(document.documentElement, 'clientWidth');
    Object.defineProperty(document.documentElement, 'clientWidth', { configurable: true, value: 800 });

    render(
      <Tooltip content="Copy secret">
        <button type="button">Copy</button>
      </Tooltip>
    );

    const btn = screen.getByRole('button', { name: 'Copy' });
    const btnRect = {
      top: 40,
      bottom: 68,
      left: 720,
      right: 785,
      width: 65,
      height: 28,
      x: 720,
      y: 40,
      toJSON: () => ({}),
    } as DOMRect;
    vi.spyOn(btn, 'getClientRects').mockReturnValue([btnRect] as unknown as DOMRectList);
    vi.spyOn(btn, 'getBoundingClientRect').mockReturnValue(btnRect);

    // Flush trackInput() microtask, then switch modality to keyboard before focusing trigger
    await act(async () => {
      await Promise.resolve();
    });
    act(() => {
      fireEvent.keyDown(document, { key: 'Tab' });
      btn.focus();
      vi.advanceTimersByTime(0);
    });
    const tip = screen.getByRole('tooltip');
    expect(tip).toHaveAttribute('data-open', '');
    expect(tip).toHaveAttribute('data-align', 'center');
    expect(btn).toHaveAttribute('aria-describedby', tip.id);

    act(() => {
      fireEvent.keyDown(document, { key: 'Escape' });
      vi.advanceTimersByTime(0);
    });
    const closedTip = screen.getByRole('tooltip', { hidden: true });
    expect(closedTip).toHaveAttribute('data-closed', '');
    expect(closedTip).toHaveAttribute('hidden', '');
    expect(closedTip).not.toHaveAttribute('data-open');

    if (origClientWidth) {
      Object.defineProperty(document.documentElement, 'clientWidth', origClientWidth);
    }
  });

  it('Modal traps Tab focus and restores focus on close; Drawer handles drag and pointercancel safely', () => {
    function Harness() {
      const [modalOpen, setModalOpen] = useState(false);
      const [drawerOpen, setDrawerOpen] = useState(false);
      return (
        <div>
          <button type="button" onClick={() => setModalOpen(true)}>
            Open Modal
          </button>
          <button type="button" onClick={() => setDrawerOpen(true)}>
            Open Drawer
          </button>
          <Modal open={modalOpen} onClose={() => setModalOpen(false)} ariaLabel="Test Modal">
            <button type="button">First</button>
            <button type="button" onClick={() => setModalOpen(false)}>
              Last
            </button>
          </Modal>
          <Drawer open={drawerOpen} onClose={() => setDrawerOpen(false)} ariaLabel="Test Drawer">
            <div>Drag Area</div>
            <button type="button">Nav Item</button>
          </Drawer>
        </div>
      );
    }

    vi.spyOn(HTMLElement.prototype, 'offsetWidth', 'get').mockImplementation(function (this: HTMLElement) {
      if (this.getAttribute('data-slot') === 'drawer-content') return 244;
      return 0;
    });

    render(<Harness />);
    const openModalBtn = screen.getByRole('button', { name: 'Open Modal' });
    openModalBtn.focus();
    fireEvent.click(openModalBtn);

    const first = screen.getByRole('button', { name: 'First' });
    const last = screen.getByRole('button', { name: 'Last' });
    last.focus();
    fireEvent.keyDown(last, { key: 'Tab' });
    expect(document.activeElement).toBe(first);
    fireEvent.keyDown(first, { key: 'Tab', shiftKey: true });
    expect(document.activeElement).toBe(last);

    fireEvent.click(last);
    expect(document.activeElement).toBe(openModalBtn);

    // Drawer drag + touchcancel safety + leftward drag dismiss
    fireEvent.click(screen.getByRole('button', { name: 'Open Drawer' }));
    const drawer = screen.getByRole('dialog', { name: 'Test Drawer' });

    // Right-click must NOT initiate drag
    fireEvent.pointerDown(drawer, { pointerId: 1, pointerType: 'mouse', button: 2, clientX: 200 });
    fireEvent.pointerMove(document, { pointerId: 1, pointerType: 'mouse', clientX: 20 });
    fireEvent.pointerUp(document, { pointerId: 1, pointerType: 'mouse', clientX: 20 });
    expect(screen.getByRole('dialog', { name: 'Test Drawer' })).toBeInTheDocument();

    // Touchcancel on a sub-threshold drag must not dismiss or throw
    fireEvent.touchStart(drawer, {
      changedTouches: [{ identifier: 2, clientX: 200, clientY: 100 }],
      touches: [{ identifier: 2, clientX: 200, clientY: 100 }],
    });
    fireEvent.touchMove(drawer, {
      changedTouches: [{ identifier: 2, clientX: 170, clientY: 100 }],
      touches: [{ identifier: 2, clientX: 170, clientY: 100 }],
    });
    fireEvent.touchCancel(drawer, {
      changedTouches: [{ identifier: 2, clientX: 170, clientY: 100 }],
      touches: [],
    });
    act(() => {
      vi.advanceTimersByTime(100);
    });
    expect(screen.getByRole('dialog', { name: 'Test Drawer' })).toBeInTheDocument();

    // Leftward drag past threshold dismisses
    fireEvent.pointerDown(drawer, { pointerId: 3, pointerType: 'mouse', button: 0, clientX: 200, clientY: 100 });
    fireEvent.pointerMove(document, { pointerId: 3, pointerType: 'mouse', buttons: 1, clientX: 60, clientY: 100 });
    fireEvent.pointerUp(document, { pointerId: 3, pointerType: 'mouse', clientX: 60, clientY: 100 });
    act(() => {
      vi.advanceTimersByTime(500);
    });
    expect(screen.queryByRole('dialog', { name: 'Test Drawer' })).not.toBeInTheDocument();
  });

  it('ToastHost stays paused when tab becomes visible while pointer is still hovering', () => {
    render(<ToastHost />);
    act(() => {
      toast.info('Syncing', 600);
    });
    const region = screen.getByRole('region', { name: 'Notifications' });
    fireEvent.pointerEnter(region, { pointerType: 'mouse' });

    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'hidden' });
    fireEvent(document, new Event('visibilitychange'));
    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' });
    fireEvent(document, new Event('visibilitychange'));

    act(() => {
      vi.advanceTimersByTime(2000);
    });
    // Still hovered, so must NOT have auto-dismissed
    expect(within(region).getByText('Syncing')).toBeInTheDocument();

    fireEvent.pointerLeave(region, { pointerType: 'mouse' });
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(within(region).queryByText('Syncing')).not.toBeInTheDocument();
  });

  it('CodeEditor syntax-highlights YAML and JSON, validates JSON, and propagates edits', () => {
    function EditorHarness() {
      const [yaml, setYaml] = useState(
        'id: rule-1\nlevel: critical\nexporters:\n  otlphttp/siembox:\n    endpoint: https://app.siembox.com/v1/logs\ntags:\n  - T1190',
      );
      const [json, setJson] = useState('[{"service":"checkout-api","seq":2}]');
      return (
        <div>
          <CodeEditor ariaLabel="Rule YAML" language="yaml" value={yaml} onChange={setYaml} rows={6} />
          <CodeEditor ariaLabel="Sample JSON" language="json" value={json} onChange={setJson} rows={4} />
        </div>
      );
    }

    const { container } = render(<EditorHarness />);
    const mirrors = screen.getAllByTestId('code-editor-mirror');
    expect(mirrors).toHaveLength(2);
    expect(mirrors[0].innerHTML).toContain('tok-key');
    expect(mirrors[0].innerHTML).toContain('>otlphttp/siembox</span>');
    expect(mirrors[0].innerHTML).toContain('tok-op');
    expect(mirrors[0].innerHTML).toContain('>https://app.siembox.com/v1/logs</span>');
    expect(mirrors[0].innerHTML).not.toContain('<span class="tok-key">https</span>');
    expect(mirrors[0].innerHTML).toContain('critical');
    expect(mirrors[1].innerHTML).toContain('tok-string');
    expect(mirrors[1].innerHTML).toContain('tok-number');
    expect(screen.getByText('Valid JSON')).toBeInTheDocument();

    const jsonInput = screen.getByLabelText('Sample JSON') as HTMLTextAreaElement;
    fireEvent.change(jsonInput, { target: { value: '{broken' } });
    expect(screen.getByText('Invalid JSON')).toBeInTheDocument();
    expect(container.querySelector('.sbx-code-editor-status.is-invalid')).toBeInTheDocument();
  });

  it('ExpandableSegment reveals expanded overlay only when truncated on hover', () => {
    const { container } = render(
      <div>
        <ExpandableSegment>services/checkout/very/deep/nested/handler.go</ExpandableSegment>
        <ExpandableSegment>short</ExpandableSegment>
      </div>,
    );
    const wraps = container.querySelectorAll('.sbx-seg-wrap');
    const ell0 = wraps[0].querySelector('.sbx-seg-ellipsis') as HTMLElement;
    const ell1 = wraps[1].querySelector('.sbx-seg-ellipsis') as HTMLElement;

    Object.defineProperty(ell0, 'scrollWidth', { configurable: true, value: 320 });
    Object.defineProperty(ell0, 'clientWidth', { configurable: true, value: 140 });
    Object.defineProperty(ell1, 'scrollWidth', { configurable: true, value: 42 });
    Object.defineProperty(ell1, 'clientWidth', { configurable: true, value: 140 });

    fireEvent.mouseEnter(wraps[0]);
    expect(wraps[0]).toHaveAttribute('data-truncated', 'true');
    const expanded = document.body.querySelector('.sbx-seg-expanded');
    expect(expanded).toBeInTheDocument();
    expect(expanded).toHaveTextContent(
      'services/checkout/very/deep/nested/handler.go',
    );
    fireEvent.mouseLeave(wraps[0]);
    expect(wraps[0]).not.toHaveAttribute('data-truncated');
    expect(document.body.querySelector('.sbx-seg-expanded')).not.toBeInTheDocument();

    fireEvent.mouseEnter(wraps[1]);
    expect(wraps[1]).not.toHaveAttribute('data-truncated');
    expect(document.body.querySelector('.sbx-seg-expanded')).not.toBeInTheDocument();
  });
});
