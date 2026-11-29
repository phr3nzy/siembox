import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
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

describe('Custom Native Replacement Components & Motion Physics', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    resetTooltipWarmState();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('Select supports pointer origin-aware open, keyboard 0ms snap, arrow navigation, type-ahead, and Escape', () => {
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
    const trigger = screen.getByRole('combobox', { name: 'Time Range' });
    const listbox = screen.getByRole('listbox', { hidden: true });

    expect(trigger).toHaveAttribute('aria-expanded', 'false');
    expect(listbox).toHaveAttribute('data-align', 'right');
    expect(listbox).toHaveAttribute('data-open', 'false');

    // Keyboard open snaps in 0ms (`data-instant="true"`)
    fireEvent.keyDown(trigger, { key: 'ArrowDown' });
    expect(trigger).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByRole('listbox', { name: 'Time Range' })).toHaveAttribute('data-open', 'true');
    expect(listbox).toHaveAttribute('data-instant', 'true');

    // ArrowDown -> End -> Enter selects "All Time"
    fireEvent.keyDown(trigger, { key: 'End' });
    fireEvent.keyDown(trigger, { key: 'Enter' });
    expect(trigger).toHaveTextContent('All Time');
    expect(trigger).toHaveAttribute('aria-expanded', 'false');

    // Pointer click opens with animated transition (`data-instant="false"`) and closes on outside pointerdown
    fireEvent.click(trigger);
    expect(listbox).toHaveAttribute('data-open', 'true');
    expect(listbox).toHaveAttribute('data-instant', 'false');

    fireEvent.pointerDown(screen.getByTestId('outside'));
    expect(trigger).toHaveAttribute('aria-expanded', 'false');

    // Escape closes without changing value
    fireEvent.keyDown(trigger, { key: 'ArrowDown' });
    fireEvent.keyDown(trigger, { key: 'Home' });
    fireEvent.keyDown(trigger, { key: 'Escape' });
    expect(trigger).toHaveAttribute('aria-expanded', 'false');
    expect(trigger).toHaveTextContent('All Time');
  });

  it('Switch toggles via click, label click, and Enter key with accessible role="checkbox"', () => {
    function Harness() {
      const [checked, setChecked] = useState(true);
      return <Switch checked={checked} onChange={setChecked} label="Overlay p95 / p99 Quantiles" />;
    }

    render(<Harness />);
    const cb = screen.getByRole('checkbox', { name: /Overlay p95/i });
    expect(cb).toHaveAttribute('aria-checked', 'true');

    fireEvent.click(cb);
    expect(cb).toHaveAttribute('aria-checked', 'false');

    fireEvent.click(screen.getByText('Overlay p95 / p99 Quantiles'));
    expect(cb).toHaveAttribute('aria-checked', 'true');

    fireEvent.keyDown(cb, { key: 'Enter' });
    expect(cb).toHaveAttribute('aria-checked', 'false');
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
    fireEvent.mouseEnter(btnA);
    expect(tooltips[0]).toHaveAttribute('data-open', 'false');
    act(() => {
      vi.advanceTimersByTime(400);
    });
    expect(tooltips[0]).toHaveAttribute('data-open', 'true');
    expect(tooltips[0]).toHaveAttribute('data-instant', 'false');

    // Leave A -> immediately hover B opens in 0ms (`data-instant="true"`)
    fireEvent.mouseLeave(btnA);
    fireEvent.mouseEnter(btnB);
    expect(tooltips[1]).toHaveAttribute('data-open', 'true');
    expect(tooltips[1]).toHaveAttribute('data-instant', 'true');
  });

  it('Modal and Drawer honor Escape dismissal unless modal is required', () => {
    const onCloseReq = vi.fn();
    const { rerender } = render(
      <Modal open required onClose={onCloseReq} ariaLabel="Auth Gate">
        <div>Locked</div>
      </Modal>
    );
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onCloseReq).not.toHaveBeenCalled();

    const onCloseFree = vi.fn();
    rerender(
      <Modal open required={false} onClose={onCloseFree} ariaLabel="Auth Gate">
        <div>Unlocked</div>
      </Modal>
    );
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onCloseFree).toHaveBeenCalledTimes(1);

    const onCloseDrawer = vi.fn();
    render(
      <Drawer open onClose={onCloseDrawer} ariaLabel="Nav Drawer">
        <div>Nav Items</div>
      </Drawer>
    );
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onCloseDrawer).toHaveBeenCalledTimes(1);
  });

  it('ToastHost shows notifications, pauses on document.hidden, and supports manual dismiss', () => {
    render(<ToastHost />);
    act(() => {
      toast.success('Rule saved', 1000);
    });
    expect(screen.getByText('Rule saved')).toBeInTheDocument();

    // Simulate hidden tab
    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    fireEvent(document, new Event('visibilitychange'));
    act(() => {
      vi.advanceTimersByTime(2500);
    });
    expect(screen.getByText('Rule saved')).toBeInTheDocument();

    // Dismiss manually
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss notification' }));
    expect(screen.queryByText('Rule saved')).not.toBeInTheDocument();

    Object.defineProperty(document, 'hidden', { configurable: true, value: false });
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

    const origInnerHeight = window.innerHeight;
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: 800 });
    render(<Harness />);

    const trigger = screen.getByRole('combobox', { name: 'Rollup Step' });
    const root = trigger.parentElement!;
    vi.spyOn(root, 'getBoundingClientRect').mockReturnValue({
      top: 740,
      bottom: 770,
      left: 20,
      right: 120,
      width: 100,
      height: 30,
      x: 20,
      y: 740,
      toJSON: () => ({}),
    });

    fireEvent.click(trigger);
    const menu = screen.getByRole('listbox', { name: 'Rollup Step' });
    expect(menu).toHaveAttribute('data-side', 'top');

    // Repeated '1' cycles from '10s step' to '1m step'
    fireEvent.keyDown(trigger, { key: '1' });
    fireEvent.keyDown(trigger, { key: '1' });
    fireEvent.keyDown(trigger, { key: 'Enter' });
    expect(trigger).toHaveTextContent('1m step');

    Object.defineProperty(window, 'innerHeight', { configurable: true, value: origInnerHeight });
  });

  it('Tooltip attaches aria-describedby, aligns near right edge, and closes on Escape', () => {
    const origInnerWidth = window.innerWidth;
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 800 });

    render(
      <Tooltip content="Copy secret">
        <button type="button">Copy</button>
      </Tooltip>
    );

    const btn = screen.getByRole('button', { name: 'Copy' });
    const wrap = btn.parentElement!;
    vi.spyOn(wrap, 'getBoundingClientRect').mockReturnValue({
      top: 40,
      bottom: 68,
      left: 720,
      right: 785,
      width: 65,
      height: 28,
      x: 720,
      y: 40,
      toJSON: () => ({}),
    });

    fireEvent.focus(btn);
    const tip = screen.getByRole('tooltip');
    expect(tip).toHaveAttribute('data-open', 'true');
    expect(tip).toHaveAttribute('data-align', 'right');
    expect(btn).toHaveAttribute('aria-describedby', tip.id);

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.getByRole('tooltip', { hidden: true })).toHaveAttribute('data-open', 'false');
    expect(btn).not.toHaveAttribute('aria-describedby');

    Object.defineProperty(window, 'innerWidth', { configurable: true, value: origInnerWidth });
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

    render(<Harness />);
    const openModalBtn = screen.getByRole('button', { name: 'Open Modal' });
    openModalBtn.focus();
    fireEvent.click(openModalBtn);

    const first = screen.getByRole('button', { name: 'First' });
    const last = screen.getByRole('button', { name: 'Last' });
    last.focus();
    fireEvent.keyDown(window, { key: 'Tab' });
    expect(document.activeElement).toBe(first);
    fireEvent.keyDown(window, { key: 'Tab', shiftKey: true });
    expect(document.activeElement).toBe(last);

    fireEvent.click(last);
    expect(document.activeElement).toBe(openModalBtn);

    // Drawer drag + pointercancel safety + flick dismiss
    fireEvent.click(screen.getByRole('button', { name: 'Open Drawer' }));
    const drawer = screen.getByRole('dialog', { name: 'Test Drawer' });
    Object.defineProperty(drawer, 'offsetWidth', { configurable: true, value: 244 });

    // Right-click must NOT initiate drag
    fireEvent.pointerDown(drawer, { pointerId: 1, pointerType: 'mouse', button: 2, clientX: 200 });
    fireEvent.pointerMove(drawer, { pointerId: 1, clientX: 20 });
    fireEvent.pointerUp(drawer, { pointerId: 1, clientX: 20 });
    expect(screen.getByRole('dialog', { name: 'Test Drawer' })).toBeInTheDocument();

    // Pointercancel must not dismiss or throw
    fireEvent.pointerDown(drawer, { pointerId: 2, pointerType: 'touch', button: 0, clientX: 200 });
    fireEvent.pointerMove(drawer, { pointerId: 2, clientX: 50 });
    fireEvent.pointerCancel(drawer, { pointerId: 2, clientX: 50 });
    expect(screen.getByRole('dialog', { name: 'Test Drawer' })).toBeInTheDocument();

    // Leftward drag past threshold dismisses
    fireEvent.pointerDown(drawer, { pointerId: 3, pointerType: 'touch', button: 0, clientX: 200 });
    fireEvent.pointerMove(drawer, { pointerId: 3, clientX: 60 });
    fireEvent.pointerUp(drawer, { pointerId: 3, clientX: 60 });
    act(() => {
      vi.advanceTimersByTime(260);
    });
    expect(screen.queryByRole('dialog', { name: 'Test Drawer' })).not.toBeInTheDocument();
  });

  it('ToastHost stays paused when tab becomes visible while pointer is still hovering', () => {
    render(<ToastHost />);
    act(() => {
      toast.info('Syncing', 600);
    });
    const region = screen.getByRole('region', { name: 'Notifications' });
    fireEvent.mouseEnter(region);

    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    fireEvent(document, new Event('visibilitychange'));
    Object.defineProperty(document, 'hidden', { configurable: true, value: false });
    fireEvent(document, new Event('visibilitychange'));

    act(() => {
      vi.advanceTimersByTime(2000);
    });
    // Still hovered, so must NOT have auto-dismissed
    expect(screen.getByText('Syncing')).toBeInTheDocument();

    fireEvent.mouseLeave(region);
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(screen.queryByText('Syncing')).not.toBeInTheDocument();
  });
});
