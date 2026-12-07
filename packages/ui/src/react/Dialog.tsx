import React, { useEffect, useRef } from 'react';
import {
  Dialog as UiDialog,
  DialogBackdrop as UiDialogBackdrop,
  DialogClose,
  DialogContent as UiDialogContent,
  DialogDescription,
  DialogShortcut,
  DialogTitle,
  DialogTrigger,
  createDialogController,
  type DialogApi,
  type DialogBackdropState,
  type DialogCloseActionDetails,
  type DialogCloseProps,
  type DialogCloseState,
  type DialogContentProps,
  type DialogContentState,
  type DialogController,
  type DialogDismissAttemptDetails,
  type DialogDismissReason,
  type DialogFinalFocus,
  type DialogInitialFocus,
  type DialogOpenChangeDetails,
  type DialogOpenChangeReason,
  type DialogOptions,
  type DialogPayloadChangeReason,
  type DialogPrimitive,
  type DialogProps,
  type DialogSharedOptions,
  type DialogShortcutProps,
  type DialogShortcutState,
  type DialogTriggerProps,
  type DialogTriggerState,
} from '@ui-sdk/react/dialog';
import {
  Drawer as UiDrawer,
  DrawerBackdrop as UiDrawerBackdrop,
  DrawerClose,
  DrawerContent as UiDrawerContent,
  DrawerDescription,
  DrawerHandle,
  DrawerOutlet,
  DrawerShortcut,
  DrawerTitle,
  DrawerTrigger,
  createDrawerController,
  sheetPhysics,
  type DrawerApi,
  type DrawerBackdropState,
  type DrawerContentProps,
  type DrawerContentState,
  type DrawerController,
  type DrawerDismissAttemptDetails,
  type DrawerDismissReason,
  type DrawerDriver,
  type DrawerHandleState,
  type DrawerKeyframes,
  type DrawerOpenChangeReason,
  type DrawerOptions,
  type DrawerOutletProps,
  type DrawerOutletState,
  type DrawerPayloadChangeReason,
  type DrawerPrimitive,
  type DrawerProps as UiDrawerProps,
  type DrawerSide,
  type DrawerSnapPointChangeReason,
  type DrawerTriggerProps,
  type SheetPhysics,
  type SnapPoint,
} from '@ui-sdk/react/drawer';
import {
  AlertDialog as UiAlertDialog,
  AlertDialogBackdrop as UiAlertDialogBackdrop,
  AlertDialogClose as UiAlertDialogClose,
  AlertDialogContent as UiAlertDialogContent,
  AlertDialogDescription,
  AlertDialogShortcut,
  AlertDialogTitle,
  AlertDialogTrigger,
  confirm,
  createAlertDialogController,
  createConfirm,
  type AlertDialogBackdropState,
  type AlertDialogCloseActionDetails,
  type AlertDialogCloseProps,
  type AlertDialogCloseState,
  type AlertDialogContentProps,
  type AlertDialogContentState,
  type AlertDialogController,
  type AlertDialogOpenChangeReason,
  type AlertDialogOptions,
  type AlertDialogPayloadChangeReason,
  type AlertDialogPrimitive,
  type AlertDialogProps,
  type AlertDialogShortcutProps,
  type AlertDialogShortcutState,
  type AlertDialogTriggerProps,
  type AlertDialogTriggerState,
  type ConfirmEntry,
  type ConfirmOptions,
} from '@ui-sdk/react/alert-dialog';

const FOCUSABLE_SELECTOR =
  'input:not([disabled]):not([type="hidden"]), textarea:not([disabled]), select:not([disabled]), button:not([disabled]), a[href], [tabindex]:not([tabindex="-1"]):not([disabled])';

// Track active dialog stack and original non-dialog focus so nested or chained modals
// always restore focus cleanly when useDialogFocusTrap is used directly.
const openDialogStack: Array<React.RefObject<HTMLDivElement | null>> = [];
let rootPreDialogFocus: HTMLElement | null = null;

function isTopDialog(containerRef: React.RefObject<HTMLDivElement | null>): boolean {
  return (
    openDialogStack.length === 0 ||
    openDialogStack[openDialogStack.length - 1] === containerRef
  );
}

/**
 * Legacy focus-trap hook kept exported for backward compatibility.
 */
export function useDialogFocusTrap(
  open: boolean,
  containerRef: React.RefObject<HTMLDivElement | null>,
): void {
  const prevFocusRef = useRef<HTMLElement | null>(null);
  const fallbackFocusRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);

  if (open && !wasOpenRef.current && typeof document !== 'undefined') {
    const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    prevFocusRef.current = active;
    if (active && active !== document.body && !active.closest('[role="dialog"]')) {
      rootPreDialogFocus = active;
    }
    fallbackFocusRef.current = rootPreDialogFocus;
  }
  wasOpenRef.current = open;

  useEffect(() => {
    if (!open) return;

    openDialogStack.push(containerRef);

    const raf = window.requestAnimationFrame(() => {
      const root = containerRef.current;
      if (!root) return;
      if (root.contains(document.activeElement)) return;
      const auto = root.querySelector<HTMLElement>('[autofocus]');
      const first = auto ?? root.querySelector<HTMLElement>(FOCUSABLE_SELECTOR) ?? root;
      first.focus({ preventScroll: true });
    });

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Tab' || !containerRef.current || !isTopDialog(containerRef)) return;
      const focusables = Array.from(
        containerRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
      ).filter((el) => {
        if (el.closest('[hidden], [inert], [aria-hidden="true"]')) return false;
        const style = window.getComputedStyle(el);
        return style.display !== 'none' && style.visibility !== 'hidden';
      });
      if (focusables.length === 0) {
        e.preventDefault();
        containerRef.current.focus();
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = document.activeElement;
      if (e.shiftKey) {
        if (active === first || !containerRef.current.contains(active)) {
          e.preventDefault();
          last.focus();
        }
      } else if (active === last || !containerRef.current.contains(active)) {
        e.preventDefault();
        first.focus();
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.cancelAnimationFrame(raf);
      window.removeEventListener('keydown', onKeyDown);
      const stackIdx = openDialogStack.lastIndexOf(containerRef);
      if (stackIdx >= 0) {
        openDialogStack.splice(stackIdx, 1);
      }
      const prev = prevFocusRef.current;
      const fallback = fallbackFocusRef.current;
      const target =
        prev && document.contains(prev)
          ? prev
          : fallback && document.contains(fallback)
          ? fallback
          : null;
      if (openDialogStack.length === 0) {
        rootPreDialogFocus = null;
        target?.focus({ preventScroll: true });
      } else if (target && target.closest('[role="dialog"]')) {
        target.focus({ preventScroll: true });
      }
    };
  }, [open, containerRef]);
}

export interface ModalProps {
  open: boolean;
  onClose: () => void;
  ariaLabel: string;
  required?: boolean;
  width?: string;
  initialFocus?: DialogInitialFocus;
  className?: string;
  container?: Element | DocumentFragment | null;
  children: React.ReactNode;
}

/**
 * Centered modal dialog backed by `@ui-sdk/react/dialog`.
 * Renders into `document.body` by default so dialog content never sits inside an ancestor `<form>`.
 */
export function Modal({
  open,
  onClose,
  ariaLabel,
  required = false,
  width = 'min(520px, 94vw)',
  initialFocus,
  className = '',
  container,
  children,
}: ModalProps) {
  const dialogController = React.useMemo(() => createDialogController(), []);
  const openRef = React.useRef(open);
  openRef.current = open;

  React.useLayoutEffect(() => {
    if (open && !dialogController.isOpen()) {
      dialogController.setOpen(true);
    } else if (!open && dialogController.isOpen()) {
      dialogController.setOpen(false);
    }
  }, [open, dialogController]);

  const resolvedContainer =
    container !== undefined ? container : typeof document !== 'undefined' ? document.body : undefined;

  return (
    <UiDialog
      controller={dialogController}
      defaultOpen={open}
      modal={true}
      dismissible={!required}
      closeOnOutsidePress={!required}
      container={resolvedContainer}
      onOpenChange={(nextOpen, details) => {
        if (!nextOpen) {
          if (required && openRef.current) {
            details.cancel();
            return;
          }
          if (openRef.current) {
            onClose();
          }
        }
      }}
    >
      <UiDialogBackdrop className="sbx-backdrop sbx-modal-backdrop" />
      <UiDialogContent
        aria-label={ariaLabel}
        initialFocus={initialFocus}
        className={`sbx-modal sbx-modal-panel ${className}`.trim()}
        style={{ width }}
        container={resolvedContainer}
      >
        <DialogTitle className="sr-only">{ariaLabel}</DialogTitle>
        {children}
      </UiDialogContent>
    </UiDialog>
  );
}

export interface DrawerProps {
  open: boolean;
  onClose: () => void;
  ariaLabel: string;
  side?: 'left' | 'bottom';
  container?: Element | DocumentFragment | null;
  children: React.ReactNode;
}

/**
 * Slide sheet drawer backed by `@ui-sdk/react/drawer` with SIEMbox's default `side = 'left'`.
 */
export function Drawer({
  open,
  onClose,
  ariaLabel,
  side = 'left',
  container,
  children,
}: DrawerProps) {
  const drawerController = React.useMemo(() => createDrawerController(), []);
  const openRef = React.useRef(open);
  openRef.current = open;

  React.useLayoutEffect(() => {
    if (open && !drawerController.isOpen()) {
      drawerController.setOpen(true);
    } else if (!open && drawerController.isOpen()) {
      drawerController.setOpen(false);
    }
  }, [open, drawerController]);

  const resolvedContainer =
    container !== undefined ? container : typeof document !== 'undefined' ? document.body : undefined;

  return (
    <UiDrawer
      controller={drawerController}
      defaultOpen={open}
      side={side}
      modal={true}
      dismissible={true}
      closeOnOutsidePress={true}
      container={resolvedContainer}
      onOpenChange={(nextOpen) => {
        if (!nextOpen && openRef.current) {
          onClose();
        }
      }}
    >
      <UiDrawerBackdrop className="sbx-backdrop sbx-drawer-backdrop" />
      <UiDrawerContent
        aria-label={ariaLabel}
        className={`sbx-drawer sbx-drawer-${side}`}
        container={resolvedContainer}
      >
        <DrawerTitle className="sr-only">{ariaLabel}</DrawerTitle>
        {children}
      </UiDrawerContent>
    </UiDrawer>
  );
}

export function AlertDialog({
  container,
  ...props
}: AlertDialogProps): React.JSX.Element {
  const resolvedContainer =
    container !== undefined ? container : typeof document !== 'undefined' ? document.body : undefined;
  return <UiAlertDialog container={resolvedContainer} {...props} />;
}

export function AlertDialogBackdrop({
  className,
  ...props
}: React.ComponentProps<typeof UiAlertDialogBackdrop>): React.JSX.Element | null {
  return (
    <UiAlertDialogBackdrop
      {...props}
      className={['sbx-backdrop sbx-modal-backdrop', className].filter(Boolean).join(' ')}
    />
  );
}

export function AlertDialogContent({
  container,
  className,
  ...props
}: React.ComponentProps<typeof UiAlertDialogContent>): React.JSX.Element | null {
  const resolvedContainer =
    container !== undefined ? container : typeof document !== 'undefined' ? document.body : undefined;
  return (
    <UiAlertDialogContent
      {...props}
      container={resolvedContainer}
      className={['sbx-modal sbx-alert-dialog', className].filter(Boolean).join(' ')}
    />
  );
}

export type SiemboxAlertDialogCloseProps = React.ComponentProps<typeof UiAlertDialogClose> & {
  'data-agent-confirm'?: string;
};

export function AlertDialogClose({
  value,
  children,
  'data-agent-confirm': agentConfirm,
  ...props
}: SiemboxAlertDialogCloseProps): React.JSX.Element | null {
  const resolvedConfirm =
    agentConfirm !== undefined
      ? agentConfirm
      : value === 'confirm'
      ? typeof children === 'string' && children.trim()
        ? children.trim()
        : 'Confirm destructive action'
      : undefined;

  return (
    <UiAlertDialogClose
      {...props}
      value={value}
      {...(resolvedConfirm ? { 'data-agent-confirm': resolvedConfirm } : {})}
    >
      {children}
    </UiAlertDialogClose>
  );
}

export {
  UiDialog as Dialog,
  UiDialogBackdrop as DialogBackdrop,
  DialogClose,
  UiDialogContent as DialogContent,
  DialogDescription,
  DialogShortcut,
  DialogTitle,
  DialogTrigger,
  createDialogController,
  UiDrawer as DrawerRoot,
  UiDrawerBackdrop as DrawerBackdrop,
  DrawerClose,
  UiDrawerContent as DrawerContent,
  DrawerDescription,
  DrawerHandle,
  DrawerOutlet,
  DrawerShortcut,
  DrawerTitle,
  DrawerTrigger,
  createDrawerController,
  sheetPhysics,
  AlertDialogDescription,
  AlertDialogShortcut,
  AlertDialogTitle,
  AlertDialogTrigger,
  confirm,
  createAlertDialogController,
  createConfirm,
};

export type {
  AlertDialogBackdropState,
  AlertDialogCloseActionDetails,
  AlertDialogCloseProps,
  AlertDialogCloseState,
  AlertDialogContentProps,
  AlertDialogContentState,
  AlertDialogController,
  AlertDialogOpenChangeReason,
  AlertDialogOptions,
  AlertDialogPayloadChangeReason,
  AlertDialogPrimitive,
  AlertDialogProps,
  AlertDialogShortcutProps,
  AlertDialogShortcutState,
  AlertDialogTriggerProps,
  AlertDialogTriggerState,
  ConfirmEntry,
  ConfirmOptions,
  DialogApi,
  DialogBackdropState,
  DialogCloseActionDetails,
  DialogCloseProps,
  DialogCloseState,
  DialogContentProps,
  DialogContentState,
  DialogController,
  DialogDismissAttemptDetails,
  DialogDismissReason,
  DialogFinalFocus,
  DialogInitialFocus,
  DialogOpenChangeDetails,
  DialogOpenChangeReason,
  DialogOptions,
  DialogPayloadChangeReason,
  DialogPrimitive,
  DialogProps,
  DialogSharedOptions,
  DialogShortcutProps,
  DialogShortcutState,
  DialogTriggerProps,
  DialogTriggerState,
  DrawerApi,
  DrawerBackdropState,
  DrawerContentProps,
  DrawerContentState,
  DrawerController,
  DrawerDismissAttemptDetails,
  DrawerDismissReason,
  DrawerDriver,
  DrawerHandleState,
  DrawerKeyframes,
  DrawerOpenChangeReason,
  DrawerOptions,
  DrawerOutletProps,
  DrawerOutletState,
  DrawerPayloadChangeReason,
  DrawerPrimitive,
  DrawerSide,
  DrawerSnapPointChangeReason,
  DrawerTriggerProps,
  SheetPhysics,
  SnapPoint,
  UiDrawerProps,
};
