// Copyright 2026 FerrisCD Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import { X } from "lucide-react";
import type { ReactNode, RefObject } from "react";
import { createPortal } from "react-dom";
import { cx } from "../utils/cx";

export interface ModalProps {
  open: boolean;
  /** id of the element holding the dialog title. */
  labelledBy: string;
  /** id of the element describing the dialog. */
  describedBy?: string;
  /** Ref to the panel: the focus trap and initial focus target. */
  dialogRef?: RefObject<HTMLDivElement | null>;
  /** Panel width utility, e.g. "max-w-lg" (default) or "max-w-2xl". */
  panelClassName?: string;
  /** Close when the dimmed backdrop is clicked (opt-in per modal). */
  onBackdropClick?: () => void;
  children: ReactNode;
}

/**
 * Dialog shell: backdrop + centred panel.
 *
 * Rendering is unchanged from the previous per-modal markup (`role="dialog"`,
 * `aria-modal`, `aria-labelledby`, `aria-describedby`, panel at `z-50`); only
 * the entrance motion is new:
 * - the backdrop fades (`motion-fade-in`),
 * - the panel scales in from 96% (`motion-scale-in`).
 *
 * Both animate `opacity`/`transform` only, run at 120–180ms, and are disabled
 * under `prefers-reduced-motion: reduce`. The backdrop is a separate layer so
 * fading it does not fade the panel with it.
 *
 * Backdrop clicks are opt-in: the command palette closes on outside clicks,
 * while the Sync/Rollback modals keep their explicit close paths.
 */
export function Modal({
  open,
  labelledBy,
  describedBy,
  dialogRef,
  panelClassName,
  onBackdropClick,
  children,
}: ModalProps) {
  if (!open) {
    return null;
  }

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby={labelledBy}
      aria-describedby={describedBy}
      className="fixed inset-0 z-50 overflow-y-auto"
    >
      <button
        type="button"
        tabIndex={-1}
        aria-hidden="true"
        data-testid="modal-backdrop"
        onClick={onBackdropClick}
        className="motion-fade-in fixed inset-0 bg-black/70 backdrop-blur-sm"
      />
      <div className="pointer-events-none relative flex min-h-full items-center justify-center p-4">
        <div
          ref={dialogRef}
          tabIndex={-1}
          className={cx(
            "pointer-events-auto motion-scale-in w-full rounded-2xl border border-line bg-surface shadow-2xl",
            panelClassName ?? "max-w-lg",
          )}
        >
          {children}
        </div>
      </div>
    </div>,
    document.body,
  );
}

export interface ModalHeaderProps {
  titleId: string;
  title: string;
  icon?: ReactNode;
  onClose: () => void;
  /** Accessible name of the close button, e.g. "Close sync modal". */
  closeLabel: string;
  closeDisabled?: boolean;
}

export function ModalHeader({
  titleId,
  title,
  icon,
  onClose,
  closeLabel,
  closeDisabled,
}: ModalHeaderProps) {
  return (
    <div className="flex items-center justify-between border-b border-line px-5 py-4">
      <div className="flex items-center gap-2">
        {icon}
        <h2 id={titleId} className="text-base font-semibold text-ink-strong">
          {title}
        </h2>
      </div>
      <button
        type="button"
        onClick={onClose}
        disabled={closeDisabled}
        aria-label={closeLabel}
        className="rounded-lg p-1 text-ink-muted transition-colors hover:bg-elevated hover:text-ink-strong"
      >
        <X className="h-4 w-4" aria-hidden="true" />
      </button>
    </div>
  );
}

export function ModalBody({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cx("space-y-4 px-5 py-5 text-sm", className)}>{children}</div>
  );
}

export function ModalFooter({ children }: { children: ReactNode }) {
  return (
    <div className="flex items-center justify-end gap-2.5 border-t border-line px-5 py-3.5">
      {children}
    </div>
  );
}
