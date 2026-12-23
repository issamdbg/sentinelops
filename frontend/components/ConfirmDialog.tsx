"use client";

import type { ReactNode } from "react";
import { AlertTriangle, ShieldQuestion } from "lucide-react";

import { Button } from "./Button";
import { Modal } from "./Modal";

export interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  tone?: "danger" | "primary";
  loading?: boolean;
  onConfirm: () => void;
  onClose: () => void;
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  tone = "danger",
  loading = false,
  onConfirm,
  onClose,
}: ConfirmDialogProps) {
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      size="sm"
      dismissible={!loading}
      icon={
        tone === "danger" ? (
          <AlertTriangle className="h-4 w-4 text-rose-400" aria-hidden="true" />
        ) : (
          <ShieldQuestion className="h-4 w-4 text-indigo-300" aria-hidden="true" />
        )
      }
      footer={
        <>
          <Button
            variant="outline"
            onClick={onClose}
            disabled={loading}
            data-autofocus={tone === "danger" ? true : undefined}
          >
            {cancelLabel}
          </Button>
          <Button
            variant={tone === "danger" ? "danger" : "primary"}
            onClick={onConfirm}
            loading={loading}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className="text-sm leading-relaxed text-slate-300">{description}</div>
    </Modal>
  );
}
