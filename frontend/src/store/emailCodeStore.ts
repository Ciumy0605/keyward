import { create } from "zustand";
import { ApiError } from "../api/client";

/**
 * Sensitive actions confirmed with a six-digit code from the user's mailbox
 * (backend: app/verification.py). The caller passes the action as `run(code)`;
 * EmailCodeGate (mounted once in Layout) asks the server to send the code,
 * takes it from the user and calls `run`. A wrong or expired code keeps the
 * dialog open; any other outcome settles the returned promise.
 */
export type EmailCodePurpose =
  | "password_change"
  | "recovery_code"
  | "mfa_enable"
  | "mfa_disable"
  | "admin_role"
  | "admin_invite"
  | "superadmin";

export interface EmailCodeOptions<T> {
  purpose: EmailCodePurpose;
  targetUserId?: number;
  targetEmail?: string;
  /** What is being confirmed, shown in the dialog: "il cambio della password". */
  action: string;
  run: (code: string) => Promise<T>;
}

interface PendingRequest {
  options: EmailCodeOptions<unknown>;
  resolve: (value: unknown) => void;
  reject: (err: unknown) => void;
}

interface EmailCodeState {
  request: PendingRequest | null;
  withEmailCode: <T>(options: EmailCodeOptions<T>) => Promise<T>;
  settle: (outcome: { value: unknown } | { error: unknown }) => void;
}

const CANCELLED = "email-code-cancelled";

export function isEmailCodeCancel(e: unknown): boolean {
  return e instanceof Error && e.message === CANCELLED;
}

/** The server refused the code itself (wrong, expired, too many attempts). */
export function isEmailCodeError(e: unknown): boolean {
  return e instanceof ApiError && e.data?.error === "email_code";
}

export function cancelledError(): Error {
  return new Error(CANCELLED);
}

export const useEmailCodeStore = create<EmailCodeState>((set, get) => ({
  request: null,

  withEmailCode: <T>(options: EmailCodeOptions<T>) =>
    new Promise<T>((resolve, reject) => {
      // One at a time: a second request while one is open is refused, not stacked.
      if (get().request) {
        reject(new Error("Un'altra conferma via email è già in corso."));
        return;
      }
      set({
        request: {
          options: options as EmailCodeOptions<unknown>,
          resolve: resolve as (value: unknown) => void,
          reject,
        },
      });
    }),

  settle: (outcome) => {
    const req = get().request;
    set({ request: null });
    if (!req) return;
    if ("value" in outcome) req.resolve(outcome.value);
    else req.reject(outcome.error);
  },
}));

export const withEmailCode = <T>(options: EmailCodeOptions<T>) =>
  useEmailCodeStore.getState().withEmailCode(options);
