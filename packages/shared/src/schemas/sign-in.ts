import { z } from "zod";
import { paginationQuerySchema, type Paginated } from "./common.js";

/** How someone signed in: a platform password, single sign-on, or (later) an AD password. */
export const signInMethods = ["password", "sso", "ad"] as const;
export type SignInMethod = (typeof signInMethods)[number];

/** Days the sign-in log keeps an attempt. */
export const SIGN_IN_LOG_DAYS = 90;

/** What came of an attempt. Anything but "ok" is a refusal. */
export const signInOutcomes = [
  "ok",
  "wrong_password",
  "no_password",
  "no_account",
  "inactive",
  "identity_conflict",
  "local_account",
  "unavailable",
  "locked",
  "ad_locked",
  "password_expired",
] as const;
export type SignInOutcome = (typeof signInOutcomes)[number];

export const SIGN_IN_OUTCOME_LABELS: Record<SignInOutcome, string> = {
  ok: "Signed in",
  wrong_password: "Wrong user name or password",
  no_password: "No password set",
  no_account: "No account (waiting for approval)",
  inactive: "Account switched off",
  identity_conflict: "Address belongs to another sign-in",
  local_account: "Account signs in with a password",
  unavailable: "Sign-in service did not answer",
  locked: "Too many wrong passwords (paused)",
  ad_locked: "Locked in AD",
  password_expired: "AD password expired",
};

export const SIGN_IN_METHOD_LABELS: Record<SignInMethod, string> = {
  password: "Password",
  sso: "Single sign-on",
  ad: "AD password",
};

export interface SignInEvent {
  id: string;
  at: string;
  userId: string | null;
  /** The user name typed, or the address single sign-on gave. Not proof of anything on a refusal. */
  login: string;
  method: SignInMethod;
  outcome: SignInOutcome;
  accountCreated: boolean;
  squadsAdded: string[];
  ipAddress: string | null;
}

export const signInQuerySchema = paginationQuerySchema.extend({
  search: z.string().trim().max(200).optional(),
  method: z.enum(signInMethods).optional(),
  /** "ok", "refused" (every other outcome), or "created" (sign-ins that created the account). */
  result: z.enum(["ok", "refused", "created"]).optional(),
});
export type SignInQuery = z.infer<typeof signInQuerySchema>;

export type SignInPage = Paginated<SignInEvent>;
