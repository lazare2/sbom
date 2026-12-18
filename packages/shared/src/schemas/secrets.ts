import { z } from "zod";

/** The gitleaks build the server image carries. The admin page compares the found one with it. */
export const GITLEAKS_PINNED_VERSION = "8.30.1";

/** Whether the server found the gitleaks program, and which version it is. */
export interface GitleaksStatus {
  found: boolean;
  /** Where it was found, or null. */
  path: string | null;
  /** As `gitleaks version` printed it, without a leading "v". Null when it could not be run. */
  version: string | null;
  /** The version this release was built with. */
  pinnedVersion: string;
  /** Why it was not found or could not be run, in plain words. */
  problem: string | null;
}

/** Administration -> Security -> Secret Scanning. */
export interface SecretScanningSettings {
  enabled: boolean;
  gitleaks: GitleaksStatus;
}

export const setSecretScanningSchema = z.object({
  enabled: z.boolean(),
});
export type SetSecretScanning = z.infer<typeof setSecretScanningSchema>;
