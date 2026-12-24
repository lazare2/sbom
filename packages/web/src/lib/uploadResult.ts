import type { StoredScanResult } from "@sbom/shared";
import { formatNumber } from "./format.ts";

type Counts = Pick<StoredScanResult, "componentCount" | "skippedByReason">;

const some = (n: number, one: string, many: string) => `${formatNumber(n)} ${n === 1 ? one : many}`;

/** "23 packages stored, 703 files ignored (not packages)". Ignored files are normal, not a fault. */
export function storedText({ componentCount, skippedByReason: { files } }: Counts): string {
  const stored = `${some(componentCount, "package", "packages")} stored`;
  return files === 0 ? stored : `${stored}, ${some(files, "file", "files")} ignored (not ${files === 1 ? "a package" : "packages"})`;
}

/** Entries lost because the SBOM itself is faulty. Null when there are none. */
export function problemText({ skippedByReason: { missingName, invalid } }: Counts): string | null {
  if (missingName + invalid === 0) return null;
  const reasons = [
    missingName > 0 ? `${formatNumber(missingName)} without a name` : null,
    invalid > 0 ? `${formatNumber(invalid)} not in the right format` : null,
  ].filter((r) => r !== null);
  return `${some(missingName + invalid, "entry", "entries")} could not be stored: ${reasons.join(", ")}. Check the tool that made this SBOM.`;
}
