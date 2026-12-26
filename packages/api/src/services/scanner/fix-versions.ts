import type { AdvisoryRecord } from "./advisories.js";
import { decideFix, NO_SOURCES, type FixInput } from "./decide-fix.js";
import type { ParsedFinding } from "./grype-output.js";
import { compareVersions, upgradeFixes } from "./versions.js";

/**
 * Which fix versions of a finding are worth showing for the version that is installed.
 *
 * An advisory names one fixed version per release line. For tomcat-embed-core 11.0.29, Grype and
 * Xray answer "9.0.125, 10.1.63, 11.0.30": only the last is a fix, the others are downgrades. Up
 * to 0.14.0 the page showed the first of them.
 */

/** Xray writes `[11.0.30]`; the brackets are not part of the version. */
function bare(raw: string): string {
  const v = raw.trim().replace(/^[[(]+/, "").replace(/[\])]+$/, "");
  return (v.includes(",") ? v.split(",").map((p) => p.trim()).find((p) => p !== "") ?? "" : v).trim();
}

/** Operating system packages: the distribution's versions, not the ones upstream or a text names. */
const OS_PACKAGE = /^pkg:(?:deb|rpm|apk|alpm)\//i;

/**
 * One scanner's answer, without fixes that are not newer than what is installed.
 *
 * Operating system packages are left alone. A distribution states the one fix for its own release,
 * and a package can be numbered apart from the source that fix is for: Debian's comerr-dev
 * 2.1-1.46.2-2 is fixed in 1.46.2-2+deb11u1.
 */
export function forInstalled(f: ParsedFinding, installed: string | null, purl: string | null): ParsedFinding {
  if (f.fixVersions.length === 0 || (purl !== null && OS_PACKAGE.test(purl))) return f;
  const fixVersions = upgradeFixes(f.fixVersions.map(bare), installed);
  // Fixed, but only on older release lines: there is nothing to upgrade to.
  return { ...f, fixVersions, fixState: fixVersions.length > 0 ? f.fixState : f.fixState === "fixed" ? "not-fixed" : f.fixState };
}

const VERSION = String.raw`v?\d+(?:\.\d+)+(?:[-.][A-Za-z][A-Za-z0-9]*)*(?:-\d+)?`;
const UPGRADE_TO = new RegExp(
  String.raw`\b(?:upgrad(?:e|ing)|updat(?:e|ing))\s+(?:[\w-]+\s+){0,4}?to\s+(?:[A-Za-z][\w-]*\s+){0,3}?(${VERSION}(?:(?:\s*[,./]?\s*(?:or|and)\s+|\s*,\s*|\s*\.\s+)${VERSION})*)`,
  "gi",
);

/**
 * The fix a description names ("upgrade to version 11.0.30, 10.1.63 or 9.0.125"), for a finding no
 * scanner states a fix for. New advisories are often like that for days.
 *
 * Careful, because it is prose: only what follows "upgrade to", only the installed major version
 * (another number may be another product, or a typing error), and nothing from a sentence about
 * paid releases.
 */
export function fixFromText(text: string | null, installed: string | null): string | null {
  return namedInText(text, installed, (line, own) => line === own);
}

/** The same for another major version: worth a mention in the details, never offered as the fix. */
export function otherLineFromText(text: string | null, installed: string | null): string | null {
  return namedInText(text, installed, (line, own) => line !== own);
}

function namedInText(text: string | null, installed: string | null, wanted: (line: string | undefined, own: string) => boolean): string | null {
  if (!text || !installed) return null;
  const major = /^v?(\d+)\./.exec(installed.trim())?.[1];
  if (!major) return null;
  const found: string[] = [];
  for (const m of text.matchAll(UPGRADE_TO)) {
    const around = text.slice(m.index, m.index + m[0].length + 80);
    if (/enterprise|commercial/i.test(around)) continue;
    for (const v of m[1]!.match(new RegExp(VERSION, "g")) ?? []) {
      if (wanted(/^v?(\d+)\./.exec(v)?.[1], major) && compareVersions(v, installed) > 0) found.push(v.replace(/^v/, ""));
    }
  }
  return upgradeFixes(found, installed)[0] ?? null;
}

/**
 * A merged finding with its fix decided from the scanners, the description and OSV's advisories.
 * What it was decided from stays on it, so that whoever stores it can add the other sources. The
 * scanners' own answers stay as they were.
 */
export function withFix(f: ParsedFinding, installed: string | null, purl: string | null, advisories: readonly AdvisoryRecord[]): ParsedFinding {
  const os = purl !== null && OS_PACKAGE.test(purl);
  const input: FixInput = {
    base: { state: f.fixState, versions: f.fixVersions },
    described: os || f.fixVersions.length > 0 || f.fixState === "wont-fix" ? null : fixFromText(f.description, installed),
    installed,
    purl,
    advisories: os ? [] : advisories,
  };
  const { state, versions } = decideFix(input, NO_SOURCES);
  return { ...f, fixState: state, fixVersions: versions, fixInput: input };
}
