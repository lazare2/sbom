/**
 * When operating systems and language runtimes stop receiving security fixes.
 *
 * Shipped with each release, so it works on a server with no internet: the dates come from the
 * vendors' published schedules (collected via endoflife.date) and are updated with every
 * release. `SUPPORT_LIST_AS_OF` says how current the list is; a product or version that is not
 * listed is shown as unknown, never as supported.
 *
 * For distributions with paid or community extended support (Debian LTS, Ubuntu Pro, RHEL ELS),
 * the date is the end of free security updates for everybody: Debian including LTS, Ubuntu
 * standard support, RHEL maintenance support.
 */

export const SUPPORT_LIST_AS_OF = "2026-12-21";

export interface SupportCycle {
  /** Canonical product: the scan's `os_name` for a distribution, the runtime's name otherwise. */
  product: string;
  /** The release line, matched against the start of the version: "12", "22.04", "3.18". */
  cycle: string;
  /** Last day of security support. */
  endsOn: string;
  label: string;
}

const os = (product: string, label: string, cycles: Array<[string, string]>): SupportCycle[] =>
  cycles.map(([cycle, endsOn]) => ({ product, cycle, endsOn, label: `${label} ${cycle}` }));

export const SUPPORT_CYCLES: readonly SupportCycle[] = [
  ...os("debian", "Debian", [
    ["9", "2022-06-30"],
    ["10", "2024-06-30"],
    ["11", "2026-08-31"],
    ["12", "2028-06-30"],
    ["13", "2030-06-30"],
  ]),
  ...os("ubuntu", "Ubuntu", [
    ["16.04", "2021-04-30"],
    ["18.04", "2023-05-31"],
    ["20.04", "2025-05-31"],
    ["22.04", "2027-06-01"],
    ["23.04", "2024-01-25"],
    ["23.10", "2024-07-11"],
    ["24.04", "2029-05-31"],
    ["24.10", "2025-07-10"],
    ["25.04", "2026-01-15"],
    ["25.10", "2026-07-09"],
    ["26.04", "2031-05-29"],
    ["26.10", "2027-07-15"],
  ]),
  ...os("alpine", "Alpine Linux", [
    ["3.14", "2023-05-01"],
    ["3.15", "2023-11-01"],
    ["3.16", "2024-05-23"],
    ["3.17", "2024-11-22"],
    ["3.18", "2025-05-09"],
    ["3.19", "2025-11-01"],
    ["3.20", "2026-04-01"],
    ["3.21", "2026-11-01"],
    ["3.22", "2027-05-01"],
    ["3.23", "2027-11-01"],
    ["3.24", "2028-06-01"],
    ["3.25", "2028-11-01"],
  ]),
  ...os("rhel", "Red Hat Enterprise Linux", [
    ["7", "2024-06-30"],
    ["8", "2029-05-31"],
    ["9", "2032-05-31"],
    ["10", "2035-05-31"],
  ]),
  ...os("centos", "CentOS", [
    ["7", "2024-06-30"],
    ["8", "2021-12-31"],
  ]),
  ...os("node", "Node.js", [
    ["14", "2023-04-30"],
    ["16", "2023-09-11"],
    ["18", "2025-04-30"],
    ["19", "2023-06-01"],
    ["20", "2026-04-30"],
    ["21", "2024-06-01"],
    ["22", "2027-04-30"],
    ["23", "2025-06-01"],
    ["24", "2028-04-30"],
    ["25", "2026-06-01"],
    ["26", "2029-04-30"],
  ]),
  ...os("python", "Python", [
    ["3.6", "2021-12-23"],
    ["3.7", "2023-06-27"],
    ["3.8", "2024-10-07"],
    ["3.9", "2025-10-31"],
    ["3.10", "2026-10-01"],
    ["3.11", "2027-10-31"],
    ["3.12", "2028-10-31"],
    ["3.13", "2029-10-31"],
    ["3.14", "2030-10-31"],
    ["3.15", "2031-10-31"],
  ]),
  // End of security fixes. PHP 8.1 and older get none, 8.2 ends with 2026.
  ...os("php", "PHP", [
    ["5.6", "2018-12-31"],
    ["7.0", "2019-01-10"],
    ["7.1", "2019-12-01"],
    ["7.2", "2020-11-30"],
    ["7.3", "2021-12-06"],
    ["7.4", "2022-11-28"],
    ["8.0", "2023-11-26"],
    ["8.1", "2025-12-31"],
    ["8.2", "2026-12-31"],
    ["8.3", "2027-12-31"],
    ["8.4", "2028-12-31"],
    ["8.5", "2029-12-31"],
    ["8.6", "2030-12-31"],
  ]),
  // Eclipse Temurin's schedule, the free OpenJDK build most images use. Java 8 also reports
  // itself as 1.8.0_nnn.
  ...os("java", "Java", [
    ["1.8", "2032-12-31"],
    ["8", "2032-12-31"],
    ["11", "2032-01-31"],
    ["16", "2021-09-30"],
    ["17", "2029-01-31"],
    ["18", "2022-09-30"],
    ["19", "2023-03-31"],
    ["20", "2023-09-19"],
    ["21", "2031-09-30"],
    ["22", "2024-09-17"],
    ["23", "2025-03-18"],
    ["24", "2025-09-22"],
    ["25", "2033-09-30"],
    ["26", "2026-09-22"],
    ["27", "2027-03-09"],
  ]),
  ...os("ruby", "Ruby", [
    ["2.7", "2023-03-31"],
    ["3.0", "2024-04-23"],
    ["3.1", "2025-03-26"],
    ["3.2", "2026-04-01"],
    ["3.3", "2027-03-31"],
    ["3.4", "2028-03-31"],
    ["4.0", "2029-03-31"],
  ]),
  // Go supports the two newest releases; 1.26 and 1.27 have no end date yet, so are not listed.
  ...os("go", "Go", [
    ["1.20", "2024-02-06"],
    ["1.21", "2024-08-13"],
    ["1.22", "2025-02-11"],
    ["1.23", "2025-08-12"],
    ["1.24", "2026-02-10"],
    ["1.25", "2026-08-19"],
  ]),
  ...os("dotnet", ".NET", [
    ["6", "2024-11-12"],
    ["7", "2024-05-14"],
    ["8", "2026-11-10"],
    ["9", "2026-11-10"],
    ["10", "2028-11-14"],
    ["11", "2028-11-14"],
  ]),
];

export interface SupportStatus {
  kind: "os" | "runtime";
  label: string;
  endsOn: string;
  /** Past `endsOn` on the day asked. */
  ended: boolean;
  /** Ends within ENDS_SOON_DAYS. */
  endsSoon: boolean;
}

export const ENDS_SOON_DAYS = 180;

/** The cycle a version belongs to: the longest listed cycle it starts with ("3.18.4" -> "3.18"). */
export function findCycle(product: string, version: string | null | undefined): SupportCycle | null {
  if (!version) return null;
  const p = product.toLowerCase();
  // "v22.1.0" (Node) and "go1.25.3" (Go) carry a prefix the cycles do not.
  const v = version.trim().replace(/^(v|go)(?=\d)/i, "");
  const matches = SUPPORT_CYCLES.filter(
    (c) => c.product === p && (v === c.cycle || v.startsWith(`${c.cycle}.`) || v.startsWith(`${c.cycle}-`)),
  );
  return matches.sort((a, b) => b.cycle.length - a.cycle.length)[0] ?? null;
}

/** One release line's support on a day. */
export function supportOf(cycle: SupportCycle, today: Date = new Date()): Omit<SupportStatus, "kind"> {
  const ends = new Date(`${cycle.endsOn}T23:59:59Z`).getTime();
  return {
    label: cycle.label,
    endsOn: cycle.endsOn,
    ended: ends < today.getTime(),
    endsSoon: ends >= today.getTime() && ends - today.getTime() <= ENDS_SOON_DAYS * 86_400_000,
  };
}

/**
 * Support status of a build's base image and runtimes. Only what is listed: anything else is
 * left out rather than reported as supported.
 */
export function supportStatus(
  platform: { osName: string | null; osVersion: string | null; runtimes?: Array<{ name: string; version: string | null }> } | null,
  today: Date = new Date(),
): SupportStatus[] {
  if (!platform) return [];
  const out: SupportStatus[] = [];
  const add = (kind: SupportStatus["kind"], cycle: SupportCycle | null) => {
    if (cycle) out.push({ kind, ...supportOf(cycle, today) });
  };
  if (platform.osName) add("os", findCycle(platform.osName, platform.osVersion));
  for (const r of platform.runtimes ?? []) add("runtime", findCycle(r.name, r.version));
  return out;
}
