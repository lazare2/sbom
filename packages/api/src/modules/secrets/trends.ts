import type { SecretTrends, SecretTrendsQuery, SecretTrendsRow } from "@sbom/shared";

/** One repository's findings by month: first seen in it, and closed in it. */
export interface TrendRepository {
  id: string;
  /** The projects it is linked to that the reader may open. Empty: linked to none. */
  projects: { squads: string[]; tribes: string[] }[];
  /** Keyed by month ("2026-12"); everything earlier than the period under "". */
  months: Map<string, { found: number; firstScan: number; closed: number }>;
}

type Figures = Omit<SecretTrendsRow, "name">;

/** The last `count` months up to `current` ("2026-12"), oldest first. */
export function trendMonths(current: string, count: number): string[] {
  const [year, month] = current.split("-").map(Number) as [number, number];
  return Array.from({ length: count }, (_, i) => new Date(Date.UTC(year, month - 1 - (count - 1 - i), 1)).toISOString().slice(0, 7));
}

function figures(repositories: TrendRepository[], months: string[]): Figures & { series: SecretTrends["months"] } {
  const at = (month: string) => {
    const sum = { found: 0, firstScan: 0, closed: 0 };
    for (const r of repositories) {
      const m = r.months.get(month);
      if (!m) continue;
      sum.found += m.found;
      sum.firstScan += m.firstScan;
      sum.closed += m.closed;
    }
    return sum;
  };
  const before = at("");
  const openAtStart = before.found + before.firstScan - before.closed;
  let open = openAtStart;
  const series = months.map((month) => {
    const m = at(month);
    open += m.found + m.firstScan - m.closed;
    return { month, ...m, open };
  });
  const total = (key: "found" | "firstScan" | "closed") => series.reduce((n, m) => n + m[key], 0);
  return { openAtStart, open, found: total("found"), firstScan: total("firstScan"), closed: total("closed"), openByMonth: series.map((m) => m.open), series };
}

/** The repositories the filter keeps: one of their projects matches both the squad and the tribe. */
export function filterRepositories(repositories: TrendRepository[], q: Pick<SecretTrendsQuery, "squad" | "tribe">): TrendRepository[] {
  if (!q.squad && !q.tribe) return repositories;
  return repositories
    .map((r) => ({
      ...r,
      projects: r.projects.filter((p) => (!q.squad || p.squads.includes(q.squad)) && (!q.tribe || p.tribes.includes(q.tribe))),
    }))
    .filter((r) => r.projects.length > 0);
}

/**
 * The Trends page from each repository's months. A repository counts once in the totals, and once
 * for each squad (or tribe) of its projects, so the rows of a table can add up to more than them.
 */
export function buildTrends(all: TrendRepository[], months: string[], q: Pick<SecretTrendsQuery, "squad" | "tribe">): Omit<SecretTrends, "medianDaysToClose"> {
  const kept = filterRepositories(all, q);
  const rows = (key: "squads" | "tribes", only: string | undefined): SecretTrendsRow[] => {
    const groups = new Map<string | null, TrendRepository[]>();
    for (const r of kept) {
      const names = new Set(r.projects.flatMap((p) => p[key]));
      for (const name of names.size > 0 ? names : [null]) {
        if (only && name !== only) continue;
        groups.set(name, [...(groups.get(name) ?? []), r]);
      }
    }
    return [...groups]
      .map(([name, repositories]) => {
        const { series: _series, ...f } = figures(repositories, months);
        return { name, ...f };
      })
      .sort((a, b) => b.open - a.open || (a.name ?? "\uffff").localeCompare(b.name ?? "\uffff"));
  };
  const names = (key: "squads" | "tribes") => [...new Set(all.flatMap((r) => r.projects.flatMap((p) => p[key])))].sort((a, b) => a.localeCompare(b));
  const { series, openByMonth: _open, ...totals } = figures(kept, months);
  return { months: series, totals, squads: rows("squads", q.squad), tribes: rows("tribes", q.tribe), options: { squads: names("squads"), tribes: names("tribes") } };
}
