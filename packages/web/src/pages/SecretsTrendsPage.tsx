import { useEffect, useRef, useState, type ReactNode } from "react";
import type { SecretTrends, SecretTrendsRow } from "@sbom/shared";
import { exportList, ExportTableButton } from "../components/ExportTable.tsx";
import { StatTile } from "../components/StatTile.tsx";
import { Card, CardHeader, EmptyState, ErrorBanner, LoadingBlock, Select, Table, TableWrap, Td, Th, Tr } from "../components/ui.tsx";
import { formatNumber } from "../lib/format.ts";
import { useSecretTrends } from "../lib/queries.ts";
import { readEnum, readString, useUrlState } from "../lib/useUrlState.ts";

const PERIODS = ["3", "6", "12"] as const;
const urlSpec = {
  defaults: { months: "6" as (typeof PERIODS)[number], squad: "", tribe: "", by: "squad" as "squad" | "tribe" },
  parse: (params: URLSearchParams) => ({
    months: readEnum(params, "months", PERIODS, "6"),
    squad: readString(params, "squad"),
    tribe: readString(params, "tribe"),
    by: readEnum(params, "by", ["squad", "tribe"] as const, "squad"),
  }),
};

type Month = SecretTrends["months"][number];

function monthDate(month: string): Date {
  return new Date(`${month}-01T00:00:00`);
}
function shortMonth(month: string): string {
  return monthDate(month).toLocaleString("en-US", { month: "short" });
}
function longMonth(month: string): string {
  return monthDate(month).toLocaleString("en-US", { month: "long", year: "numeric" });
}

function Change({ from, to }: { from: number; to: number }) {
  const d = to - from;
  if (d === 0) return <span className="text-text-muted">No change</span>;
  return d > 0 ? <span className="text-danger">▲ {formatNumber(d)} more</span> : <span className="text-ok">▼ {formatNumber(-d)} fewer</span>;
}

/** Secrets > Trends: open, new and closed findings by month, and by squad and tribe. */
export function SecretsTrendsPage() {
  const { state, setState } = useUrlState(urlSpec);
  const { months, squad, tribe, by } = state;
  const trends = useSecretTrends({ months, ...(squad ? { squad } : {}), ...(tribe ? { tribe } : {}) });
  const t = trends.data;
  const choices = (all: string, names: string[], chosen: string) => [
    { value: "", label: all },
    ...[...new Set([...names, ...(chosen ? [chosen] : [])])].map((n) => ({ value: n, label: n })),
  ];
  const rows = t ? (by === "squad" ? t.squads : t.tribes) : [];
  const start = t?.months[0] ? monthDate(t.months[0].month).toLocaleString("en-US", { month: "long", day: "numeric", year: "numeric" }) : "";
  const startShort = t?.months[0] ? monthDate(t.months[0].month).toLocaleString("en-US", { month: "short", day: "numeric" }) : "";
  const difference = t ? t.totals.open - t.totals.openAtStart : 0;
  return (
    <div className="flex flex-col gap-5">
      <h1 className="sr-only">Secrets Trends</h1>
      <div className="grid grid-cols-2 items-end gap-3 sm:flex sm:flex-wrap">
        <Filter label="Period">
          <Select
            ariaLabel="Period"
            value={months}
            onChange={(v) => setState({ months: v })}
            options={PERIODS.map((p) => ({ value: p, label: `Last ${p} months` }))}
          />
        </Filter>
        <Filter label="Tribe">
          <Select ariaLabel="Tribe" value={tribe} onChange={(v) => setState({ tribe: v })} options={choices("All tribes", t?.options.tribes ?? [], tribe)} />
        </Filter>
        <Filter label="Squad">
          <Select ariaLabel="Squad" value={squad} onChange={(v) => setState({ squad: v })} options={choices("All squads", t?.options.squads ?? [], squad)} />
        </Filter>
      </div>
      {trends.isLoading ? (
        <LoadingBlock />
      ) : trends.error ? (
        <ErrorBanner error={trends.error} onRetry={() => void trends.refetch()} />
      ) : t ? (
        <>
          <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
            <StatTile
              label="Open now"
              value={t.totals.open}
              hint={difference === 0 ? `Same as on ${start}` : `${formatNumber(Math.abs(difference))} ${difference > 0 ? "more" : "fewer"} than on ${start}`}
            />
            <StatTile label="New" value={t.totals.found} hint="Found after a repository's first scan" />
            <StatTile label="Found on first scan" value={t.totals.firstScan} hint="Already there when scanning began" />
            <StatTile
              label="Closed"
              value={t.totals.closed}
              hint={
                t.medianDaysToClose === null
                  ? "None closed in this period"
                  : `Half of them within ${formatNumber(t.medianDaysToClose)} ${t.medianDaysToClose === 1 ? "day" : "days"}`
              }
            />
          </div>
          <div className="grid gap-5 lg:grid-cols-2">
            <Card>
              <CardHeader title="Open Findings" subtitle="Open at the end of each month; the last one is this month so far." />
              <div className="px-4 py-3">
                <OpenChart months={t.months} />
              </div>
            </Card>
            <Card>
              <CardHeader title="New and Closed" subtitle="Secrets already there when a repository was first scanned are shown apart." />
              <div className="px-4 py-3">
                <FlowChart months={t.months} />
              </div>
            </Card>
          </div>
          <Card>
            <CardHeader
              title={by === "squad" ? "By Squad" : "By Tribe"}
              subtitle={`Change since ${start}. A repository of two ${by === "squad" ? "squads" : "tribes"} counts for both, so the rows can add up to more than the total.`}
              actions={
                <>
                  <div className="flex overflow-hidden rounded-md border border-border-strong text-xs">
                    {(["squad", "tribe"] as const).map((v) => (
                      <button
                        key={v}
                        type="button"
                        aria-pressed={by === v}
                        onClick={() => setState({ by: v })}
                        className={`px-3 py-1.5 ${by === v ? "bg-accent-subtle font-semibold text-accent" : "text-text-muted hover:bg-bg-subtle"}`}
                      >
                        {v === "squad" ? "Squads" : "Tribes"}
                      </button>
                    ))}
                  </div>
                  <ExportTableButton<SecretTrendsRow>
                    title={`Secrets trends by ${by}, since ${start}`}
                    filename={`secrets-trends-by-${by}`}
                    rows={rows}
                    columns={[
                      { header: by === "squad" ? "Squad" : "Tribe", value: (r) => r.name ?? `No ${by}`, width: 28 },
                      { header: `Open on ${start}`, value: (r) => r.openAtStart, width: 14 },
                      { header: "New", value: (r) => r.found, width: 8 },
                      { header: "Found on First Scan", value: (r) => r.firstScan, width: 12 },
                      { header: "Closed", value: (r) => r.closed, width: 8 },
                      { header: "Open Now", value: (r) => r.open, width: 10 },
                      { header: "Open by Month", value: (r) => exportList(r.openByMonth.map((n, i) => `${shortMonth(t.months[i]?.month ?? "")} ${n}`)), width: 40 },
                    ]}
                  />
                </>
              }
            />
            {rows.length === 0 ? (
              <EmptyState title="Nothing to show for this choice" />
            ) : (
              <TableWrap>
                <Table rowPopup={false}>
                  <thead>
                    <tr>
                      <Th wide>{by === "squad" ? "Squad" : "Tribe"}</Th>
                      <Th align="right">Open Now</Th>
                      <Th align="right">Change Since {startShort}</Th>
                      <Th align="right">New</Th>
                      <Th align="right">Found on First Scan</Th>
                      <Th align="right">Closed</Th>
                      <Th>Open Over Time</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((r) => (
                      <Tr key={r.name ?? ""}>
                        <Td>{r.name ?? <span className="text-text-muted">No {by}</span>}</Td>
                        <Td align="right" className="nums font-semibold">
                          {formatNumber(r.open)}
                        </Td>
                        <Td align="right" className="nums">
                          <Change from={r.openAtStart} to={r.open} />
                        </Td>
                        <Td align="right" className="nums">
                          {formatNumber(r.found)}
                        </Td>
                        <Td align="right" className="nums">
                          {formatNumber(r.firstScan)}
                        </Td>
                        <Td align="right" className="nums">
                          {formatNumber(r.closed)}
                        </Td>
                        <Td>
                          <Sparkline values={r.openByMonth} />
                        </Td>
                      </Tr>
                    ))}
                  </tbody>
                </Table>
              </TableWrap>
            )}
          </Card>
        </>
      ) : null}
    </div>
  );
}

function Filter({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0 sm:w-44">
      <span className="mb-1 block text-[11px] font-medium text-text-muted">{label}</span>
      {children}
    </div>
  );
}

function Sparkline({ values }: { values: number[] }) {
  const max = Math.max(1, ...values);
  const points = values.map((v, i) => `${3 + (i * 94) / Math.max(1, values.length - 1)},${19 - (v / max) * 16}`).join(" ");
  return (
    <svg viewBox="0 0 100 22" width={100} height={22} role="img" aria-label={`Open at the end of each month: ${values.join(", ")}`}>
      <polyline points={points} fill="none" stroke="var(--accent)" strokeWidth={2} strokeLinejoin="round" />
    </svg>
  );
}

const HEIGHT = 230;
const LEFT = 38;
const RIGHT = 34;
const TOP = 12;
const BOTTOM = 24;

interface Scale {
  x: (i: number) => number;
  y: (v: number) => number;
  /** Width of one month. */
  band: number;
}

/** A chart by month: grid, month names, and a box with the month's figures under the pointer. */
function MonthChart({ months, max, label, describe, children }: { months: Month[]; max: number; label: string; describe: (m: Month) => string[]; children: (scale: Scale) => ReactNode }) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(560);
  const [active, setActive] = useState<number | null>(null);
  useEffect(() => {
    if (!box.current) return;
    const observer = new ResizeObserver(([entry]) => {
      if (entry) setWidth(Math.max(240, Math.round(entry.contentRect.width)));
    });
    observer.observe(box.current);
    return () => observer.disconnect();
  }, []);
  const magnitude = 10 ** Math.floor(Math.log10(Math.max(1, max / 4)));
  const step = [1, 2, 5, 10].map((n) => n * magnitude).find((n) => max / n <= 4) ?? 10 * magnitude;
  const top = Math.max(1, Math.ceil(max / step)) * step;
  const band = (width - LEFT - RIGHT) / Math.max(1, months.length);
  const scale: Scale = { band, x: (i) => LEFT + band * (i + 0.5), y: (v) => TOP + (HEIGHT - TOP - BOTTOM) * (1 - v / top) };
  const shown = active === null ? undefined : months[active];
  return (
    <div ref={box} className="relative" onPointerLeave={() => setActive(null)}>
      <svg viewBox={`0 0 ${width} ${HEIGHT}`} width="100%" height={HEIGHT} role="img" aria-label={`${label}. ${months.map((m) => `${longMonth(m.month)}: ${describe(m).join(", ")}`).join(". ")}`}>
        {Array.from({ length: Math.round(top / step) + 1 }, (_, i) => i * step).map((v) => (
          <g key={v}>
            <line x1={LEFT} x2={width} y1={scale.y(v)} y2={scale.y(v)} stroke="var(--border)" />
            <text x={LEFT - 6} y={scale.y(v) + 4} textAnchor="end" fontSize={11} fill="var(--text-muted)">
              {formatNumber(v)}
            </text>
          </g>
        ))}
        {active !== null ? <rect x={LEFT + band * active} y={TOP} width={band} height={HEIGHT - TOP - BOTTOM} fill="var(--accent)" fillOpacity={0.07} /> : null}
        {children(scale)}
        {months.map((m, i) => (
          <g key={m.month}>
            <text x={scale.x(i)} y={HEIGHT - 6} textAnchor="middle" fontSize={11} fill="var(--text-muted)">
              {shortMonth(m.month)}
            </text>
            <rect x={LEFT + band * i} y={0} width={band} height={HEIGHT} fill="transparent" onPointerEnter={() => setActive(i)} onPointerDown={() => setActive(i)} />
          </g>
        ))}
      </svg>
      {shown && active !== null ? (
        <div
          className="pointer-events-none absolute top-1 z-10 w-44 rounded-md border border-border-strong bg-bg-raised px-3 py-2 text-xs shadow-md"
          style={{ left: Math.max(0, scale.x(active) > width / 2 ? scale.x(active) - band / 2 - 180 : Math.min(width - 176, scale.x(active) + band / 2 + 4)) }}
        >
          <p className="font-semibold">{longMonth(shown.month)}</p>
          {describe(shown).map((line) => (
            <p key={line} className="nums text-text-muted">
              {line}
            </p>
          ))}
        </div>
      ) : null}
    </div>
  );
}

function OpenChart({ months }: { months: Month[] }) {
  return (
    <MonthChart months={months} max={Math.max(1, ...months.map((m) => m.open))} label="Open findings at the end of each month" describe={(m) => [`${formatNumber(m.open)} open`]}>
      {({ x, y }) => (
        <>
          <polyline points={months.map((m, i) => `${x(i)},${y(m.open)}`).join(" ")} fill="none" stroke="var(--accent)" strokeWidth={2} strokeLinejoin="round" />
          {months.map((m, i) => (
            <circle key={m.month} cx={x(i)} cy={y(m.open)} r={4} fill="var(--accent)" stroke="var(--bg-raised)" strokeWidth={2} />
          ))}
          {months.length > 0 ? (
            <text x={x(months.length - 1) + 9} y={y(months[months.length - 1]?.open ?? 0) + 4} fontSize={12} fontWeight={600} fill="var(--text)">
              {formatNumber(months[months.length - 1]?.open ?? 0)}
            </text>
          ) : null}
        </>
      )}
    </MonthChart>
  );
}

function Bar({ x, top, bottom, width, opacity = 1, color }: { x: number; top: number; bottom: number; width: number; opacity?: number; color: string }) {
  const height = bottom - top;
  if (height <= 0) return null;
  const r = Math.min(3, height, width / 2);
  return <path d={`M${x} ${bottom}V${top + r}q0 ${-r} ${r} ${-r}h${width - 2 * r}q${r} 0 ${r} ${r}V${bottom}z`} fill={color} fillOpacity={opacity} />;
}

function FlowChart({ months }: { months: Month[] }) {
  return (
    <>
      <MonthChart
        months={months}
        max={Math.max(1, ...months.flatMap((m) => [m.found + m.firstScan, m.closed]))}
        label="New and closed findings per month"
        describe={(m) => [`${formatNumber(m.found)} new`, `${formatNumber(m.firstScan)} found on first scan`, `${formatNumber(m.closed)} closed`]}
      >
        {({ x, y, band }) => {
          const w = Math.min(18, band / 2 - 3);
          return months.map((m, i) => (
            <g key={m.month}>
              <Bar x={x(i) - w - 1} width={w} top={y(m.found)} bottom={y(0)} color="var(--warn)" />
              <Bar x={x(i) - w - 1} width={w} top={y(m.found + m.firstScan)} bottom={y(m.found) - (m.found > 0 && m.firstScan > 0 ? 2 : 0)} color="var(--warn)" opacity={0.35} />
              <Bar x={x(i) + 1} width={w} top={y(m.closed)} bottom={y(0)} color="var(--accent)" />
            </g>
          ));
        }}
      </MonthChart>
      <div className="mt-2 flex flex-wrap gap-4 text-xs text-text-muted">
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm bg-warn" /> New
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm bg-warn opacity-35" /> Found on first scan
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-sm bg-accent" /> Closed
        </span>
      </div>
    </>
  );
}
