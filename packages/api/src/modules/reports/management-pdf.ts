import PDFDocument from "pdfkit";
import { sourceNotCheckedText, type ManagementReport, type ReportPeriodFlow, type ReportPeriodRange, type SeverityFour } from "@sbom/shared";
import {
  COLOR,
  CONTENT_WIDTH,
  MARGIN,
  PAGE,
  Layout,
  fit,
  fmt,
  fmtDate,
  stampFooters,
  table,
  type Doc,
} from "./pdf-layout.js";

/**
 * The management report as a PDF: four pages, in the order of the Analytics page - overview,
 * projects, packages and CVEs, teams. Rendered from the same payload the page shows, so the two
 * never disagree.
 */

const SEV = [
  { key: "critical", label: "Critical", color: "#9b1730" },
  { key: "high", label: "High", color: "#dd5f27" },
  { key: "medium", label: "Medium", color: "#e2ad35" },
  { key: "low", label: "Low", color: "#8ea3bd" },
] as const;

const GOOD = "#15803d";
const BAD = "#b42318";

export async function renderManagementPdf(report: ManagementReport, options: { title?: string } = {}): Promise<Buffer> {
  const label = periodLabel(report.period.period);
  const title = options.title ?? `Vulnerability report ${label}`;
  const doc = new PDFDocument({
    size: [PAGE.width, PAGE.height],
    margin: MARGIN,
    info: {
      Title: title,
      Author: "SBOM Platform",
      Subject: `Vulnerability report for ${report.meta.environmentName}, ${label}`,
      CreationDate: new Date(report.meta.generatedAt),
    },
    autoFirstPage: true,
    bufferPages: true,
  });
  const chunks: Buffer[] = [];
  doc.on("data", (chunk: Buffer) => chunks.push(chunk));
  const finished = new Promise<Buffer>((resolve, reject) => {
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);
  });

  const ctx = new Layout(doc);
  overview(ctx, report, label);
  newPage(ctx);
  projects(ctx, report, label);
  newPage(ctx);
  packages(ctx, report);
  newPage(ctx);
  teams(ctx, report, label);

  stampFooters(doc, `${title} · ${report.meta.environmentName}`, report.meta.generatedAt);
  doc.end();
  return finished;
}

function newPage(ctx: Layout): void {
  ctx.doc.addPage();
  ctx.y = MARGIN;
}

// ---------------------------------------------------------------------------
// page 1: overview
// ---------------------------------------------------------------------------

function overview(ctx: Layout, report: ManagementReport, label: string): void {
  const { doc } = ctx;
  const p = report.period;
  const { meta } = report;

  doc.y = MARGIN;
  doc.font("Helvetica-Bold").fontSize(19).fillColor(COLOR.text).text(`Vulnerability report, ${label}`, MARGIN, doc.y, {
    width: CONTENT_WIDTH * 0.68,
  });
  const titleBottom = doc.y;
  doc.font("Helvetica").fontSize(7.5).fillColor(COLOR.faint);
  doc.text(
    [
      `Generated ${fmtDate(meta.generatedAt)}`,
      meta.dbBuiltAt ? `Vulnerability DB ${fmtDate(meta.dbBuiltAt)}` : "",
      meta.generatedBy ? `By ${meta.generatedBy}` : "",
    ]
      .filter(Boolean)
      .join("\n"),
    MARGIN + CONTENT_WIDTH * 0.68,
    MARGIN + 2,
    { width: CONTENT_WIDTH * 0.32, align: "right", lineGap: 1.5 },
  );
  doc.y = Math.max(titleBottom, doc.y) + 3;
  const first = report.periods[0]!.period;
  doc.font("Helvetica").fontSize(9).fillColor(COLOR.muted).text(
    `${meta.environmentName} · ${dayLabel(p.period.from)} – ${dayLabel(p.period.to)} · history ${periodLabel(first)} to ${label} · ${
      meta.filterLabel ?? "all projects"
    }`,
    MARGIN,
    doc.y,
    { width: CONTENT_WIDTH },
  );
  ctx.gap(5);
  doc.moveTo(MARGIN, doc.y).lineTo(MARGIN + CONTENT_WIDTH, doc.y).lineWidth(1.2).strokeColor(COLOR.text).stroke();
  ctx.gap(12);

  tiles(ctx, report);
  ctx.gap(8);

  ctx.heading(
    `What changed in ${label}`,
    `Added and fixed count only the ${fmt(Math.max(0, p.projectsAtEnd - report.newProjects.length))} projects that existed for the whole period. New and removed projects have their own lines, so they never count as added or fixed.`,
  );
  bridge(ctx, p, report.newProjects.length, report.removedProjects.length);
  const notes: string[] = [];
  if (total(p.fixed) > 0) notes.push(
    `Of the ${fmt(total(p.fixed))} fixed, ${fmt(p.fixedBreakdown.fixed)} by an upgrade or removal` +
      (p.fixedBreakdown.accepted ? `, ${fmt(p.fixedBreakdown.accepted)} accepted as a risk` : "") +
      (p.fixedBreakdown.withdrawn ? `, ${fmt(p.fixedBreakdown.withdrawn)} advisories withdrawn` : "") +
      ".",
  );
  // The names of new and removed projects are deliberately left out of the generated report
  // (0.7.4): the lists grow long and belong on the Analytics screen, where they are searchable.
  doc.font("Helvetica").fontSize(7.5).fillColor(COLOR.muted);
  for (const n of notes) {
    doc.text(n, MARGIN, doc.y, { width: CONTENT_WIDTH, lineGap: 1, height: 30, ellipsis: true });
    ctx.gap(2);
  }
  ctx.gap(10);

  ctx.heading(
    `Last ${report.periods.length} periods`,
    "Open at the end of each period; added and fixed during it, in projects that existed for the whole period.",
  );
  const sourceNote = sourceNotCheckedText(report.periods, axisLabel);
  legend(ctx, sourceNote !== null);
  const chartTop = doc.y + 4;
  const gutter = 14;
  const w = (CONTENT_WIDTH - gutter * 2) / 3;
  const flowMax = niceMax(Math.max(peak(report.periods, (f) => f.added), peak(report.periods, (f) => f.fixed)));
  bars(doc, MARGIN, chartTop, w, "Open", "At the end of each period", report.periods, (f) => f.end, niceMax(peak(report.periods, (f) => f.end)), true);
  bars(doc, MARGIN + w + gutter, chartTop, w, "Added", "In existing projects", report.periods, (f) => f.added, flowMax);
  bars(doc, MARGIN + 2 * (w + gutter), chartTop, w, "Fixed", "In existing projects", report.periods, (f) => f.fixed, flowMax);
  doc.y = chartTop + CHART_H + 10;

  const history = [sourceNote, historyNote(report)].filter(Boolean).join(" ");
  if (history) {
    doc.font("Helvetica-Oblique").fontSize(7.5).fillColor(COLOR.muted).text(history, MARGIN, doc.y, { width: CONTENT_WIDTH });
  }
}

function tiles(ctx: Layout, report: ManagementReport): void {
  const { doc } = ctx;
  const p = report.period;
  const top = doc.y;
  const h = 58;
  const gutter = 8;
  const unit = (CONTENT_WIDTH - gutter * 3) / 5.2;
  const widths = [unit, unit, unit * 2, unit * 1.2];
  let x = MARGIN;
  const box = (w: number) => doc.roundedRect(x, top, w, h, 3).lineWidth(0.5).strokeColor(COLOR.rule).stroke();
  const label = (text: string, w: number) =>
    doc.font("Helvetica").fontSize(6.5).fillColor(COLOR.faint).text(fit(doc, text.toUpperCase(), w - 16), x + 8, top + 7, {
      width: w - 16,
      characterSpacing: 0.4,
      lineBreak: false,
    });
  const big = (text: string, w: number, color: string = COLOR.text, dx = 8) =>
    doc.font("Helvetica-Bold").fontSize(16).fillColor(color).text(fit(doc, text, w - 16), x + dx, top + 18, { width: w - 16, lineBreak: false });
  const note = (text: string, w: number) =>
    doc.font("Helvetica").fontSize(6.5).fillColor(COLOR.muted).text(fit(doc, text, w - 16), x + 8, top + 42, { width: w - 16, lineBreak: false });

  // Projects scanned
  box(widths[0]!);
  label("Projects scanned", widths[0]!);
  big(fmt(p.projectsAtEnd), widths[0]!);
  note(`was ${fmt(p.projectsAtStart)} at the start`, widths[0]!);
  x += widths[0]! + gutter;

  box(widths[1]!);
  label("New projects", widths[1]!);
  big(fmt(report.newProjects.length), widths[1]!);
  note("first scanned in the period", widths[1]!);
  x += widths[1]! + gutter;

  // Open now per severity, with the change.
  const w2 = widths[2]!;
  box(w2);
  label("Open now · change in period", w2);
  const col = (w2 - 16) / 4;
  SEV.forEach((s, i) => {
    const cx = x + 8 + i * col;
    const v = p.end[s.key];
    const d = v - p.start[s.key];
    // Swatch and name on their own line, the number under them, the change under that:
    // three separate rows, so nothing can land on top of anything else.
    doc.save();
    doc.rect(cx, top + 18, 5, 5).fill(s.color);
    doc.restore();
    doc.font("Helvetica").fontSize(6.5).fillColor(COLOR.muted).text(fit(doc, s.label, col - 12), cx + 8, top + 17.5, { width: col - 10, lineBreak: false });
    doc.font("Helvetica-Bold").fontSize(fmt(v).length > 5 ? 10 : 12).fillColor(COLOR.text).text(fit(doc, fmt(v), col - 4), cx, top + 28, { width: col - 4, lineBreak: false });
    doc
      .font("Helvetica-Bold")
      .fontSize(6.5)
      .fillColor(d < 0 ? GOOD : d > 0 ? BAD : COLOR.faint)
      .text(fit(doc, `${d < 0 ? "down " : d > 0 ? "up " : ""}${fmt(Math.abs(d))}`, col - 4), cx, top + 45, { width: col - 4, lineBreak: false });
  });
  x += w2 + gutter;

  const w3 = widths[3]!;
  box(w3);
  label("KEV findings", w3);
  big(fmt(report.exploited.findings), w3, report.exploited.findings > 0 ? BAD : GOOD);
  note(`${fmt(report.exploited.vulnerabilities)} CVEs in ${fmt(report.exploited.projects)} projects`, w3);

  doc.y = top + h + 6;
}

function bridge(ctx: Layout, flow: ReportPeriodFlow, newCount: number, removedCount: number): void {
  type R = { label: string; counts: SeverityFour; sign: "" | "+" | "-" };
  const rows: R[] = [
    { label: `Open at the end of ${dayLabel(dayBefore(flow.period.from))}`, counts: flow.start, sign: "" },
    { label: "+ Added in existing projects", counts: flow.added, sign: "+" },
    { label: "- Fixed in existing projects", counts: flow.fixed, sign: "-" },
    ...(total(flow.newlyVisible ?? NONE) > 0 ? [{ label: "+ Newly visible: source packages checked", counts: flow.newlyVisible, sign: "+" as const }] : []),
    ...(total(flow.notChecked ?? NONE) > 0 ? [{ label: "- Out of sight: source not checked", counts: flow.notChecked, sign: "-" as const }] : []),
    { label: `+ Came with ${plural(newCount, "new project")}`, counts: flow.newProjects, sign: "+" },
    { label: `- Left with ${plural(removedCount, "removed project")}`, counts: flow.removedProjects, sign: "-" },
    { label: `Open at the end of ${dayLabel(flow.period.to)}`, counts: flow.end, sign: "" },
  ];
  const cell = (r: R, v: number) => (r.sign && v !== 0 ? `${r.sign}${fmt(v)}` : fmt(v));
  table<R>(
    ctx,
    [
      { header: "", width: 0.35, value: (r) => r.label },
      ...SEV.map((s) => ({ header: s.label, width: 0.13, align: "right" as const, value: (r: R) => cell(r, r.counts[s.key]) })),
      { header: "Total", width: 0.13, align: "right" as const, value: (r: R) => cell(r, total(r.counts)) },
    ],
    rows,
  );
  ctx.gap(-8);
}

const CHART_H = 132;
/** Reports stored before source packages were read have no such figures. */
const NONE: SeverityFour = { critical: 0, high: 0, medium: 0, low: 0 };

function bars(
  doc: Doc,
  x0: number,
  y0: number,
  w: number,
  title: string,
  caption: string,
  periods: ReportPeriodFlow[],
  pick: (f: ReportPeriodFlow) => SeverityFour,
  max: number,
  /** Marks the periods in which some projects' source was not checked. */
  marked = false,
): void {
  doc.font("Helvetica-Bold").fontSize(8.5).fillColor(COLOR.text).text(title, x0, y0, { width: w, lineBreak: false });
  doc.font("Helvetica").fontSize(6.5).fillColor(COLOR.faint).text(caption, x0, y0 + 11, { width: w, lineBreak: false });
  const L = 26;
  const top = y0 + 26;
  const bottom = y0 + CHART_H - 12;
  const y = (v: number) => top + (1 - v / max) * (bottom - top);
  for (const t of [0, max / 2, max]) {
    doc.moveTo(x0 + L, y(t)).lineTo(x0 + w, y(t)).lineWidth(0.4).strokeColor(COLOR.rule).stroke();
    doc.font("Helvetica").fontSize(6).fillColor(COLOR.faint).text(fmt(t), x0, y(t) - 3, { width: L - 4, align: "right", lineBreak: false });
  }
  const slot = (w - L) / Math.max(1, periods.length);
  const bw = Math.max(1.5, Math.min(6, slot * 0.17));
  const gap = Math.min(1.2, bw / 3);
  periods.forEach((f, i) => {
    const cx = x0 + L + slot * (i + 0.5);
    const groupW = 4 * bw + 3 * gap;
    if (f.hasData) {
      SEV.forEach((s, k) => {
        const v = pick(f)[s.key];
        const h = Math.max(0, y(0) - y(v));
        if (h > 0) doc.rect(cx - groupW / 2 + k * (bw + gap), y(v), bw, h).fillColor(s.color).fill();
      });
    } else {
      doc.font("Helvetica").fontSize(5.5).fillColor(COLOR.faint).text("no data", cx - slot / 2, y(0) - 8, {
        width: slot,
        align: "center",
        lineBreak: false,
      });
    }
    const axis = axisLabel(f.period);
    doc.font("Helvetica").fontSize(6).fillColor(COLOR.faint).text(axis, cx - slot / 2, bottom + 3, {
      width: slot,
      align: "center",
      lineBreak: false,
    });
    if (marked && f.hasData && (f.sourceNotChecked ?? 0) > 0) diamond(doc, cx + doc.widthOfString(axis) / 2 + 5, bottom + 5.5);
  });
}

/** The "source not checked" mark: hollow, so it never reads as a fifth severity. */
function diamond(doc: Doc, cx: number, cy: number): void {
  const r = 2.6;
  doc.moveTo(cx, cy - r).lineTo(cx + r, cy).lineTo(cx, cy + r).lineTo(cx - r, cy).closePath().lineWidth(0.8).strokeColor(COLOR.muted).stroke();
}

function legend(ctx: Layout, marked: boolean): void {
  const { doc } = ctx;
  let x = MARGIN;
  const y = doc.y;
  for (const s of SEV) {
    doc.rect(x, y + 1, 6, 6).fillColor(s.color).fill();
    doc.font("Helvetica").fontSize(7.5).fillColor(COLOR.muted).text(s.label, x + 9, y, { lineBreak: false });
    x += 9 + doc.widthOfString(s.label) + 14;
  }
  if (marked) {
    diamond(doc, x + 3, y + 4);
    doc.font("Helvetica").fontSize(7.5).fillColor(COLOR.muted).text("Source not checked in some projects", x + 9, y, { lineBreak: false });
  }
  doc.y = y + 12;
}

// ---------------------------------------------------------------------------
// page 2: projects
// ---------------------------------------------------------------------------

function projects(ctx: Layout, report: ManagementReport, label: string): void {
  pageHead(ctx, report, "Projects");
  ctx.heading("Top 10 projects by critical + high", `Open findings at the end of ${label}.`);
  if (report.topProjects.length === 0) ctx.emptyNote("No critical or high findings.");
  else
    table(
      ctx,
      [
        { header: "#", width: 0.05, value: (_r, i) => String(i + 1) },
        { header: "Project", width: 0.29, value: (r) => r.name },
        { header: "Squad", width: 0.22, value: (r) => list(r.squads, "No squad") },
        { header: "Tribe", width: 0.13, value: (r) => list(r.tribes, "No tribe") },
        { header: "Critical", width: 0.09, align: "right", value: (r) => fmt(r.critical) },
        { header: "High", width: 0.08, align: "right", value: (r) => fmt(r.high) },
        { header: "KEV", width: 0.14, align: "right", value: (r) => fmt(r.exploited) },
      ],
      report.topProjects,
    );

  ctx.heading(
    "Projects with KEV findings",
    "Findings on CISA's list of Known Exploited Vulnerabilities (used in real attacks), most first.",
  );
  if (report.exploitedProjects.length === 0) ctx.emptyNote("No project has an open finding on the KEV list.");
  else
    table(
      ctx,
      [
        { header: "#", width: 0.05, value: (_r, i) => String(i + 1) },
        { header: "Project", width: 0.23, value: (r) => r.name },
        { header: "Squad", width: 0.15, value: (r) => list(r.squads, "No squad") },
        { header: "Tribe", width: 0.12, value: (r) => list(r.tribes, "No tribe") },
        { header: "KEV", width: 0.12, align: "right", value: (r) => fmt(r.exploited) },
        { header: "CVEs", width: 0.33, mono: true, value: (r) => r.vulnerabilities.join(", ") },
      ],
      report.exploitedProjects,
    );
}

// ---------------------------------------------------------------------------
// page 3: packages and CVEs
// ---------------------------------------------------------------------------

function packages(ctx: Layout, report: ManagementReport): void {
  pageHead(ctx, report, "Packages and CVEs");
  ctx.heading(
    "Top 10 vulnerable packages",
    "By critical and high CVEs on the versions in use. System packages built from one source are one row; the installed names follow the source name.",
  );
  if (report.topPackages.length === 0) ctx.emptyNote("No critical or high findings.");
  else
    table(
      ctx,
      [
        { header: "#", width: 0.05, value: (_r, i) => String(i + 1) },
        {
          header: "Package",
          width: 0.24,
          value: (r) =>
            r.packages.length > 1 || r.packages[0] !== r.name ? `${r.name} (${r.packages.join(", ")})` : r.name,
        },
        { header: "Type", width: 0.07, value: (r) => r.ecosystem },
        { header: "Versions", width: 0.1, align: "right", value: (r) => fmt(r.versions) },
        { header: "Critical", width: 0.09, align: "right", value: (r) => fmt(r.critical) },
        { header: "High", width: 0.07, align: "right", value: (r) => fmt(r.high) },
        { header: "Projects", width: 0.1, align: "right", value: (r) => fmt(r.projects) },
        { header: "Fixed in", width: 0.28, mono: true, value: (r) => (r.fixVersions.length === 0 ? (r.noFix ?? "No fix yet") : r.majorUpgrade ? `${r.fixVersions[r.fixVersions.length - 1]} (Major upgrade)` : r.fixVersions.join(", ")) },
      ],
      report.topPackages,
    );

  ctx.heading("Top 10 CVEs", "Critical and high, by how many projects have them.");
  if (report.topVulnerabilities.length === 0) ctx.emptyNote("No critical or high findings.");
  else
    table(
      ctx,
      [
        { header: "#", width: 0.05, value: (_r, i) => String(i + 1) },
        { header: "CVE", width: 0.2, mono: true, value: (r) => r.id },
        { header: "Severity", width: 0.1, value: (r) => (r.severity === "critical" ? "Critical" : "High") },
        { header: "KEV", width: 0.12, value: (r) => (r.exploited ? "KEV" : "-") },
        { header: "Package", width: 0.29, mono: true, value: (r) => r.packages.join(", ") },
        { header: "Projects", width: 0.1, align: "right", value: (r) => fmt(r.projects) },
        { header: "Fix", width: 0.14, value: (r) => (r.fixAvailable ? "Available" : r.needsDecision ? "Needs a decision" : "Not yet") },
      ],
      report.topVulnerabilities,
    );
}

// ---------------------------------------------------------------------------
// page 4: teams
// ---------------------------------------------------------------------------

function teams(ctx: Layout, report: ManagementReport, label: string): void {
  pageHead(ctx, report, "Teams");
  ctx.heading(
    "Top 10 squads by critical + high",
    "With how many of each squad's projects have at least one critical or high finding. A project on two squads counts in both.",
  );
  if (report.topSquads.length === 0) {
    ctx.emptyNote("No project in this report belongs to a squad.");
    ctx.gap(10);
  }
  else
    table(
      ctx,
      [
        { header: "#", width: 0.05, value: (_r, i) => String(i + 1) },
        { header: "Squad", width: 0.28, value: (r) => r.name },
        { header: "Tribe", width: 0.23, value: (r) => list(r.tribes, "No tribe") },
        { header: "Projects", width: 0.1, align: "right", value: (r) => fmt(r.projects) },
        { header: "With crit. / high", width: 0.15, align: "right", value: (r) => `${fmt(r.projectsWithCriticalHigh)} of ${fmt(r.projects)}` },
        { header: "Critical", width: 0.1, align: "right", value: (r) => fmt(r.critical) },
        { header: "High", width: 0.09, align: "right", value: (r) => fmt(r.high) },
      ],
      report.topSquads,
    );

  ctx.heading("Tribes");
  if (report.tribes.length === 0) {
    ctx.emptyNote("No project in this report belongs to a tribe.");
    ctx.gap(10);
  }
  else {
    const sum = report.tribes.reduce(
      (a, t) => ({ name: "All tribes", squads: a.squads + t.squads, projects: a.projects + t.projects, critical: a.critical + t.critical, high: a.high + t.high }),
      { name: "All tribes", squads: 0, projects: 0, critical: 0, high: 0 },
    );
    table(
      ctx,
      [
        { header: "Tribe", width: 0.48, value: (r) => r.name },
        { header: "Squads", width: 0.13, align: "right", value: (r) => fmt(r.squads) },
        { header: "Projects", width: 0.13, align: "right", value: (r) => fmt(r.projects) },
        { header: "Critical", width: 0.13, align: "right", value: (r) => fmt(r.critical) },
        { header: "High", width: 0.13, align: "right", value: (r) => fmt(r.high) },
      ],
      [...report.tribes, sum],
    );
  }

  ctx.heading(
    `Fixes in ${label}`,
    "All four severities, in projects that existed for the whole period. Accepted risks are not fixes. \"Of open\" is the share of the squad's open findings at the start that were fixed.",
  );
  const { most, fewest } = report.fixes;
  const rows = Array.from({ length: Math.max(most.length, fewest.length) }, (_, i) => ({ m: most[i], f: fewest[i], i }));
  if (rows.length === 0) ctx.emptyNote("No squad had open findings in projects present for the whole period.");
  else {
    const share = (s?: { fixed: number; openAtStart: number }) =>
      !s ? "" : s.openAtStart > 0 ? `${Math.round((100 * s.fixed) / s.openAtStart)} %` : "-";
    table(
      ctx,
      [
        { header: "#", width: 0.05, value: (r) => String(r.i + 1) },
        { header: "Most fixed", width: 0.21, value: (r) => r.m?.name ?? "" },
        { header: "Fixed", width: 0.1, align: "right", value: (r) => (r.m ? fmt(r.m.fixed) : "") },
        { header: "Of open", width: 0.12, align: "right", value: (r) => share(r.m) },
        { header: "Fewest fixed", width: 0.28, value: (r) => r.f?.name ?? "" },
        { header: "Fixed", width: 0.1, align: "right", value: (r) => (r.f ? fmt(r.f.fixed) : "") },
        { header: "Of open", width: 0.14, align: "right", value: (r) => share(r.f) },
      ],
      rows,
    );
  }

  ctx.ensureSpace(60);
  ctx.doc.moveTo(MARGIN, ctx.y).lineTo(MARGIN + CONTENT_WIDTH, ctx.y).lineWidth(0.5).strokeColor(COLOR.rule).stroke();
  ctx.gap(6);
  ctx.doc.font("Helvetica").fontSize(7.5).fillColor(COLOR.muted).text(
    `How to read this. Every figure is the state at the end of a day in the report time zone (${report.meta.timeZone}), from each project's latest build, judged by that day's vulnerability database. A vulnerability is counted once per package, whatever number of versions of it a project carries. Critical, high, medium and low only; accepted risks are left out. Added and fixed compare the end of one period with the end of the next, so a finding added and fixed inside the same period is not counted. Project-level detail is on the Analytics page.`,
    MARGIN,
    ctx.y,
    { width: CONTENT_WIDTH, lineGap: 1.5 },
  );
}

function pageHead(ctx: Layout, report: ManagementReport, section: string): void {
  const { doc } = ctx;
  doc.font("Helvetica").fontSize(7.5).fillColor(COLOR.faint);
  doc.text(`Vulnerability report, ${periodLabel(report.period.period)}`, MARGIN, MARGIN, { width: CONTENT_WIDTH / 2, lineBreak: false });
  doc.text(section, MARGIN + CONTENT_WIDTH / 2, MARGIN, { width: CONTENT_WIDTH / 2, align: "right", lineBreak: false });
  doc.y = MARGIN + 12;
  doc.moveTo(MARGIN, doc.y).lineTo(MARGIN + CONTENT_WIDTH, doc.y).lineWidth(0.5).strokeColor(COLOR.rule).stroke();
  ctx.gap(14);
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

const utc = (day: string) => new Date(`${day}T00:00:00Z`);
const MONTH = new Intl.DateTimeFormat("en-GB", { month: "long", year: "numeric", timeZone: "UTC" });
const SHORT_MONTH = new Intl.DateTimeFormat("en-GB", { month: "short", timeZone: "UTC" });
const DAY_MONTH = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
const FULL_DAY = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

/** "October 2026", or "29 Oct - 11 Nov 2026". */
export function periodLabel(p: ReportPeriodRange): string {
  if (p.kind === "month") return MONTH.format(utc(p.from));
  return `${DAY_MONTH.format(utc(p.from))} - ${FULL_DAY.format(utc(p.to))}`;
}

function axisLabel(p: ReportPeriodRange): string {
  return p.kind === "month" ? SHORT_MONTH.format(utc(p.from)) : DAY_MONTH.format(utc(p.to));
}

function dayLabel(day: string): string {
  return FULL_DAY.format(utc(day));
}

function dayBefore(day: string): string {
  const d = utc(day);
  d.setUTCDate(d.getUTCDate() - 1);
  return d.toISOString().slice(0, 10);
}

function total(s: SeverityFour): number {
  return s.critical + s.high + s.medium + s.low;
}

function peak(periods: ReportPeriodFlow[], pick: (f: ReportPeriodFlow) => SeverityFour): number {
  return Math.max(0, ...periods.flatMap((f) => (f.hasData ? SEV.map((s) => pick(f)[s.key]) : [0])));
}

function niceMax(v: number): number {
  if (v <= 0) return 10;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  return ([1, 2, 2.5, 5, 10].find((m) => m * p >= v) ?? 10) * p;
}

function list(values: string[], none = "-"): string {
  return values.length > 0 ? values.join(", ") : none;
}

function plural(n: number, word: string): string {
  return `${fmt(n)} ${word}${n === 1 ? "" : "s"}`;
}

function historyNote(report: ManagementReport): string | null {
  const { historyFrom, backfilledThrough } = report.meta;
  if (!historyFrom) return "No history has been recorded yet; every figure is zero until the first nightly record.";
  const parts: string[] = [];
  const first = report.periods[0];
  if (backfilledThrough && first && first.period.from <= backfilledThrough) {
    parts.push(
      `Up to ${dayLabel(backfilledThrough)} the history was rebuilt from each project's builds and judged by a later vulnerability database than the one in use at the time.`,
    );
  }
  const missing = report.periods.filter((x) => !x.hasData).length;
  if (missing > 0) parts.push(`${missing} period(s) end before the history starts on ${dayLabel(historyFrom)} and show no data.`);
  return parts.length > 0 ? parts.join(" ") : null;
}
