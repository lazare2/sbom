import PDFDocument from "pdfkit";
import { shownId, type MyTeamsResponse, type ProjectInstanceSummary, type TeamSeverityTotals } from "@sbom/shared";
import { COLOR, CONTENT_WIDTH, Layout, MARGIN, PAGE, fmtDate, stampFooters, statRow, table, type Column } from "../reports/pdf-layout.js";

/** A column; the first of a group carries the group's label and how many columns it covers. */
type GroupedColumn = Column<ProjectInstanceSummary> & { group?: string; span?: number };

type Severity = MyTeamsResponse["severities"][number];
const LETTER: Record<Severity, string> = { critical: "C", high: "H", medium: "M", low: "L" };
const num = (n: number | null | undefined) => (n === null || n === undefined ? "-" : n.toLocaleString("en-US"));

/**
 * My teams as a PDF: per squad the cards, the projects table (each project's own dependencies and
 * its runtime image apart), accepted risks and the four-week trend. The same call and numbers as
 * the page, in the same order. Squad and tribe columns are left out for room: the heading names the squad.
 */
export async function renderTeamsPdf(report: MyTeamsResponse, title = "My teams"): Promise<Buffer> {
  const doc = new PDFDocument({
    size: [PAGE.width, PAGE.height],
    margin: MARGIN,
    info: { Title: title, Author: "SBOM Platform", CreationDate: new Date(report.generatedAt) },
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

  doc.font("Helvetica-Bold").fontSize(18).fillColor(COLOR.text).text(title, MARGIN, MARGIN, { width: CONTENT_WIDTH });
  doc
    .font("Helvetica")
    .fontSize(8.5)
    .fillColor(COLOR.muted)
    .text(
      `${report.viewAs === "lead" ? "The squads you lead" : "Every squad"} · generated ${fmtDate(report.generatedAt)}. ` +
        "Application = the project's own dependencies; Runtime image = the image it is built on. The two are " +
        "never added together. KEV = findings on the list of Known Exploited Vulnerabilities. Accepted risks are left out of every number.",
      { width: CONTENT_WIDTH },
    );
  ctx.gap(12);

  if (report.teams.length === 0) ctx.paragraph("You lead no squad.");

  for (const team of report.teams) {
    ctx.heading(`Squad ${team.name}`, `${team.projectRows.length} projects`);
    statRow(ctx, [
      {
        label: "Projects",
        value: String(team.projectRows.length),
        note: team.totals.notChecked > 0 ? `${team.totals.notChecked} not checked yet` : undefined,
      },
      totalsTile("Application", team.totals.app, report.severities),
      totalsTile("Runtime image", team.totals.os, report.severities),
    ]);

    if (team.projectRows.length === 0) ctx.paragraph("No projects in this environment.");
    else {
      // Critical and high fit both halves side by side, as on the page; with medium and low the
      // page is too narrow, so each half gets its own table.
      const sets: Array<Array<"app" | "os">> = report.severities.length > 2 ? [["app"], ["os"]] : [["app", "os"]];
      sets.forEach((halves, i) => {
        if (i > 0) ctx.gap(6);
        const columns = projectColumns(report.severities, halves);
        groupLabels(ctx, columns);
        table(ctx, columns, team.projectRows);
      });
    }
    ctx.gap(8);

    ctx.heading("Accepted risks", "Still in force, ending soonest first. * ends within 14 days.");
    if (team.acceptedRisks.length === 0) ctx.paragraph("None.");
    else
      table(
        ctx,
        [
          { header: "Ends", width: 0.12, value: (r) => (r.expiresAt ? `${fmtDate(r.expiresAt)}${r.endingSoon ? " *" : ""}` : "no end date") },
          { header: "Advisory", width: 0.18, value: (r) => shownId(r), mono: true },
          { header: "Project", width: 0.18, value: (r) => r.projectName },
          { header: "Why", width: 0.36, value: (r) => r.reason },
          { header: "By", width: 0.16, value: (r) => r.acceptedBy ?? "" },
        ],
        team.acceptedRisks,
      );
    ctx.gap(8);

    ctx.heading(
      "Last four weeks",
      "Critical and high in the build each project had at the end of each week, as known today. Accepted risks left out.",
    );
    table(
      ctx,
      [
        { header: "Week ending", width: 0.3, value: (t) => fmtDate(t.weekEnding) },
        { header: "Critical", width: 0.2, align: "right", value: (t) => String(t.critical) },
        { header: "High", width: 0.2, align: "right", value: (t) => String(t.high) },
        { header: "Projects with a build", width: 0.3, align: "right", value: (t) => String(t.projectsCounted) },
      ],
      team.trend,
    );
    ctx.gap(14);
  }

  stampFooters(doc, title, report.generatedAt);
  doc.end();
  return finished;
}

/** One half's findings added up: critical and high large, medium and low (when shown) beneath. */
function totalsTile(label: string, totals: TeamSeverityTotals | null, severities: Severity[]) {
  const first = severities.slice(0, 2);
  const rest = severities.slice(2);
  return {
    label: `${label} (${first.map((s) => LETTER[s]).join(" / ")})`,
    value: totals ? first.map((s) => num(totals[s])).join(" / ") : "-",
    note: totals && rest.length > 0 ? rest.map((s) => `${s[0]!.toUpperCase()}${s.slice(1)} ${num(totals[s])}`).join(" · ") : undefined,
    tone: totals && (totals.critical > 0 || totals.high > 0) ? ("warn" as const) : undefined,
  };
}

const HALF_LABEL = { app: "Application", os: "Runtime image" } as const;

/** The page's table for these halves: project, then each half's packages, shown severities and exploited, then the last scan. */
function projectColumns(severities: Severity[], halves: Array<"app" | "os">): GroupedColumn[] {
  const fixed = { project: 0.19, lastScan: 0.13 };
  const perHalf = 2 + severities.length;
  const w = (1 - fixed.project - fixed.lastScan) / (perHalf * halves.length);
  const half = (h: "app" | "os"): GroupedColumn[] => [
    { header: "Pkgs", width: w, align: "right", group: HALF_LABEL[h], span: perHalf, value: (r) => num(r.vulnerabilities?.packages?.[h]) },
    ...severities.map((sev) => ({
      header: LETTER[sev],
      width: w,
      align: "right" as const,
      value: (r: ProjectInstanceSummary) => num(r.vulnerabilities?.bySide?.[h][sev]),
    })),
    { header: "KEV", width: w, align: "right", value: (r) => num(r.vulnerabilities?.exploited[h]) },
  ];
  return [
    { header: "Project", width: fixed.project, value: (r) => r.name },
    ...halves.flatMap(half),
    { header: "Last scan", width: fixed.lastScan, value: (r) => fmtDate(r.lastScanAt) },
  ];
}

/** "Application" and "Runtime image" over their columns, as on the page. */
function groupLabels(ctx: Layout, columns: GroupedColumn[]): void {
  const { doc } = ctx;
  // Room for the labels, the header and a couple of rows, so they never end a page alone.
  ctx.ensureSpace(60);
  const top = doc.y;
  let x = MARGIN;
  columns.forEach((col, i) => {
    if (col.group && col.span) {
      const width = columns.slice(i, i + col.span).reduce((sum, c) => sum + c.width * CONTENT_WIDTH, 0);
      doc.font("Helvetica-Bold").fontSize(7).fillColor(COLOR.text);
      doc.text(col.group.toUpperCase(), x, top, { width, align: "center", lineBreak: false, characterSpacing: 0.3 });
    }
    x += col.width * CONTENT_WIDTH;
  });
  doc.y = top + 10;
}
