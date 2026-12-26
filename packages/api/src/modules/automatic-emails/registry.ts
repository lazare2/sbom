import { BUILD_ONLY_HELP, BUILD_ONLY_LABEL, staysOpenShort } from "@sbom/shared";
import type { MailAttachment } from "../reports/mailer.js";
import type { EmailData, EmailExploitedLine, EmailMaliciousLine, EmailProjectLine, ShownSeverity } from "./email-data.js";
import { button, esc, figures, heading, link, notice, paragraph, plainText, table, type Column } from "./html.js";

/**
 * Every template type, block and placeholder there is.
 *
 * Adding one is one entry here: the scheduler, the sender, the preview and the editor all read these
 * lists. A block says which template types it fits, which options it has (the editor draws them from
 * the description), and how it looks as HTML and as plain text.
 */

export type TemplateTypeId = "monthly_report" | "daily_summary" | "exploited_vulnerability" | "malicious_package";

export interface TemplateBlock {
  id: string;
  type: string;
  enabled: boolean;
  options: Record<string, unknown>;
}

export interface OptionField {
  key: string;
  label: string;
  kind: "boolean" | "number" | "text" | "longtext";
  default: boolean | number | string;
  min?: number;
  max?: number;
  maxLength?: number;
}

export interface Rendered {
  html: string;
  text: string;
  attachments?: MailAttachment[];
}

interface BlockContext {
  data: EmailData;
  /** Fills placeholders in administrator text. */
  fill: (template: string) => string;
  /** The enabled blocks beside this one: details and projects are shown together when adjacent. */
  previous: string | null;
  next: string | null;
}

export interface BlockDefinition {
  type: string;
  label: string;
  description: string;
  fits: readonly TemplateTypeId[];
  repeatable?: boolean;
  options: OptionField[];
  /** Null leaves the block out of this email. */
  render(ctx: BlockContext, options: Record<string, unknown>): Promise<Rendered | null>;
}

export interface TemplateTypeDefinition {
  type: TemplateTypeId;
  label: string;
  /** What it can report on. A later "all environments" kind adds a value here. */
  scope: "environment";
  trigger: "monthly" | "daily" | "check";
  title(data: EmailData): string;
  footer: string;
  defaultSubject: string;
  defaultBlocks: TemplateBlock[];
}

const ALL: readonly TemplateTypeId[] = ["monthly_report", "daily_summary", "exploited_vulnerability", "malicious_package"];
const SCHEDULED: readonly TemplateTypeId[] = ["monthly_report", "daily_summary"];
const MAX_PROBLEMS = 20;
const MAX_PROJECTS = 20;

const SEVERITY_LABEL: Record<ShownSeverity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

export const num = (n: number): string => n.toLocaleString("en-US");
export const signed = (n: number): string => (n > 0 ? `+${num(n)}` : num(n));

export function sumShown(counts: Record<ShownSeverity, number>, severities: readonly ShownSeverity[]): number {
  return severities.reduce((total, s) => total + counts[s], 0);
}

function severityWords(severities: readonly ShownSeverity[]): string {
  const names = severities.map((s, i) => (i === 0 ? SEVERITY_LABEL[s] : s));
  return names.length < 2 ? (names[0] ?? "") : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/** `Friday, December 18`, for a calendar day. */
export function longDay(day: string, withYear = false): string {
  return new Date(`${day}T00:00:00Z`).toLocaleDateString("en-US", {
    timeZone: "UTC",
    month: "long",
    day: "numeric",
    ...(withYear ? { year: "numeric" } : { weekday: "long" }),
  });
}

function monthName(day: string): string {
  return new Date(`${day}T00:00:00Z`).toLocaleDateString("en-US", { timeZone: "UTC", month: "long", year: "numeric" });
}

const link2 = (data: EmailData, path: string): string => {
  const base = data.publicUrl.replace(/\/+$/, "");
  return `${base}${path}?environment=${encodeURIComponent(data.environmentName)}`;
};

const andMore = (total: number, shown: number): string | null => (total > shown ? `and ${num(total - shown)} more` : null);

const packageLabel = (p: { name: string; version: string | null }): string => (p.version ? `${p.name} ${p.version}` : p.name);

const reportWords = (m: EmailMaliciousLine): string => `Report ${m.reports.join(", ")}`;

const whereWords = (p: { inCurrentBuild: boolean; buildOnly: boolean }): string => `${p.inCurrentBuild ? "In the current build" : "In an earlier build only"}${p.buildOnly ? ", used while building only" : ""}`;

/** What is special about packages that are not in the product. */
const buildOnlyText = `${BUILD_ONLY_LABEL}: ${BUILD_ONLY_HELP}`;

/** Most urgent first: malicious, then by severity, then by what is new. */
export function byUrgency(a: EmailProjectLine, b: EmailProjectLine): number {
  return (
    Number(b.malicious) - Number(a.malicious) ||
    b.open.critical - a.open.critical ||
    b.open.high - a.open.high ||
    b.introduced - a.introduced ||
    a.name.localeCompare(b.name)
  );
}

function rows(columns: string[], lines: string[][]): string {
  return lines.map((l) => `  ${l.map((v, i) => (i === 0 ? v : `${columns[i]}: ${v}`)).join(" | ")}`).join("\n");
}

function exploitedProjects(line: EmailExploitedLine): Rendered {
  const shown = line.projects.slice(0, MAX_PROJECTS);
  const cells = shown.map((p) => [p.name, packageLabel({ name: p.packageName, version: p.version }), p.fix ? `${p.fix}${p.majorUpgrade ? " (Major upgrade)" : ""}${p.staysOpen ? `, ${staysOpenShort(p.staysOpen)}` : ""}` : (p.noFix ?? "No fix yet")]);
  const more = andMore(line.projects.length, shown.length);
  const columns = ["Project", "Package", "Upgrade to"];
  return {
    html: table(columns.map((label) => ({ label })), cells.map((r) => r.map(esc))) + (more ? paragraph(esc(more)) : ""),
    text: rows(columns, cells) + (more ? `\n  ${more}` : ""),
  };
}

function maliciousProjects(line: EmailMaliciousLine): Rendered {
  const shown = line.projects.slice(0, MAX_PROJECTS);
  const cells = shown.map((p) => [p.name, whereWords(p)]);
  const more = andMore(line.projects.length, shown.length);
  const columns = ["Project", "Where"];
  return {
    html: table(columns.map((label) => ({ label })), cells.map((r) => r.map(esc))) + (more ? paragraph(esc(more)) : ""),
    text: rows(columns, cells) + (more ? `\n  ${more}` : ""),
  };
}

function join(parts: Array<Rendered | null>): Rendered | null {
  const present = parts.filter((p): p is Rendered => p !== null);
  if (present.length === 0) return null;
  return { html: present.map((p) => p.html).join("\n"), text: present.map((p) => p.text).join("\n\n") };
}

const moreProblems = (total: number): Rendered | null => {
  const more = andMore(total, Math.min(total, MAX_PROBLEMS));
  return more ? { html: paragraph(esc(`${more}. See the platform for the full list.`)), text: `${more}. See the platform for the full list.` } : null;
};

export const BLOCKS: readonly BlockDefinition[] = [
  {
    type: "text",
    label: "Text",
    description: "Your own text. Placeholders are filled in.",
    fits: ALL,
    repeatable: true,
    options: [{ key: "text", label: "Text", kind: "longtext", default: "", maxLength: 10_000 }],
    async render({ fill }, options) {
      const text = fill(String(options.text ?? "")).trim();
      return text === "" ? null : { html: plainText(text), text };
    },
  },
  {
    type: "malicious_packages",
    label: "Malicious packages",
    description: "Only shown when there are some.",
    fits: SCHEDULED,
    options: [],
    async render({ data }) {
      const found = await data.malicious();
      if (found.length === 0) return null;
      const shown = found.slice(0, MAX_PROBLEMS);
      const title = `${num(found.length)} malicious package${found.length === 1 ? "" : "s"}`;
      const line = (m: EmailMaliciousLine) => {
        const names = m.projects.slice(0, 5).map((p) => p.name).join(", ");
        const more = andMore(m.projects.length, 5);
        const current = m.projects.some((p) => p.inCurrentBuild);
        return `${packageLabel(m)} (${m.ecosystem}) in ${names}${more ? ` ${more}` : ""}, ${current ? "in the current build" : "in an earlier build only"}${m.buildOnly ? ", used while building only" : ""}.`;
      };
      const todo = "Remove it and change the credentials its build could read.";
      const more = andMore(found.length, shown.length);
      const lines = [...shown.map(line), ...(more ? [more] : []), ...(found.some((m) => m.buildOnly) ? [buildOnlyText] : []), todo];
      return {
        html: notice(`<b>${esc(title)}</b><br>${lines.map(esc).join("<br>")}`, "danger"),
        text: `${title.toUpperCase()}\n${lines.map((l) => `  ${l}`).join("\n")}`,
      };
    },
  },
  {
    type: "totals",
    label: "Totals",
    description: "Open now, introduced, fixed, net.",
    fits: SCHEDULED,
    options: [],
    async render({ data }) {
      const t = await data.totals();
      if (!t) {
        const none = "No vulnerability data was recorded for this period, so there are no totals.";
        return { html: notice(esc(none), "muted"), text: none };
      }
      const introduced = sumShown(t.introduced, data.severities);
      const fixed = sumShown(t.fixed, data.severities);
      const items = [
        { label: "Open now", value: num(sumShown(t.open, data.severities)) },
        { label: "Introduced", value: signed(introduced) },
        { label: "Fixed", value: signed(-fixed) },
        { label: "Net", value: signed(introduced - fixed) },
      ];
      const visible = sumShown(t.newlyVisible ?? { critical: 0, high: 0, medium: 0, low: 0 }, data.severities);
      const paused = t.sourceNotChecked ?? 0;
      const note = [
        `${severityWords(data.severities)} findings, in the ${num(t.projects)} project${t.projects === 1 ? "" : "s"} you can see.`,
        ...(visible > 0 ? [`${num(visible)} more became visible because source packages were checked; they are not counted as introduced.`] : []),
        ...(paused > 0
          ? [`Source not checked for ${num(paused)} project${paused === 1 ? "" : "s"} that had it checked before: their source findings are missing from "Open now" and are not counted as fixed.`]
          : []),
      ].join(" ");
      return {
        html: figures(items) + paragraph(esc(note), "font-size:13px;color:#6b7280;"),
        text: `${items.map((i) => `  ${i.label}: ${i.value}`).join("\n")}\n  ${note}`,
      };
    },
  },
  {
    type: "projects_table",
    label: "Projects table",
    description: "Projects with changes, critical findings or malicious packages, most urgent first.",
    fits: SCHEDULED,
    options: [
      { key: "includeAll", label: "Include all projects", kind: "boolean", default: false },
      { key: "limit", label: "At most this many rows", kind: "number", default: 10, min: 1, max: 100 },
    ],
    async render({ data }, options) {
      // Without recorded history a row of zeros would say "clean".
      if (!(await data.totals())) return null;
      const all = await data.projects();
      const wanted = (options.includeAll === true
        ? all
        : all.filter((p) => p.malicious || p.open.critical > 0 || p.introduced > 0 || p.fixed > 0)
      ).toSorted(byUrgency);
      if (wanted.length === 0) return null;
      const shown = wanted.slice(0, Number(options.limit) || 10);
      const columns: Column[] = [
        { label: "Project" },
        ...data.severities.map((s) => ({ label: SEVERITY_LABEL[s], right: true })),
        { label: "Introduced", right: true },
        { label: "Fixed", right: true },
      ];
      const figuresOf = (p: EmailProjectLine) => [...data.severities.map((s) => num(p.open[s])), num(p.introduced), num(p.fixed)];
      const more = andMore(wanted.length, shown.length);
      return {
        html:
          heading("Projects") +
          table(
            columns,
            shown.map((p) => [
              esc(p.name) + (p.malicious ? `<br><span style="color:#9b1c1c;font-weight:bold;">malicious package</span>` : ""),
              ...figuresOf(p).map(esc),
            ]),
          ) +
          (more ? paragraph(link(more, link2(data, "/projects"))) : ""),
        text:
          "PROJECTS\n" +
          rows(columns.map((c) => c.label), shown.map((p) => [p.name + (p.malicious ? " (malicious package)" : ""), ...figuresOf(p)])) +
          (more ? `\n  ${more}: ${link2(data, "/projects")}` : ""),
      };
    },
  },
  {
    type: "exploited_vulnerabilities",
    label: "KEV vulnerabilities",
    description: "Open findings on the KEV list (Known Exploited Vulnerabilities, used in real attacks). Only shown when there are some.",
    fits: SCHEDULED,
    options: [{ key: "limit", label: "At most this many rows", kind: "number", default: 10, min: 1, max: 50 }],
    async render({ data }, options) {
      const found = await data.exploited();
      if (found.length === 0) return null;
      const shown = found.slice(0, Number(options.limit) || 10);
      const cells = shown.map((e) => [e.id, SEVERITY_LABEL[e.severity as ShownSeverity] ?? e.severity, num(new Set(e.projects.map((p) => p.name)).size)]);
      const more = andMore(found.length, shown.length);
      const columns = ["Vulnerability", "Severity", "Projects"];
      return {
        html:
          heading("Known Exploited Vulnerabilities (KEV)") +
          table([{ label: columns[0]! }, { label: columns[1]! }, { label: columns[2]!, right: true }], cells.map((r) => r.map(esc))) +
          (more ? paragraph(esc(more)) : ""),
        text: `KNOWN EXPLOITED VULNERABILITIES (KEV)\n${rows(columns, cells)}${more ? `\n  ${more}` : ""}`,
      };
    },
  },
  {
    type: "vulnerability_details",
    label: "Vulnerability details",
    description: "Each vulnerability, its severity and what it is.",
    fits: ["exploited_vulnerability"],
    options: [],
    async render({ data, next }) {
      const found = await data.exploited();
      return join([
        ...found.slice(0, MAX_PROBLEMS).map((e) => {
          const severity = SEVERITY_LABEL[e.severity as ShownSeverity] ?? e.severity;
          const about = e.summary ?? "";
          const own: Rendered = {
            html: heading(`${e.id} - ${severity}`) + (about ? paragraph(esc(about)) : ""),
            text: `${e.id} - ${severity}${about ? `\n  ${about}` : ""}`,
          };
          return next === "affected_projects" ? join([own, exploitedProjects(e)]) : own;
        }),
        moreProblems(found.length),
      ]);
    },
  },
  {
    type: "package_details",
    label: "Package details",
    description: "Each malicious package, its report and what it does.",
    fits: ["malicious_package"],
    options: [],
    async render({ data, next }) {
      const found = await data.malicious();
      return join([
        ...found.slice(0, MAX_PROBLEMS).map((m) => {
          const name = `${packageLabel(m)} (${m.ecosystem})${m.buildOnly ? ", build only" : ""}`;
          const own: Rendered = {
            html:
              heading(name) +
              (m.summary ? paragraph(esc(m.summary)) : "") +
              (m.buildOnly ? paragraph(esc(BUILD_ONLY_HELP)) : "") +
              paragraph(m.referenceUrl ? link(reportWords(m), m.referenceUrl) : esc(reportWords(m))),
            text: `${name}${m.summary ? `\n  ${m.summary}` : ""}${m.buildOnly ? `\n  ${BUILD_ONLY_HELP}` : ""}\n  ${reportWords(m)}${m.referenceUrl ? `: ${m.referenceUrl}` : ""}`,
          };
          return next === "affected_projects" ? join([own, maliciousProjects(m)]) : own;
        }),
        moreProblems(found.length),
      ]);
    },
  },
  {
    type: "affected_projects",
    label: "Affected projects",
    description: "Shown under each problem when it comes right after the details.",
    fits: ["exploited_vulnerability", "malicious_package"],
    options: [],
    async render({ data, previous }) {
      if (previous === "vulnerability_details" || previous === "package_details") return null;
      const exploited = (await data.exploited()).slice(0, MAX_PROBLEMS);
      const malicious = (await data.malicious()).slice(0, MAX_PROBLEMS);
      return join([
        ...exploited.map((e) => join([{ html: heading(e.id), text: e.id }, exploitedProjects(e)])),
        ...malicious.map((m) => join([{ html: heading(packageLabel(m)), text: packageLabel(m) }, maliciousProjects(m)])),
      ]);
    },
  },
  {
    type: "what_to_do",
    label: "What to do",
    description: "The steps for this kind of problem.",
    fits: ["exploited_vulnerability", "malicious_package"],
    options: [],
    async render({ data }) {
      const steps =
        (await data.malicious()).length > 0
          ? [
              "Remove the package and build again.",
              "Change every password, token and key the build machine could read. The package ran when it was installed, so removing it does not undo that.",
              "Read the report to see exactly what it does.",
            ]
          : [
              "Upgrade to the version shown and build again.",
              "No version shown: limit access, replace the package, or accept the risk.",
              "Check the logs for signs of an attack.",
            ];
      const lines = steps.map((s, i) => `${i + 1}. ${s}`);
      return { html: heading("What to do") + paragraph(lines.map(esc).join("<br>")), text: `WHAT TO DO\n${lines.map((l) => `  ${l}`).join("\n")}` };
    },
  },
  {
    type: "report_pdf",
    label: "Report as PDF",
    description: "Attaches the monthly report, limited to the projects the recipient can see.",
    fits: ["monthly_report"],
    options: [],
    async render({ data }) {
      const file = await data.reportPdf();
      if (!file) return null;
      return {
        html: paragraph(esc(`Attachment: ${file.filename}`), "font-size:13px;color:#6b7280;"),
        text: `Attachment: ${file.filename}`,
        attachments: [file],
      };
    },
  },
  {
    type: "button",
    label: "Button",
    description: "A link to the platform.",
    fits: ALL,
    options: [{ key: "label", label: "Text on the button", kind: "text", default: "Open the platform", maxLength: 60 }],
    async render({ data }, options) {
      const label = String(options.label ?? "").trim() || "Open the platform";
      const url = defaultLink(data);
      return { html: button(label, await url), text: `${label}: ${await url}` };
    },
  },
];

/** The page an email points to: malicious packages, exploited findings, or the overview. */
export async function defaultLink(data: EmailData): Promise<string> {
  if (data.period) return link2(data, "/");
  return link2(data, (await data.malicious()).length > 0 ? "/malicious" : "/vulnerabilities");
}

const block = (type: string, options: Record<string, unknown> = {}, id = type): TemplateBlock => ({ id, type, enabled: true, options });

export const TEMPLATE_TYPES: readonly TemplateTypeDefinition[] = [
  {
    type: "monthly_report",
    label: "Monthly Report",
    scope: "environment",
    trigger: "monthly",
    title: (d) => `Vulnerability report for ${d.period ? monthName(d.period.from) : "last month"}`,
    footer: "Sent by SBOM Platform. Figures cover the projects you can see in this environment.",
    defaultSubject: "Dependency and vulnerability report - {{environment}} - {{period}}",
    defaultBlocks: [
      block("text", { text: "Dear all,\n\nAttached is the vulnerability report for {{period}}.\n\nProjects scanned: {{projects}}\nKnown exploited (KEV): {{exploited}}" }),
      block("totals"),
      block("text", { text: "The PDF shows what changed compared with earlier periods, the most vulnerable projects and packages, and the figures per squad and tribe." }, "text2"),
      block("report_pdf"),
      block("button", { label: "Open the platform" }),
    ],
  },
  {
    type: "daily_summary",
    label: "Daily Summary",
    scope: "environment",
    trigger: "daily",
    title: () => "Daily summary",
    footer: "Sent by SBOM Platform. You can turn off the daily summary in My Profile.",
    defaultSubject: "Daily summary - {{environment}} - {{date}}",
    defaultBlocks: [
      block("malicious_packages"),
      block("totals"),
      block("projects_table", { includeAll: false, limit: 10 }),
      block("button", { label: "Open the platform" }),
      block("text", { text: "A new finding does not always mean the project changed: it can be a vulnerability that was published in this period." }),
    ],
  },
  {
    type: "exploited_vulnerability",
    label: "KEV Alert",
    scope: "environment",
    trigger: "check",
    title: () => "A known exploited vulnerability (KEV) affects your projects",
    footer: "Sent by SBOM Platform. You get this because you can see these projects.",
    defaultSubject: "Known exploited vulnerability (KEV) - {{environment}} - {{vulnerability}}",
    defaultBlocks: [
      block("text", { text: "These vulnerabilities are on the KEV list (Known Exploited Vulnerabilities): they are used in real attacks. Fix them first." }),
      block("vulnerability_details"),
      block("affected_projects"),
      block("what_to_do"),
      block("button", { label: "See the findings" }),
    ],
  },
  {
    type: "malicious_package",
    label: "Malicious Package",
    scope: "environment",
    trigger: "check",
    title: () => "A malicious package was found in your projects",
    footer: "Sent by SBOM Platform. You get this because you can see these projects.",
    defaultSubject: "Malicious package - {{environment}} - {{package}}",
    defaultBlocks: [
      block("package_details"),
      block("affected_projects"),
      block("what_to_do"),
      block("button", { label: "See the malicious packages" }),
    ],
  },
];

export interface PlaceholderDefinition {
  key: string;
  description: string;
  example: string;
  fits: readonly TemplateTypeId[];
  /** Still filled in for older templates, not offered in the editor. */
  hidden?: boolean;
}

/** `CVE-0000-0001 and 2 more`: how a single-value placeholder reads when there are several. */
export function firstAndMore(values: readonly string[]): string {
  const unique = [...new Set(values)];
  if (unique.length === 0) return "none";
  return unique.length === 1 ? unique[0]! : `${unique[0]} and ${num(unique.length - 1)} more`;
}

export const PLACEHOLDERS: readonly PlaceholderDefinition[] = [
  { key: "environment", description: "Name of the environment", example: "Production", fits: ALL },
  { key: "recipient", description: "Who receives it", example: "Harbor", fits: ALL },
  { key: "date", description: "Day it is sent", example: "December 21, 2026", fits: ALL },
  { key: "link", description: "Address of the matching page", example: "https://sbom.example.com/", fits: ALL },
  { key: "period", description: "Days or month covered", example: "2026-11, or Dec 18 to Dec 20, 2026", fits: SCHEDULED },
  { key: "projects", description: "Projects scanned", example: "23", fits: SCHEDULED },
  { key: "findings", description: "Open findings, Critical to Low", example: "611", fits: SCHEDULED },
  { key: "critical", description: "Open critical findings", example: "12", fits: SCHEDULED },
  { key: "high", description: "Open high findings", example: "136", fits: SCHEDULED },
  { key: "introduced", description: "Findings added in the period", example: "24", fits: SCHEDULED },
  { key: "fixed", description: "Findings fixed in the period", example: "25", fits: SCHEDULED },
  { key: "net", description: "Introduced minus fixed", example: "-1", fits: SCHEDULED },
  { key: "exploited", description: "Open findings on the KEV list", example: "2", fits: SCHEDULED },
  { key: "newProjects", description: "Projects first scanned in the period", example: "1", fits: SCHEDULED },
  { key: "generatedAt", description: "Time the figures were taken", example: "2026-12-21 07:00 UTC", fits: ALL },
  { key: "vulnerability", description: "The vulnerability, or the first and how many more", example: "CVE-0000-0001 and 2 more", fits: ["exploited_vulnerability"] },
  { key: "package", description: "The package, or the first and how many more", example: "example-colors 9.9.9 and 1 more", fits: ["exploited_vulnerability", "malicious_package"] },
  { key: "project", description: "The project, or the first and how many more", example: "payments-api and 3 more", fits: ["exploited_vulnerability", "malicious_package"] },
  { key: "count", description: "How many problems this email is about", example: "2", fits: ["exploited_vulnerability", "malicious_package"] },
  { key: "applications", description: "Old name of projects", example: "23", fits: SCHEDULED, hidden: true },
  { key: "resolved", description: "Old name of fixed", example: "25", fits: SCHEDULED, hidden: true },
  { key: "attention", description: "Only in reports from before 0.8", example: "n/a", fits: SCHEDULED, hidden: true },
];

export function templateType(type: string): TemplateTypeDefinition {
  const found = TEMPLATE_TYPES.find((t) => t.type === type);
  if (!found) throw new Error(`unknown email template type "${type}"`);
  return found;
}

export function blockDefinition(type: string): BlockDefinition | undefined {
  return BLOCKS.find((b) => b.type === type);
}

/** The placeholders in a text that will not be filled in for this template type. */
export function unknownPlaceholders(type: TemplateTypeId, texts: readonly string[]): string[] {
  const known = new Set(PLACEHOLDERS.filter((p) => p.fits.includes(type)).map((p) => p.key));
  const found = texts.flatMap((t) => [...t.matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]!));
  return [...new Set(found.filter((k) => !known.has(k)))];
}
