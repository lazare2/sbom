import { renderTemplate, type MailAttachment } from "../reports/mailer.js";
import type { EmailData } from "./email-data.js";
import { esc, page, paragraph } from "./html.js";
import {
  blockDefinition,
  defaultLink,
  firstAndMore,
  longDay,
  num,
  signed,
  templateType,
  type TemplateBlock,
  type TemplateTypeId,
} from "./registry.js";

export interface RenderedEmail {
  subject: string;
  html: string;
  text: string;
  attachments: MailAttachment[];
}

const NOT_KNOWN = "n/a";

/** Every placeholder's value for this recipient. A figure that was not recorded reads "n/a", never 0. */
export async function placeholderValues(type: TemplateTypeId, data: EmailData): Promise<Record<string, string>> {
  const values: Record<string, string> = {
    environment: data.environmentName,
    recipient: data.recipientName,
    date: longDay(data.day, true),
    link: await defaultLink(data),
    generatedAt: `${data.generatedAt.toISOString().slice(0, 16).replace("T", " ")} UTC`,
  };
  if (templateType(type).trigger === "check") {
    const [exploited, malicious] = await Promise.all([data.exploited(), data.malicious()]);
    const withVersion = (name: string, version: string | null) => (version ? `${name} ${version}` : name);
    values.vulnerability = firstAndMore(exploited.map((e) => e.id));
    values.package = firstAndMore([
      ...malicious.map((m) => withVersion(m.name, m.version)),
      ...exploited.flatMap((e) => e.projects.map((p) => withVersion(p.packageName, p.version))),
    ]);
    values.project = firstAndMore([...malicious, ...exploited].flatMap((x) => x.projects.map((p) => p.name)));
    values.count = num(exploited.length + malicious.length);
    return values;
  }

  const t = await data.totals();
  const all = (c: { critical: number; high: number; medium: number; low: number }) => c.critical + c.high + c.medium + c.low;
  const show = (n: number | undefined) => (n === undefined ? NOT_KNOWN : num(n));
  if (data.period) {
    const { from, to } = data.period;
    values.period =
      type === "monthly_report" ? from.slice(0, 7) : from === to ? longDay(from, true) : `${longDay(from, true)} to ${longDay(to, true)}`;
  }
  values.projects = show(t?.projects);
  values.applications = values.projects;
  values.findings = show(t ? all(t.open) : undefined);
  values.critical = show(t?.open.critical);
  values.high = show(t?.open.high);
  values.introduced = show(t ? all(t.introduced) : undefined);
  values.fixed = show(t ? all(t.fixed) : undefined);
  values.resolved = values.fixed;
  values.net = t ? signed(all(t.introduced) - all(t.fixed)) : NOT_KNOWN;
  values.exploited = show(t?.exploited);
  values.newProjects = show(t?.newProjects);
  values.attention = NOT_KNOWN;
  return values;
}

/** Header values must stay on one line, whatever a name or an administrator put in them. */
export function oneLine(value: string): string {
  // eslint-disable-next-line no-control-regex
  return value.replace(/[\u0000-\u001f\u007f\u0085\u2028\u2029]+/g, " ").replace(/ {2,}/g, " ").trim();
}

/** The one renderer: preview, test and real sending all come through here. */
export async function renderEmail(input: {
  type: TemplateTypeId;
  subject: string;
  blocks: readonly TemplateBlock[];
  data: EmailData;
  test?: boolean;
}): Promise<RenderedEmail> {
  const { type, data } = input;
  const definition = templateType(type);
  const values = await placeholderValues(type, data);
  const fill = (template: string) => renderTemplate(template, values);

  const subject = oneLine(`${input.test ? "[Test] " : ""}${fill(input.subject)}`).slice(0, 300);
  const title = definition.title(data);
  const covers = data.period && definition.trigger === "daily" ? coversLine(data.period) : null;

  // Fixed: no template can leave out which environment the figures are from.
  const html = [
    paragraph(`Environment: <b>${esc(data.environmentName)}</b>`, "font-size:13px;color:#4b5563;"),
    `<p style="margin:0 0 ${covers ? 4 : 14}px;font-family:Segoe UI,Arial,sans-serif;font-size:19px;line-height:26px;font-weight:bold;color:#111827;">${esc(title)}</p>`,
    ...(covers ? [paragraph(esc(covers), "font-size:13px;color:#6b7280;")] : []),
  ];
  const text = [`Environment: ${oneLine(data.environmentName)}`, covers ? `${title}\n${covers}` : title];
  const attachments: MailAttachment[] = [];

  const active = input.blocks.filter((b) => b.enabled && blockDefinition(b.type)?.fits.includes(type));
  for (const [i, b] of active.entries()) {
    const rendered = await blockDefinition(b.type)!.render(
      { data, fill, previous: active[i - 1]?.type ?? null, next: active[i + 1]?.type ?? null },
      b.options,
    );
    if (!rendered) continue;
    html.push(rendered.html);
    text.push(rendered.text);
    attachments.push(...(rendered.attachments ?? []));
  }

  return {
    subject,
    html: page({ title: subject, body: html.join("\n"), footer: definition.footer }),
    text: `${[...text, `--\n${definition.footer}`].join("\n\n")}\n`,
    attachments,
  };
}

function coversLine(period: { from: string; to: string }): string {
  return period.from === period.to ? `Covers ${longDay(period.from)}.` : `Covers ${longDay(period.from)} to ${longDay(period.to)}.`;
}
