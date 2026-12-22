/**
 * The few pieces of HTML every email is made of. Tables and inline styles only: desktop Outlook
 * ignores style sheets, and nothing may be loaded from outside. All text passes through `esc`.
 */

const FONT = "font-family:Segoe UI,Arial,sans-serif;";
const BORDER = "#d9dee5";

export function esc(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function paragraph(html: string, style = ""): string {
  return `<p style="margin:0 0 14px;${FONT}font-size:14px;line-height:21px;color:#1f2937;${style}">${html}</p>`;
}

export function heading(text: string): string {
  return `<p style="margin:18px 0 8px;${FONT}font-size:15px;line-height:21px;font-weight:bold;color:#111827;">${esc(text)}</p>`;
}

/** Administrator text: escaped, line breaks kept. */
export function plainText(text: string): string {
  return paragraph(esc(text.replace(/\r\n?/g, "\n")).replace(/ {2}/g, "&nbsp; ").replace(/\n/g, "<br>"));
}

export function notice(html: string, tone: "danger" | "muted"): string {
  const [bg, edge, color] = tone === "danger" ? ["#fdecec", "#e5a3a3", "#9b1c1c"] : ["#f4f6f8", BORDER, "#4b5563"];
  return `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 14px;"><tr><td bgcolor="${bg}" style="border:1px solid ${edge};padding:10px 12px;${FONT}font-size:14px;line-height:20px;color:${color};">${html}</td></tr></table>`;
}

export interface Column {
  label: string;
  right?: boolean;
}

/** `rows` cells are ready HTML: escape before passing them in. */
export function table(columns: Column[], rows: string[][]): string {
  const cell = (tag: "th" | "td", c: Column, html: string) =>
    `<${tag} align="${c.right ? "right" : "left"}" style="padding:7px 10px;border-bottom:1px solid ${BORDER};${FONT}font-size:13px;line-height:18px;color:${tag === "th" ? "#6b7280" : "#1f2937"};font-weight:${tag === "th" ? "bold" : "normal"};">${html}</${tag}>`;
  const head = `<tr>${columns.map((c) => cell("th", c, esc(c.label))).join("")}</tr>`;
  const body = rows.map((r) => `<tr>${r.map((html, i) => cell("td", columns[i]!, html)).join("")}</tr>`).join("");
  return `<table width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 14px;border-collapse:collapse;">${head}${body}</table>`;
}

export function figures(items: Array<{ label: string; value: string }>): string {
  const width = Math.floor(100 / Math.max(1, items.length));
  const cells = items.map(
    (i) =>
      `<td width="${width}%" valign="top" style="padding:10px 12px;border:1px solid ${BORDER};${FONT}color:#6b7280;font-size:12px;line-height:17px;">${esc(i.label)}<br><span style="font-size:20px;line-height:28px;font-weight:bold;color:#111827;">${esc(i.value)}</span></td>`,
  );
  return `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 10px;border-collapse:collapse;"><tr>${cells.join("")}</tr></table>`;
}

export function button(label: string, url: string): string {
  return `<table role="presentation" cellpadding="0" cellspacing="0" style="margin:4px 0 18px;"><tr><td bgcolor="#1f5fbf" style="padding:9px 18px;"><a href="${esc(url)}" style="${FONT}font-size:14px;color:#ffffff;text-decoration:none;font-weight:bold;">${esc(label)}</a></td></tr></table>`;
}

export function link(label: string, url: string): string {
  // Only web addresses: a report's own link is outside data.
  if (!/^https?:\/\//i.test(url)) return esc(label);
  return `<a href="${esc(url)}" style="color:#1f5fbf;">${esc(label)}</a>`;
}

export function page(input: { title: string; body: string; footer: string }): string {
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${esc(input.title)}</title></head>
<body style="margin:0;padding:0;background:#f4f6f8;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="#f4f6f8"><tr><td align="center" style="padding:20px 10px;">
<table role="presentation" width="640" cellpadding="0" cellspacing="0" bgcolor="#ffffff" style="width:100%;max-width:640px;border:1px solid ${BORDER};"><tr><td style="padding:22px 24px;">
${input.body}
<p style="margin:18px 0 0;padding-top:12px;border-top:1px solid ${BORDER};${FONT}font-size:12px;line-height:18px;color:#6b7280;">${esc(input.footer)}</p>
</td></tr></table></td></tr></table></body></html>`;
}
