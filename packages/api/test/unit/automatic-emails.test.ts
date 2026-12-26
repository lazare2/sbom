import { describe, expect, it } from "vitest";
import { saveAutomaticEmailSchema } from "@sbom/shared";
import { checkBlocks, recipientsLabel } from "../../src/modules/automatic-emails/automatic-emails.service.js";
import type { EmailData } from "../../src/modules/automatic-emails/email-data.js";
import { exampleData } from "../../src/modules/automatic-emails/example-data.js";
import { firstAndMore, TEMPLATE_TYPES, unknownPlaceholders, type TemplateBlock } from "../../src/modules/automatic-emails/registry.js";
import { renderEmail } from "../../src/modules/automatic-emails/render.js";
import { duePeriod, nextAttempt } from "../../src/modules/automatic-emails/schedule.js";

const TZ = "Europe/Berlin";
const example = (type: (typeof TEMPLATE_TYPES)[number]["type"], over: Partial<EmailData> = {}): EmailData => ({
  ...exampleData(type, { publicUrl: "https://sbom.example.com", severities: ["critical", "high"], environmentName: "Production" }),
  ...over,
});
const text = (value: string): TemplateBlock => ({ id: "t", type: "text", enabled: true, options: { text: value } });

describe("schedule", () => {
  const daily = (now: string, weekdaysOnly: boolean) =>
    duePeriod({ trigger: "daily", sendTime: "08:00", weekdaysOnly, timeZone: TZ, now: new Date(now) });

  it("on weekdays only, Monday covers Friday to Sunday and the weekend sends nothing", () => {
    expect(daily("2026-12-21T07:30:00Z", true)?.period).toEqual({ from: "2026-12-18", to: "2026-12-20" });
    expect(daily("2026-12-22T07:30:00Z", true)?.period).toEqual({ from: "2026-12-21", to: "2026-12-21" });
    expect(daily("2026-12-19T07:30:00Z", true)).toBeNull();
    expect(daily("2026-12-20T07:30:00Z", true)).toBeNull();
  });

  it("every day covers the day before, Monday too", () => {
    expect(daily("2026-12-21T07:30:00Z", false)?.period).toEqual({ from: "2026-12-20", to: "2026-12-20" });
  });

  it("is due at local time, and later the same day after an outage, but never for an older day", () => {
    expect(daily("2026-12-21T06:59:00Z", false)).toBeNull(); // 07:59 in Berlin
    expect(daily("2026-12-21T07:00:00Z", false)?.key).toBe("2026-12-21");
    const evening = daily("2026-12-21T21:00:00Z", false)!;
    expect(evening.key).toBe("2026-12-21");
    expect(evening.expiresAt.toISOString()).toBe("2026-12-21T23:00:00.000Z");
    expect(daily("2026-12-21T23:30:00Z", false)).toBeNull(); // already Tuesday there
  });

  it("the monthly report is due from the first working day, for the month before", () => {
    const monthly = (now: string) => duePeriod({ trigger: "monthly", sendTime: "09:30", weekdaysOnly: false, timeZone: TZ, now: new Date(now) });
    // 1 August 2026 is a Saturday.
    expect(monthly("2026-08-01T12:00:00Z")).toBeNull();
    expect(monthly("2026-08-03T07:29:00Z")).toBeNull();
    expect(monthly("2026-08-03T07:30:00Z")).toMatchObject({ key: "2026-07", period: { from: "2026-07-01", to: "2026-07-31" } });
    expect(monthly("2027-01-20T12:00:00Z")).toMatchObject({ key: "2026-12", period: { from: "2026-12-01", to: "2026-12-31" } });
  });

  it("tries six times with growing waits, and not after the email stopped being useful", () => {
    const now = new Date("2026-12-21T08:00:00Z");
    const waits = [1, 2, 3, 4, 5, 6].map((n) => {
      const next = nextAttempt(n, now, null);
      return next ? (next.getTime() - now.getTime()) / 60_000 : null;
    });
    expect(waits).toEqual([5, 15, 60, 240, 720, null]);
    expect(nextAttempt(4, now, new Date("2026-12-21T11:00:00Z"))).toBeNull();
  });
});

describe("rendering", () => {
  it.each(TEMPLATE_TYPES.map((t) => t.type))("%s names its environment in the body and fills every placeholder", async (type) => {
    const t = TEMPLATE_TYPES.find((x) => x.type === type)!;
    const r = await renderEmail({ type, subject: t.defaultSubject, blocks: t.defaultBlocks, data: example(type) });
    expect(r.html).toContain("Environment: <b>Production</b>");
    expect(r.text.startsWith("Environment: Production")).toBe(true);
    expect(r.subject).toContain("Production");
    expect(r.html + r.text + r.subject).not.toMatch(/\{\{|undefined|NaN/);
    // Nothing is loaded from outside, and nothing runs.
    expect(r.html).not.toMatch(/<img|<script|<link|<style|url\(|@import/i);
  });

  it("names the environment even when every block is off", async () => {
    const r = await renderEmail({ type: "daily_summary", subject: "x", blocks: [{ ...text("hi"), enabled: false }], data: example("daily_summary") });
    expect(r.html).toContain("Environment: <b>Production</b>");
    expect(r.text).not.toContain("hi");
  });

  it("escapes names from the data and text from administrators", async () => {
    const evil = `<img src=x onerror=alert(1)>"&'`;
    const data = example("malicious_package", {
      environmentName: evil,
      recipientName: evil,
      malicious: async () => [
        { reports: ["MAL-0000-0001"], ecosystem: evil, name: evil, version: evil, summary: evil, referenceUrl: "javascript:alert(1)", projects: [{ name: evil, inCurrentBuild: true }] },
      ],
    });
    const blocks = [text(`<b>bold</b> {{recipient}} ${evil}`), ...TEMPLATE_TYPES.find((t) => t.type === "malicious_package")!.defaultBlocks];
    const { html } = await renderEmail({ type: "malicious_package", subject: evil, blocks, data });
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<b>bold");
    expect(html).not.toContain('href="javascript:');
    expect(html).toContain("&lt;b&gt;bold&lt;/b&gt;");
  });

  it("keeps the subject on one line, whatever a name contains", async () => {
    const data = example("daily_summary", { environmentName: "Prod\r\nBcc: other@example.com" });
    const { subject } = await renderEmail({ type: "daily_summary", subject: "A\r\nB {{environment}}\u2028C", blocks: [], data });
    expect(subject).toBe("A B Prod Bcc: other@example.com C");
  });

  it("shows two or four severities, as the platform setting says", async () => {
    const blocks = TEMPLATE_TYPES.find((t) => t.type === "daily_summary")!.defaultBlocks;
    const two = await renderEmail({ type: "daily_summary", subject: "x", blocks, data: example("daily_summary") });
    expect(two.text).toContain("Open now: 148");
    expect(two.html).not.toContain(">Medium<");
    const four = await renderEmail({ type: "daily_summary", subject: "x", blocks, data: example("daily_summary", { severities: ["critical", "high", "medium", "low"] }) });
    expect(four.text).toContain("Open now: 611");
    expect(four.html).toContain(">Medium<");
    expect(four.text).toContain("Critical, high, medium and low findings");
  });

  it("says that nothing was recorded, instead of showing zeros", async () => {
    const blocks = TEMPLATE_TYPES.find((t) => t.type === "daily_summary")!.defaultBlocks;
    const r = await renderEmail({ type: "daily_summary", subject: "{{findings}}", blocks, data: example("daily_summary", { totals: async () => null }) });
    expect(r.text).toContain("No vulnerability data was recorded");
    expect(r.text).not.toContain("PROJECTS");
    expect(r.subject).toBe("n/a");
  });

  it("lists only projects with changes or serious problems, most urgent first, and says how many more", async () => {
    const p = (name: string, critical: number, introduced: number, malicious = false) => ({
      instanceId: name, name, open: { critical, high: 0, medium: 0, low: 0 }, introduced, fixed: 0, malicious,
    });
    const data = example("daily_summary", { projects: async () => [p("quiet", 0, 0), p("changed", 0, 2), p("critical", 4, 0), p("bad", 0, 0, true)] });
    const table = (options: Record<string, unknown>) =>
      renderEmail({ type: "daily_summary", subject: "x", blocks: [{ id: "p", type: "projects_table", enabled: true, options }], data });
    const some = (await table({ includeAll: false, limit: 2 })).text;
    expect(some.indexOf("bad")).toBeLessThan(some.indexOf("critical"));
    expect(some).toContain("and 1 more");
    expect(some).not.toContain("quiet");
    expect((await table({ includeAll: true, limit: 10 })).text).toContain("quiet");
  });

  it("asks for the figures once, however many blocks use them", async () => {
    let calls = 0;
    const { once } = await import("../../src/modules/automatic-emails/email-data.js");
    const totals = once(async () => ((calls += 1), example("daily_summary").totals()));
    const blocks = TEMPLATE_TYPES.find((t) => t.type === "daily_summary")!.defaultBlocks;
    await renderEmail({ type: "daily_summary", subject: "{{findings}}", blocks, data: example("daily_summary", { totals }) });
    expect(calls).toBe(1);
  });
});

describe("the KEV email", () => {
  it("says what the version leaves open, and shows a strange name as text", async () => {
    const t = TEMPLATE_TYPES.find((x) => x.type === "exploited_vulnerability")!;
    const name = '=1+1<img src=x onerror=alert(1)>';
    const line = { id: "CVE-0000-0001", severity: "critical", summary: null, projects: [{ name: "payments-api", packageName: name, version: "1.8.0", fix: "1.8.1", majorUpgrade: true, staysOpen: 7 }] };
    const r = await renderEmail({ type: "exploited_vulnerability", subject: t.defaultSubject, blocks: t.defaultBlocks, data: example("exploited_vulnerability", { exploited: async () => [line] as never }) });
    expect(r.html).toContain("1.8.1 (Major upgrade), 7 stay open");
    expect(r.html).toContain("=1+1&lt;img src=x");
    expect(r.html).not.toContain("<img src=x");
  });
});

describe("placeholders", () => {
  it("fills every monthly report placeholder there has been, old names included", async () => {
    const names = ["period", "projects", "applications", "findings", "critical", "high", "fixed", "resolved", "introduced", "net", "exploited", "newProjects", "attention", "generatedAt"];
    expect(unknownPlaceholders("monthly_report", names.map((n) => `{{${n}}}`))).toEqual([]);
    const { text: out } = await renderEmail({ type: "monthly_report", subject: "x", blocks: [text(names.map((n) => `${n}={{${n}}}`).join("\n"))], data: example("monthly_report") });
    expect(out).toContain("period=2026-11\n");
    expect(out).toContain("applications=23\n");
    expect(out).toContain("resolved=25\n");
    expect(out).toContain("net=-1\n");
    expect(out).toContain("attention=n/a");
    expect(out).not.toContain("{{");
  });

  it("reads well for one problem and for several", () => {
    expect(firstAndMore(["CVE-0000-0001"])).toBe("CVE-0000-0001");
    expect(firstAndMore(["CVE-0000-0001", "CVE-0000-0002", "CVE-0000-0001", "CVE-0000-0003"])).toBe("CVE-0000-0001 and 2 more");
  });

  it("names the ones that do not fit, and leaves them as typed", async () => {
    expect(unknownPlaceholders("malicious_package", ["{{package}} {{findings}} {{pakage}}"])).toEqual(["findings", "pakage"]);
    const { subject } = await renderEmail({ type: "malicious_package", subject: "{{package}} {{pakage}} {{constructor}}", blocks: [], data: example("malicious_package") });
    expect(subject).toBe("example-colors 9.9.9 {{pakage}} {{constructor}}");
  });
});

describe("what may be saved", () => {
  it("refuses blocks that do not fit, repeat or carry a bad option", () => {
    const b = (type: string, options: Record<string, string | number | boolean> = {}, id = type) => ({ id, type, enabled: true, options });
    expect(() => checkBlocks("daily_summary", [b("report_pdf")])).toThrow(/does not fit/);
    expect(() => checkBlocks("daily_summary", [b("totals"), b("totals", {}, "2")])).toThrow(/only be used once/);
    expect(() => checkBlocks("daily_summary", [b("projects_table", { limit: 5000 })])).toThrow(/whole number/);
    expect(checkBlocks("daily_summary", [b("text", { text: "a" }, "1"), b("text", { text: "b" }, "2")])).toHaveLength(2);
    // Unknown options are dropped, missing ones get their default.
    expect(checkBlocks("daily_summary", [b("projects_table", { html: "<b>" })])[0]!.options).toEqual({ includeAll: false, limit: 10 });
  });

  it("needs an environment and a recipient, and keeps the address rules", () => {
    const base = { name: "A", templateId: crypto.randomUUID(), environmentId: crypto.randomUUID() };
    expect(saveAutomaticEmailSchema.safeParse({ ...base, recipients: {} }).success).toBe(false);
    expect(saveAutomaticEmailSchema.safeParse({ ...base, recipients: { usersMode: "selected" } }).success).toBe(false);
    expect(saveAutomaticEmailSchema.safeParse({ ...base, environmentId: undefined, recipients: { usersMode: "all" } }).success).toBe(false);
    expect(saveAutomaticEmailSchema.safeParse({ ...base, recipients: { addresses: ["a@example.com, b@example.com"] } }).success).toBe(false);
    expect(saveAutomaticEmailSchema.safeParse({ ...base, recipients: { addresses: Array.from({ length: 51 }, (_, i) => `a${i}@example.com`) } }).success).toBe(false);
    expect(saveAutomaticEmailSchema.parse({ ...base, recipients: { addresses: ["A@example.com", "a@example.com"] } }).recipients.addresses).toEqual(["a@example.com"]);
  });

  it("describes the recipients without naming addresses", () => {
    const { recipients } = saveAutomaticEmailSchema.parse({
      name: "A", templateId: crypto.randomUUID(), environmentId: crypto.randomUUID(),
      recipients: { usersMode: "all", exceptUserIds: [crypto.randomUUID(), crypto.randomUUID()], tribesMode: "all", addresses: ["x@example.com"] },
    });
    expect(recipientsLabel(recipients)).toBe("All users except 2, all tribes, 1 address");
  });
});
