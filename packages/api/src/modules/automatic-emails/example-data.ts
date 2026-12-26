import type { SeverityFour } from "@sbom/shared";
import type { EmailData, ShownSeverity } from "./email-data.js";
import type { TemplateTypeId } from "./registry.js";

/** Made-up figures for the preview, so a template can be looked at before anything has happened. */
const four = (critical: number, high: number, medium: number, low: number): SeverityFour => ({ critical, high, medium, low });

export function exampleData(type: TemplateTypeId, input: { publicUrl: string; severities: ShownSeverity[]; environmentName: string }): EmailData {
  const project = (name: string, open: SeverityFour, introduced: number, fixed: number, malicious = false) => ({
    instanceId: name, name, open, introduced, fixed, malicious,
  });
  return {
    environmentName: input.environmentName,
    recipientName: "Harbor",
    day: "2026-12-21",
    period:
      type === "monthly_report" ? { from: "2026-11-01", to: "2026-11-30" } : type === "daily_summary" ? { from: "2026-12-18", to: "2026-12-20" } : null,
    severities: input.severities,
    publicUrl: input.publicUrl,
    generatedAt: new Date("2026-12-21T07:00:00Z"),
    totals: async () => ({
      projects: 23, open: four(12, 136, 310, 153), introduced: four(2, 7, 11, 4), fixed: four(3, 11, 9, 2), exploited: 2, newProjects: 1,
    }),
    projects: async () => [
      project("checkout-web", four(3, 11, 20, 9), 4, 0, true),
      project("payments-api", four(2, 17, 31, 12), 3, 0),
      project("orders-service", four(1, 8, 14, 6), 2, 5),
      project("catalog-web", four(0, 6, 12, 3), 0, 9),
    ],
    malicious: async () =>
      type === "exploited_vulnerability"
        ? []
        : [
            {
              reports: ["MAL-0000-0001"], ecosystem: "npm", name: "example-colors", version: "9.9.9",
              summary: "Runs a script during installation that sends environment variables to an outside server.",
              referenceUrl: "https://example.com/reports/MAL-0000-0001",
              buildOnly: false,
              projects: [{ name: "checkout-web", inCurrentBuild: true, buildOnly: false }, ...(type === "malicious_package" ? [{ name: "catalog-web", inCurrentBuild: false, buildOnly: false }] : [])],
            },
          ],
    exploited: async () =>
      type === "malicious_package"
        ? []
        : [
            {
              id: "CVE-0000-0001", severity: "critical", summary: "Remote code execution when a crafted request is parsed.",
              projects: [
                { name: "payments-api", packageName: "example-web-core", version: "4.1.2", fix: "4.1.9", staysOpen: 2 },
                { name: "orders-service", packageName: "example-web-core", version: "4.1.0", fix: "4.1.9" },
              ],
            },
            {
              id: "CVE-0000-0002", severity: "high", summary: "Authentication can be bypassed.",
              projects: [{ name: "catalog-web", packageName: "example-auth", version: "2.0.3", fix: null, noFix: "No fix known" }],
            },
          ],
    reportPdf: async () => ({ filename: "sbom-report-production-2026-11.pdf", content: Buffer.alloc(0), contentType: "application/pdf" }),
  };
}
