import { staysOpenText, VULN_SCANNER_LABELS, type VersionCheck, type VulnScanner } from "@sbom/shared";
import { AdvisoryId } from "./AdvisoryId.tsx";
import { SEVERITY_ORDER, SeverityBadge } from "./Severity.tsx";
import { Badge } from "./ui.tsx";

const names = (scanners: readonly string[]) => scanners.map((s) => VULN_SCANNER_LABELS[s as VulnScanner] ?? s).join(", ");

/** What the scanners say about one package version. "Not checked" is never shown as clean. */
export function VersionCheckResult({ result: r, limit }: { result: VersionCheck; limit?: number }) {
  const sorted = [...r.advisories].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  const shown = limit ? sorted.slice(0, limit) : sorted;
  const checked = r.status === "no_known" || r.status === "vulnerable";
  return (
    <div className="space-y-3">
      {r.malicious && r.malicious.length > 0 ? (
        <div className="rounded-md border border-danger/40 bg-danger-subtle p-3 text-danger">
          <strong>Reported as malicious. Do not install it.</strong>
          {r.malicious.map((m) => (
            <div key={m.id} className="text-xs">
              {m.id}
              {m.summary ? `: ${m.summary}` : ""}
            </div>
          ))}
        </div>
      ) : null}

      {r.status === "no_known" ? (
        <p>
          <Badge tone="ok">No known vulnerabilities</Badge>{" "}
          <span className="text-text-muted">
            in {r.name} {r.version}. That is what is known today, not a promise. The platform cannot tell whether this
            version exists: a mistyped name or version also shows nothing.
          </span>
        </p>
      ) : r.status === "vulnerable" ? (
        <>
          <p>
            <Badge tone="danger">{r.advisories.length} known</Badge>{" "}
            <span className="text-text-muted">
              in {r.name} {r.version}.{r.recommendedVersion ? ` The recommended version is ${r.recommendedVersion}.${r.recommendedLeavesOpen > 0 ? ` ${staysOpenText(r.recommendedLeavesOpen)}` : ""}` : ""}
            </span>
          </p>
          <ul className="space-y-1">
            {shown.map((a) => (
              <li key={a.vulnerabilityId} className="flex flex-wrap items-center gap-2">
                <span className="w-16 shrink-0"><SeverityBadge severity={a.severity} /></span>
                <AdvisoryId id={a.vulnerabilityId} aliases={a.aliases} />
                <span className="text-xs text-text-muted">{a.fixedIn ? `fixed in ${a.fixedIn}` : "no fix known"}</span>
              </li>
            ))}
          </ul>
          {shown.length < sorted.length ? <p className="text-xs text-text-muted">and {sorted.length - shown.length} more</p> : null}
        </>
      ) : (
        <p className="text-text-muted">
          <Badge tone="neutral">Not checked</Badge> {r.message}
        </p>
      )}

      {checked ? (
        <p className="text-xs text-text-faint">
          {r.answeredBy.length > 0 ? `Checked by ${names(r.answeredBy)}` : "Checked"}
          {r.databaseBuiltAt ? `, database of ${new Date(r.databaseBuiltAt).toLocaleDateString()}` : ""}.
          {r.notAnsweredBy.length > 0 ? ` Not checked by ${names(r.notAnsweredBy)}.` : ""}
          {r.malicious === null ? " Not compared with the malicious package reports." : ""}
        </p>
      ) : null}
    </div>
  );
}
