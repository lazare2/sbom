import { BUILD_ONLY_HELP, BUILD_ONLY_LABEL, BUILD_PACKAGES_UNKNOWN, type BuildPackagesStatus } from "@sbom/shared";
import { formatNumber } from "../lib/format.ts";
import { useCheckBuildPackages, useProjectSource } from "../lib/source.ts";
import { Badge, Button, Field, FormError } from "./ui.tsx";

/** On a malicious package that is used while building and is not in the product. */
export function BuildOnlyBadge() {
  return (
    <Badge tone="info" title={BUILD_ONLY_HELP}>
      {BUILD_ONLY_LABEL}
    </Badge>
  );
}

/** Build packages are checked, but not (yet) those of this build: a zero says nothing about them. */
export const buildPackagesUnknown = (b: BuildPackagesStatus | null | undefined): boolean => !!b && b.on && BUILD_PACKAGES_UNKNOWN.includes(b.state);

const time = (iso: string) => new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

/** "742 checked, none malicious", with the malicious ones in red. */
export function BuildPackagesText({ status: b }: { status: BuildPackagesStatus }) {
  const malicious = b.malicious > 0 ? <Badge tone="danger">{formatNumber(b.malicious)} malicious</Badge> : null;
  switch (b.state) {
    case "checked":
      return malicious ? (
        <>
          {malicious} {formatNumber(b.packages ?? 0)} checked
        </>
      ) : b.packages === 0 ? (
        "None in the lock file"
      ) : (
        `${formatNumber(b.packages ?? 0)} checked, none malicious`
      );
    case "cannot_tell":
      return "Checked as normal packages";
    case "none":
      return <span className="text-text-muted">Nothing to read</span>;
    case "failed":
      return (
        <>
          {malicious} <span className="text-warn">Could not be read</span>
        </>
      );
    default:
      return (
        <>
          {malicious} <span className="text-text-muted">Not checked</span>
        </>
      );
  }
}

/** What else is to say, under the state. */
export function buildPackagesNote(b: BuildPackagesStatus): string | null {
  const parts = [
    b.state === "cannot_tell" ? "The lock file does not say which packages are for building only." : null,
    b.why,
    b.partly ? "One lock file does not say which packages are for building only: those are checked as normal packages." : null,
    b.nextAttemptAt ? `Tried again at ${time(b.nextAttemptAt)}.` : null,
    b.state === "failed" || b.nextAttemptAt ? "The packages above are not affected." : null,
  ].filter(Boolean);
  return parts.length > 0 ? parts.join(" ") : null;
}

/** The Record card's "Build packages" field. Nothing until checking them was switched on. */
export function ProjectBuildPackagesField({ projectId }: { projectId: string }) {
  const b = useProjectSource(projectId).data?.buildPackages;
  const check = useCheckBuildPackages(projectId);
  if (!b) return null;
  const note = buildPackagesNote(b);
  return (
    <div className="col-span-2">
      <Field label="Build packages" wrap>
        <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span>
            <BuildPackagesText status={b} />
          </span>
          {b.canCheck ? (
            <button type="button" className="text-xs text-text-muted underline hover:text-accent disabled:opacity-50" disabled={check.isPending} onClick={() => check.mutate()}>
              {b.state === "failed" ? "Try again" : "Check now"}
            </button>
          ) : null}
        </span>
        {note ? <span className="mt-0.5 block text-xs whitespace-normal text-text-muted">{note}</span> : null}
        {check.error ? <FormError error={check.error} /> : null}
      </Field>
    </div>
  );
}

/** Above a project's malicious packages: what their number does not say. */
export function BuildPackagesUnknownNote({ projectId, status: b }: { projectId: string; status: BuildPackagesStatus }) {
  const check = useCheckBuildPackages(projectId);
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border-strong bg-bg-raised px-4 py-3 text-sm">
      <div className="min-w-0 flex-1 basis-64">
        <p className="font-semibold text-text-base">Build packages: {b.state === "failed" ? "could not be read" : "not checked"}</p>
        <p className="text-text-muted">The number above is about the packages in the product. {b.why}</p>
        <FormError error={check.error} />
      </div>
      {b.canCheck ? (
        <Button disabled={check.isPending} onClick={() => check.mutate()}>
          {b.state === "failed" ? "Try again" : "Check now"}
        </Button>
      ) : null}
    </div>
  );
}
