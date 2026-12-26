import { createContext, useContext, useEffect, useState } from "react";
import {
  coverageText,
  FROM_SOURCE_HELP,
  SOURCE_NEEDS_ATTENTION,
  sourceLine,
  type ProjectSource,
  type ScanSummary,
  type SourceCoverage,
  type SourceStatus,
} from "@sbom/shared";
import { formatNumber } from "../lib/format.ts";
import { useCheckSource, useChooseSource, useProjectSource } from "../lib/source.ts";
import { Badge, Button, Checkbox, Field, FormError, Modal, Mono } from "./ui.tsx";

/** On a page where every package comes from a lock file, the badge would be on every line and is left out. */
export const LockFilesOnly = createContext(false);

/** On a package only the project's lock file lists. */
export function FromSourceBadge() {
  if (useContext(LockFilesOnly)) return null;
  return (
    <Badge tone="neutral" title={FROM_SOURCE_HELP}>
      From source
    </Badge>
  );
}

/** Instead of "removed": the latest build's lock file was not read, so nobody knows. */
export function SourceSinceNote() {
  return (
    <Badge tone="neutral" title="Not in the latest image. The latest build's source was not checked, so the project's lock file may still list it.">
      source not checked
    </Badge>
  );
}

const needsAttention = (s: SourceStatus) => SOURCE_NEEDS_ATTENTION.includes(s.state);

/** What is known about a build's source, small and calm; only what needs somebody is coloured. */
export function SourceText({ status, short = false }: { status: SourceStatus; short?: boolean }) {
  const line = sourceLine(status);
  const text = short && status.state === "read" ? line.replace(/ from .*/, "") : line;
  return (
    <span className={needsAttention(status) ? "text-warn" : undefined} title={[short ? line : null, status.why].filter(Boolean).join("\n") || undefined}>
      {text}
    </span>
  );
}

/** "2 development packages, 1 of the project's own and 3 local ones were left out." */
export function leftOutText(s: SourceStatus): string | null {
  const l = s.leftOut;
  if (!l) return null;
  const parts = [
    l.development ? `${formatNumber(l.development)} for development` : null,
    l.own ? `${formatNumber(l.own)} of the project's own` : null,
    l.local ? `${formatNumber(l.local)} linked or in a local folder` : null,
    l.noVersion ? `${formatNumber(l.noVersion)} without an exact version` : null,
  ].filter(Boolean);
  return parts.length > 0 ? `Left out: ${parts.join(", ")}.` : null;
}

/** The sentences under the state: why, what was left out, and what is not certain. */
export function SourceNotes({ status }: { status: SourceStatus }) {
  const notes = [
    status.why,
    status.state === "read" && status.sourceOnlyCount !== null
      ? `${formatNumber(status.sourceOnlyCount)} of them ${status.sourceOnlyCount === 1 ? "is" : "are"} not in the image.`
      : null,
    status.state === "read" && status.mayIncludeDev ? "May include development packages: this lock file does not say which they are." : null,
    leftOutText(status),
    status.incomplete ? "The repository has more files than the platform lists, so there may be more lock files." : null,
    status.nextAttemptAt ? `Tried again ${new Date(status.nextAttemptAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}.` : null,
  ].filter(Boolean);
  if (notes.length === 0) return null;
  return <span className="mt-0.5 block text-xs whitespace-normal text-text-muted">{notes.join(" ")}</span>;
}

/** The details a pipeline may send about a build; each only where there is a value. */
export function buildDetails(scan: ScanSummary): Array<{ label: string; value: React.ReactNode; wide?: boolean }> {
  return [
    ...(scan.versionTag ? [{ label: "Version", value: scan.versionTag }] : []),
    ...(scan.buildUrl
      ? [
          {
            label: "Build job",
            wide: true,
            value: (
              <a href={scan.buildUrl} target="_blank" rel="noreferrer" title={scan.buildUrl} className="text-accent hover:underline">
                {scan.buildUrl.replace(/^https?:\/\//, "")} ↗
              </a>
            ),
          },
        ]
      : []),
    ...(scan.imageDigest ? [{ label: "Image digest", wide: true, value: <Mono title={scan.imageDigest}>{scan.imageDigest}</Mono> }] : []),
  ];
}

/** Beside a total: for how many of its projects source packages are counted. Nothing while all, or none, are. */
export function CoverageNote({ coverage, className = "" }: { coverage: SourceCoverage | null | undefined; className?: string }) {
  const text = coverageText(coverage);
  return text ? <p className={`text-xs text-text-muted ${className}`}>{text}</p> : null;
}

// ---- the project page ---------------------------------------------------------------------------

/** The Record card's "Source" field: the state, why, and what can be done about it. */
export function ProjectSourceField({ projectId, isAdmin, onLink }: { projectId: string; isAdmin: boolean; onLink: () => void }) {
  const source = useProjectSource(projectId);
  const check = useCheckSource(projectId);
  const [choosing, setChoosing] = useState(false);
  const data = source.data;
  if (!data || !data.scanId) return null;
  const { status, gap } = data;
  const mayCheck = data.canChoose && data.enabled && status.state !== "checking" && status.state !== "choose" && status.reason !== "no_commit" && status.reason !== "short_commit";
  const pickable = data.canChoose && (status.state === "choose" || status.candidates.length > 1 || data.choice !== null);
  const linkable = isAdmin && (status.state === "different_repository" || status.reason === "not_linked");
  const action = "text-xs text-text-muted underline hover:text-accent disabled:opacity-50";
  return (
    <div className="col-span-2">
      <Field label="Source" wrap>
        <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <SourceTextField status={status} />
          {status.state === "choose" && pickable ? (
            <Button size="sm" onClick={() => setChoosing(true)}>
              Choose
            </Button>
          ) : pickable ? (
            <button type="button" className={action} onClick={() => setChoosing(true)}>
              Change lock file
            </button>
          ) : null}
          {linkable ? (
            <button type="button" className={action} onClick={onLink}>
              Link repository
            </button>
          ) : null}
          {mayCheck ? (
            <button type="button" className={action} disabled={check.isPending} onClick={() => check.mutate()}>
              {status.state === "failed" ? "Try again" : "Check source now"}
            </button>
          ) : null}
        </span>
        <SourceNotes status={status} />
        {gap ? (
          <span className="mt-0.5 block text-xs text-text-muted">
            Source packages were not checked for this build. {gap.buildNumber ? `Build ${gap.buildNumber}` : "The build before"} had{" "}
            {formatNumber(gap.packages)} more.
          </span>
        ) : null}
        {check.error ? <FormError error={check.error} /> : null}
      </Field>
      {choosing ? <ChooseLockFileModal projectId={projectId} source={data} onClose={() => setChoosing(false)} /> : null}
    </div>
  );
}

/** Under a "Source" heading the line needs no "Source:" of its own. */
export function SourceTextField({ status }: { status: SourceStatus }) {
  const line = sourceLine(status).replace(/^Source: /, "");
  return <span className={needsAttention(status) ? "text-warn" : undefined}>{line[0]!.toUpperCase() + line.slice(1)}</span>;
}

/** Which lock files the project is built with. Remembered for its repository, in every environment. */
function ChooseLockFileModal({ projectId, source, onClose }: { projectId: string; source: ProjectSource; onClose: () => void }) {
  const choose = useChooseSource(projectId);
  const { status, choice } = source;
  const [paths, setPaths] = useState<string[]>([]);
  const [imageOnly, setImageOnly] = useState(false);
  useEffect(() => {
    setPaths((choice?.paths ?? []).filter((p) => status.candidates.some((c) => c.path === p)));
    setImageOnly(choice?.imageOnly ?? false);
  }, [choice?.chosenAt]); // eslint-disable-line react-hooks/exhaustive-deps
  const complete = imageOnly || paths.length > 0;
  return (
    <Modal
      open
      onClose={onClose}
      title="Choose the Lock File"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={!complete || choose.isPending} onClick={() => choose.mutate({ paths: imageOnly ? [] : paths, imageOnly }, { onSuccess: onClose })}>
            {choose.isPending ? "Saving…" : "Save"}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <p className="text-xs text-text-muted">
          Tick the lock files this project&apos;s build uses{status.repository ? <> in <Mono>{status.repository}</Mono></> : null}. The choice is
          remembered for every environment and later builds.
        </p>
        {status.reason === "two_managers" ? <p className="text-xs text-warn">{status.why}</p> : null}
        <ul className="divide-y divide-border-base rounded-md border border-border-base">
          {status.candidates.map((c) => (
            <li key={c.path} className="flex items-center justify-between gap-3 px-3 py-2">
              <Checkbox
                checked={!imageOnly && paths.includes(c.path)}
                onChange={(on) => {
                  setImageOnly(false);
                  setPaths((p) => (on ? [...p, c.path] : p.filter((x) => x !== c.path)));
                }}
                label={c.path}
              />
              <span className="text-xs text-text-faint">{c.manager}</span>
            </li>
          ))}
          <li className="px-3 py-2">
            <Checkbox
              checked={imageOnly}
              onChange={(on) => {
                setImageOnly(on);
                if (on) setPaths([]);
              }}
              label="None of these: check the image only"
            />
          </li>
        </ul>
        {choice?.chosenBy ? <p className="text-xs text-text-faint">Last chosen by {choice.chosenBy}.</p> : null}
        <FormError error={choose.error} />
      </div>
    </Modal>
  );
}
