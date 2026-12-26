import { useState } from "react";
import { Link, useParams } from "react-router";
import {
  BUILD_ONLY_HELP,
  checkedStateLabel,
  type RepositoryDetails,
  type RepositoryLockFile,
  type RepositoryMaliciousPackage,
  type RepositoryPackageRow,
  type RepositoryPackagesReport,
} from "@sbom/shared";
import { ImageName, ImageSupport } from "../../components/BaseImages.tsx";
import { ExportTableButton, fetchAllPages } from "../../components/ExportTable.tsx";
import { BuildFindings } from "../../components/Findings.tsx";
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBanner, Field, FormError, FormRow, LoadingBlock, Modal, Mono, Pagination, Table, TableWrap, Td, TextInput, Textarea, Th, Tr } from "../../components/ui.tsx";
import { formatDayMonthYear, formatDayMonthYearTime, formatNumber, shortSha } from "../../lib/format.ts";
import { useRepositoryDetails } from "../../lib/repository-look.ts";
import { REPOSITORY_PACKAGES, useChooseRepositories, useReadPackagesAgain, useRepositoryPackageList, useRepositoryPackages, useSeenMalicious } from "../../lib/repository-packages.ts";
import { BuildOnlyBadge, buildPackagesNote, BuildPackagesText } from "../../components/BuildPackages.tsx";
import { LockFilesOnly } from "../../components/SourcePackages.tsx";
import { useDebounced } from "../../lib/useDebounced.ts";
import { Note, phpText, TONE } from "./AdminRepositoryListPage.tsx";
import { packagesWord } from "./RepositoryPackagesCell.tsx";

const MANAGER: Record<string, string> = { npm: "npm", yarn: "Yarn", pnpm: "pnpm", composer: "Composer" };
const linkButton = "inline-flex items-center rounded-md border border-border-strong bg-bg-raised px-3 py-1.5 text-sm font-medium text-text-base hover:bg-bg-subtle";
const settingsPage = "/admin/repositories?part=repositories";

/** Administration > Repositories > one repository: the packages in its lock files. Its other facts are in the list's popup. */
export function AdminRepositoryPackagesPage() {
  const { server = "", repo = "" } = useParams();
  const at = `${server}/${repo}`;
  const report = useRepositoryPackages(at);
  const details = useRepositoryDetails(`${server}:${repo}`);
  const r = report.data;
  return (
    <div className="space-y-4">
      <p className="text-sm">
        <Link to="/admin/repository-list" className="text-accent hover:underline">
          Repositories
        </Link>{" "}
        <span aria-hidden="true" className="text-text-faint">/</span>
      </p>
      {report.error ? <ErrorBanner error={report.error} onRetry={() => void report.refetch()} /> : !r ? <LoadingBlock /> : <Body at={at} r={r} d={details.data} />}
    </div>
  );
}

function Body({ at, r, d }: { at: string; r: RepositoryPackagesReport; d: RepositoryDetails | undefined }) {
  const again = useReadPackagesAgain(at);
  const choose = useChooseRepositories();
  const [stopping, setStopping] = useState(false);
  const [showing, setShowing] = useState(false);
  const one = [{ serverId: r.serverId, repoId: r.repoId }];
  const hasPackages = r.packages > 0;
  const project = d?.projects[0];
  const from = r.lockFiles.length === 1 ? "the lock file" : "the lock files";
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-lg font-semibold break-all text-text-base">{r.path}</h2>
            {d ? <Badge tone={TONE[d.checked]}>{checkedStateLabel[d.checked]}</Badge> : null}
          </div>
          {hasPackages ? (
            <p className="mt-1 text-sm text-text-muted">
              From {from} on {r.branch ?? "the default branch"}, not from something that runs. {r.commitSha ? `Commit ${shortSha(r.commitSha)}, read on ${formatDayMonthYearTime(r.readAt)}.` : null}
            </p>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <a href={r.webUrl} target="_blank" rel="noreferrer" className="mr-1 text-sm text-accent hover:underline">
            Open in GitLab ↗
          </a>
          {r.reading && r.on && r.state !== null ? (
            <Button disabled={again.isPending || r.again} onClick={() => again.mutate()}>
              {r.again ? "Waiting to be read again" : "Read again"}
            </Button>
          ) : null}
          {r.reading ? <Button onClick={() => setStopping(true)}>Stop reading</Button> : null}
          {r.canRead && r.on ? (
            <Button variant="primary" disabled={choose.isPending} onClick={() => choose.mutate({ action: "read", items: one })}>
              Read its packages
            </Button>
          ) : null}
        </div>
      </div>
      <FormError error={again.error ?? choose.error} />

      {r.maliciousPackages.map((m) => (
        <Malicious key={`${m.buildOnly}:${m.componentId}`} at={at} m={m} branch={r.branch} />
      ))}
      {!r.on && r.state !== null ? (
        <Note tone="warn" title="Reading packages is switched off" action={<Link to={settingsPage} className={linkButton}>Open the settings</Link>}>
          This is the last result, read on {formatDayMonthYear(r.readAt)}. Its packages are still checked for new vulnerabilities.
        </Note>
      ) : null}
      {r.end ? (
        <Note
          tone="info"
          title={r.end.why === "linked" ? `Now linked to ${project ? `the project ${project.name}` : "a project"}` : r.end.why === "stopped" ? "Not read any more" : r.end.why === "gone" ? "No longer looked at" : "Not chosen any more"}
          action={r.end.why === "linked" && project ? <Link to={`/projects/${project.id}`} className={linkButton}>Open {project.name}</Link> : null}
        >
          {r.end.why === "linked" ? "Its packages come from the project's builds from now on. " : null}
          This last result, read on {formatDayMonthYear(r.readAt)}, is removed on {formatDayMonthYear(r.end.removedOn)}.
        </Note>
      ) : null}
      {r.state === "incomplete" || r.state === "not_read" ? (
        <Note tone={r.state === "not_read" ? "danger" : "warn"} title={r.state === "not_read" ? "Its packages could not be read" : "Incomplete"}>
          {r.why.map((w) => (
            <p key={w}>{w}</p>
          ))}
          {r.lockFiles
            .filter((f) => f.failed && f.problem)
            .map((f) => (
              <p key={f.path} className="break-words">
                {f.path}: {f.problem}
              </p>
            ))}
        </Note>
      ) : null}

      <Card>
        <dl className="grid gap-x-4 gap-y-3 p-4 sm:grid-cols-2 lg:grid-cols-3">
          <Field label="Packages" wrap>
            <PackagesFact r={r} />
          </Field>
          <Field label="Vulnerable packages" wrap>
            <VulnerableFact r={r} />
          </Field>
          <Field label="Malicious packages" wrap>
            <MaliciousFact r={r} />
          </Field>
          {r.buildPackages ? (
            <Field label="Build packages" wrap>
              <BuildPackagesText status={r.buildPackages} />
              <span className="block text-xs text-text-muted">{[buildPackagesNote(r.buildPackages), "Not in the package count."].filter(Boolean).join(" ")}</span>
            </Field>
          ) : null}
          {d && d.php.length > 0 ? (
            <Field label="PHP version" wrap>
              {d.php.map((p) => (
                <span key={p.text} className="block">
                  {phpText(p)} <span className="block text-xs text-text-muted">{p.from === "composer" ? "from composer.json" : "from the Dockerfile"}</span>
                </span>
              ))}
            </Field>
          ) : null}
          {d ? (
            <Field label="Dockerfile" wrap>
              <Dockerfile d={d} />
            </Field>
          ) : null}
          <Field label="Last activity">{d ? formatDayMonthYear(d.lastActivityAt) : ""}</Field>
        </dl>
      </Card>

      {hasPackages ? (
        <>
          <LockFilesOnly value={true}>
            <BuildFindings
            title="Vulnerabilities"
            path={`${REPOSITORY_PACKAGES}/${at}/vulnerabilities`}
            filename={`${r.path.replaceAll("/", "-")}-vulnerabilities`}
            projectId={undefined}
            source={null}
            repository={{ notChecked: r.notChecked }}
            />
          </LockFilesOnly>
          <p className="-mt-2 text-sm">
            <button type="button" className="text-accent hover:underline" onClick={() => setShowing(true)}>
              Show all {packagesWord(r.packages)}
            </button>
          </p>
        </>
      ) : (
        <Card>
          <Nothing r={r} />
        </Card>
      )}
      {r.lockFiles.length > 0 ? <LockFiles r={r} /> : null}
      {stopping ? <StopModal r={r} onClose={() => setStopping(false)} /> : null}
      {showing ? <AllPackages at={at} r={r} onClose={() => setShowing(false)} /> : null}
    </>
  );
}

// ---- the facts --------------------------------------------------------------------------------------

const muted = (text: string) => <span className="text-text-muted">{text}</span>;

function PackagesFact({ r }: { r: RepositoryPackagesReport }) {
  if (r.state === null) return muted(r.reading ? "Waiting to be read" : "Not read");
  if (r.state === "no_lock_file") return muted("Exact versions are not known");
  if (r.state === "none") return muted("No npm or Composer files");
  if (r.state === "not_read") return muted("Not known");
  if (r.state === "incomplete" && r.packages === 0) return muted("None found so far");
  return `${formatNumber(r.packages)}${r.state === "incomplete" ? ", incomplete" : ""}`;
}

/** Nothing found in a repository that was not read whole says nothing about it. */
const known = (r: RepositoryPackagesReport) => r.state === "read" || (r.state === "incomplete" && r.packages > 0);

function VulnerableFact({ r }: { r: RepositoryPackagesReport }) {
  if (!known(r)) return muted("Not known");
  const { counts } = r;
  const parts = (["critical", "high", "medium", "low", "negligible", "unknown"] as const).filter((s) => counts[s] > 0).map((s) => `${formatNumber(counts[s])} ${s}`);
  if (r.notChecked === r.packages && r.packages > 0) return muted("Not checked yet");
  return (
    <>
      {parts.length > 0 ? parts.join(", ") : r.notChecked > 0 || r.state === "incomplete" ? "None in what was read" : "None"}
      {r.notChecked > 0 ? <span className="block text-xs text-text-muted">{formatNumber(r.packages - r.notChecked)} of {formatNumber(r.packages)} checked</span> : null}
    </>
  );
}

function MaliciousFact({ r }: { r: RepositoryPackagesReport }) {
  if (r.malicious > 0) {
    return (
      <>
        <Badge tone="danger">{formatNumber(r.malicious)}</Badge> {r.maliciousPackages.every((m) => m.buildOnly) ? <BuildOnlyBadge /> : null}
      </>
    );
  }
  if (!known(r)) return muted("Not known");
  if (r.maliciousNotChecked > 0) return muted("Not checked yet");
  return r.state === "incomplete" ? "None in what was read" : "None";
}

function Dockerfile({ d }: { d: RepositoryDetails }) {
  if (d.state !== "read" && d.state !== "incomplete") return muted("Not known");
  if (d.baseImages.length === 0) return muted(d.state === "incomplete" ? "None found so far" : "None");
  return d.baseImages.filter((i) => i.ships).slice(0, 3).map((i) => (
    <span key={i.path} className="block break-all">
      <ImageName image={i} /> <ImageSupport image={i} />
    </span>
  ));
}

function Nothing({ r }: { r: RepositoryPackagesReport }) {
  if (r.state === null) {
    return <EmptyState title={r.reading ? "Waiting to be read" : "Its packages are not read"} hint={r.reading ? "Its turn comes in the running round, or in the next one." : r.canRead ? "Read its lock files to see which packages it uses, and which are vulnerable." : "Only repositories with no sign of a check are read. The packages of the others come from their project's builds."} />;
  }
  if (r.state === "no_lock_file") {
    return <EmptyState title="No lock file, so nothing was checked" hint="It has a package.json or composer.json, but these name only a range for each package, such as ^6.5. Which versions are installed is not known. Add the lock file to the repository, and it is read in the next round." />;
  }
  if (r.state === "none") return <EmptyState title="No npm or Composer files" hint="package-lock.json, yarn.lock, pnpm-lock.yaml and composer.lock are read. Other kinds are not." />;
  if (r.state === "incomplete" && !r.lockFiles.some((f) => f.failed)) return <EmptyState title="No lock file with packages found so far" hint="Not all of it was looked at, so nothing can be said about its packages." />;
  return <EmptyState title={r.state === "read" ? "The lock files list no packages that ship" : "Nothing could be read"} hint={r.state === "read" ? "See below what was left out." : "So nothing can be said about its packages."} />;
}

// ---- malicious packages -----------------------------------------------------------------------------

function Malicious({ at, m, branch }: { at: string; m: RepositoryMaliciousPackage; branch: string | null }) {
  const [asking, setAsking] = useState(false);
  const report = m.reports.find((x) => x.url);
  return (
    <>
      <Note
        tone="danger"
        title={`Malicious ${m.buildOnly ? "build " : ""}package: ${m.name} ${m.version ?? ""}`.trim()}
        action={
          <span className="flex flex-wrap items-center gap-2">
            {report ? (
              <a href={report.url!} target="_blank" rel="noreferrer" className={linkButton}>
                Open the report ↗
              </a>
            ) : null}
            {m.seen ? null : <Button onClick={() => setAsking(true)}>Seen</Button>}
          </span>
        }
      >
        <p>
          In {m.lockFiles.join(", ")} on {branch ?? "the default branch"}. {m.reports[0]?.summary ? `${m.reports[0].summary.replace(/\.$/, "")}. ` : ""}{m.buildOnly ? BUILD_ONLY_HELP : "Whoever installed it may be affected: remove it, and replace the passwords and tokens of those computers."}
        </p>
        {m.seen ? (
          <p className="text-xs text-text-muted">
            Seen by {m.seen.by} on {formatDayMonthYearTime(m.seen.at)}
            {m.seen.note ? `: ${m.seen.note}` : "."}
          </p>
        ) : null}
      </Note>
      {asking ? <SeenModal at={at} m={m} onClose={() => setAsking(false)} /> : null}
    </>
  );
}

function SeenModal({ at, m, onClose }: { at: string; m: RepositoryMaliciousPackage; onClose: () => void }) {
  const seen = useSeenMalicious(at);
  const [note, setNote] = useState("");
  return (
    <Modal
      open
      onClose={onClose}
      title="Mark as Seen"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={seen.isPending} onClick={() => seen.mutate({ componentId: m.componentId, buildOnly: m.buildOnly, ...(note.trim() ? { note: note.trim() } : {}) }, { onSuccess: onClose })}>
            Mark as seen
          </Button>
        </>
      }
    >
      <div className="space-y-3 text-sm">
        <p>The line leaves Needs You. The package stays marked here until it is gone from the lock file. Your name and the time are kept.</p>
        <FormRow label="Note (optional)" htmlFor="seen-note">
          <Textarea id="seen-note" value={note} onChange={setNote} rows={2} />
        </FormRow>
        <FormError error={seen.error} />
      </div>
    </Modal>
  );
}

// ---- lock files, all packages, stopping -------------------------------------------------------------

function leftOutText(f: RepositoryLockFile): string {
  const l = f.leftOut;
  const parts = l
    ? [
        l.development > 0 ? `${formatNumber(l.development)} for development` : null,
        l.own > 0 ? `${formatNumber(l.own)} of the repository's own` : null,
        l.local > 0 ? `${formatNumber(l.local)} from local folders` : null,
        l.noVersion > 0 ? `${formatNumber(l.noVersion)} without a fixed version` : null,
      ].filter(Boolean)
    : [];
  return parts.join(", ");
}

/** What was left out, or why nothing was read. */
function LeftOut({ f }: { f: RepositoryLockFile }) {
  const text = leftOutText(f);
  return (
    <>
      {text ? <span className="block whitespace-normal">{text}</span> : null}
      {f.problem ? <span className="block whitespace-normal text-text-muted">{f.problem}</span> : null}
      {f.mayIncludeDev ? <span className="block text-xs whitespace-normal text-text-muted">May include development packages: the file does not say which they are.</span> : null}
    </>
  );
}

function LockFiles({ r }: { r: RepositoryPackagesReport }) {
  return (
    <Card>
      <CardHeader title="Lock Files" />
      <ul className="divide-y divide-border-base text-sm sm:hidden">
        {r.lockFiles.map((f) => (
          <li key={f.path} className="space-y-0.5 px-4 py-3">
            <span className="block break-all">
              <Mono>{f.path}</Mono>
            </span>
            {f.failed ? <Badge tone="danger">Could not be read</Badge> : <span className="block">{MANAGER[f.manager] ?? f.manager}, {packagesWord(f.packages)}</span>}
            <LeftOut f={f} />
          </li>
        ))}
      </ul>
      <div className="hidden sm:block">
      <TableWrap>
        <Table rowPopup={false}>
          <thead>
            <tr>
              <Th wide>File</Th>
              <Th>Tool</Th>
              <Th>Packages</Th>
              <Th wide>Left out, or why not read</Th>
            </tr>
          </thead>
          <tbody>
            {r.lockFiles.map((f) => (
              <Tr key={f.path}>
                <Td stacked>
                  <Mono>{f.path}</Mono>
                </Td>
                <Td>{MANAGER[f.manager] ?? f.manager}</Td>
                <Td stacked>
                  {f.failed ? (
                    <span className="block">
                      <Badge tone="danger">Could not be read</Badge>
                    </span>
                  ) : (
                    <span className="nums">{formatNumber(f.packages)}</span>
                  )}
                </Td>
                <Td stacked>
                  <LeftOut f={f} />
                </Td>
              </Tr>
            ))}
          </tbody>
        </Table>
      </TableWrap>
      </div>
    </Card>
  );
}

function AllPackages({ at, r, onClose }: { at: string; r: RepositoryPackagesReport; onClose: () => void }) {
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const term = useDebounced(q.trim(), 300);
  const list = useRepositoryPackageList(at, { ...(term ? { q: term } : {}), page });
  const rows = list.data?.items ?? [];
  return (
    <Modal open onClose={onClose} title="All Packages" wide>
      <div className="space-y-3 text-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="w-full sm:w-64">
            <TextInput
              value={q}
              onChange={(v) => {
                setQ(v);
                setPage(1);
              }}
              placeholder="Find a package…"
              ariaLabel="Find a package"
            />
          </div>
          <ExportTableButton<RepositoryPackageRow>
            title="Packages"
            filename={`${r.path.replaceAll("/", "-")}-packages`}
            fetchRows={(progress) => fetchAllPages<RepositoryPackageRow>(`${REPOSITORY_PACKAGES}/${at}/list`, term ? { q: term } : {}, progress)}
            columns={[
              { header: "Package", value: (p) => p.name, width: 40 },
              { header: "Version", value: (p) => p.version, width: 18 },
              { header: "Ecosystem", value: (p) => p.ecosystem, width: 12 },
              { header: "Lock Files", value: (p) => p.lockFiles.join(", "), width: 40 },
              { header: "Checked", value: (p) => (p.checked ? "yes" : "not yet"), width: 10 },
            ]}
          />
        </div>
        {list.error ? <ErrorBanner error={list.error} /> : !list.data ? <LoadingBlock /> : rows.length === 0 ? <EmptyState title="No package matches" /> : (
          <>
            <ul className="divide-y divide-border-base rounded-md border border-border-base">
              {rows.map((p) => (
                <li key={p.componentId} className="grid gap-x-4 px-3 py-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
                  <span className="min-w-0 break-all">
                    {p.name} <Mono>{p.version ?? ""}</Mono>
                  </span>
                  <span className="min-w-0 text-xs break-all text-text-muted sm:text-right">
                    {p.lockFiles.join(", ")}
                    {p.checked ? "" : " · not checked yet"}
                  </span>
                </li>
              ))}
            </ul>
            <Pagination {...list.data} onPageChange={setPage} isFetching={list.isFetching} />
          </>
        )}
      </div>
    </Modal>
  );
}

function StopModal({ r, onClose }: { r: RepositoryPackagesReport; onClose: () => void }) {
  const stop = useChooseRepositories();
  return (
    <Modal
      open
      onClose={onClose}
      title="Stop Reading This Repository"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={stop.isPending} onClick={() => stop.mutate({ action: "stop", items: [{ serverId: r.serverId, repoId: r.repoId }] }, { onSuccess: onClose })}>
            Stop reading
          </Button>
        </>
      }
    >
      <p className="text-sm">Its packages are not read any more, and the last result is removed after 30 days. “Every repository with no sign of a check” does not add it again.</p>
      <FormError error={stop.error} />
    </Modal>
  );
}
