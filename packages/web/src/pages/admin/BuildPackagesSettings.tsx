import { useState } from "react";
import type { BuildPackagesOverview, BuildPackagesState } from "@sbom/shared";
import { formatNumber } from "../../lib/format.ts";
import { useBuildPackagesOverview, useReadBuildPackagesAgain, useSaveBuildPackages } from "../../lib/source.ts";
import { Button, Checkbox, ErrorBanner, FormError, Modal, Table, TableWrap, Td, Th, Tr } from "../../components/ui.tsx";

const STATES: Array<{ state: BuildPackagesState; label: string }> = [
  { state: "checked", label: "Checked" },
  { state: "cannot_tell", label: "Lock file cannot tell, checked as normal packages" },
  { state: "none", label: "Nothing to read" },
  { state: "waiting", label: "Not checked yet" },
  { state: "failed", label: "Could not be read" },
  { state: "not_checked", label: "Source not read" },
];

const BLOCKED = {
  source: "Nothing is read now: “Read source packages” above is off.",
  malicious: "Nothing is read now: the check for malicious packages is off (Scanners, Malicious Packages).",
};

/** Administration > GitLab > Source Packages: packages used for building only, malicious or not. */
export function BuildPackagesSettings() {
  const overview = useBuildPackagesOverview();
  const save = useSaveBuildPackages();
  const [draft, setDraft] = useState<boolean | null>(null);
  const [asking, setAsking] = useState(false);
  const data = overview.data;
  if (overview.error) return <ErrorBanner error={overview.error} onRetry={() => void overview.refetch()} />;
  if (!data) return null;
  const on = draft ?? data.on;
  return (
    <div className="border-t border-border-base pt-5">
      <h3 className="text-sm font-semibold text-text-base">Build Packages</h3>
      <p className="mb-3 text-xs text-text-muted">Packages used only for developing and building. Checked for one thing: whether they are malicious.</p>
      <div className="space-y-4">
        <div>
          <Checkbox label="Check build packages" checked={on} onChange={setDraft} />
          <p className="mt-1 pl-6 text-xs text-text-muted">
            From the lock files the platform already reads: package-lock.json, yarn.lock and pnpm-lock.yaml of builds, and also composer.lock of repositories no project checks. Nothing changes in the
            pipelines.
          </p>
        </div>
        {data.on ? <Progress data={data} /> : null}
        {data.on ? <States data={data} /> : null}
        <p className="text-xs text-text-muted">
          Checked against the OpenSSF feed, again after every update of it. Grype, Trivy, OSV and JFrog Xray do not check these packages. They are not checked for vulnerabilities, and they are not in the
          package count. Switching this off stops new reading and keeps what was found.
        </p>
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" disabled={on === data.on || save.isPending} onClick={() => save.mutate(on, { onSuccess: () => setDraft(null) })}>
            {save.isPending ? "Saving…" : "Save"}
          </Button>
          {data.on && !data.blocked && data.builds.all > 0 ? <Button onClick={() => setAsking(true)}>Read again for all current builds</Button> : null}
        </div>
        <FormError error={save.error} />
      </div>
      {asking ? <AgainModal builds={data.builds.all} onClose={() => setAsking(false)} /> : null}
    </div>
  );
}

function Progress({ data }: { data: BuildPackagesOverview }) {
  const { all, done } = data.builds;
  if (data.blocked) return <p className="text-sm text-warn">{BLOCKED[data.blocked]}</p>;
  if (all === 0) return <p className="text-sm text-text-muted">No current build has a lock file that was read yet.</p>;
  const rest = data.repositories && data.repositories.done < data.repositories.all ? ` Repositories no project checks: ${formatNumber(data.repositories.done)} of ${formatNumber(data.repositories.all)}.` : "";
  if (done === all) return rest ? <p className="text-xs text-text-muted">{rest.trim()}</p> : null;
  return (
    <div>
      <p className="mb-1.5 text-sm font-semibold text-text-base">
        First round: {formatNumber(done)} of {formatNumber(all)} current builds
      </p>
      <div role="progressbar" aria-label="First round" aria-valuemin={0} aria-valuemax={all} aria-valuenow={done} className="h-1.5 overflow-hidden rounded-full bg-neutral-subtle">
        <div className="h-full rounded-full bg-accent" style={{ width: `${(done / all) * 100}%` }} />
      </div>
      <p className="mt-1.5 text-xs text-text-muted">
        {data.windowClosed ? "It goes on when the time window of Repositories opens. " : ""}New builds go first. What this round finds is sent as one email per person.{rest}
      </p>
    </div>
  );
}

function States({ data }: { data: BuildPackagesOverview }) {
  return (
    <TableWrap>
      <Table rowPopup={false}>
        <thead>
          <tr>
            <Th wide>Current Builds</Th>
            {data.environments.map((e) => (
              <Th key={e.id} align="right">
                {e.name}
              </Th>
            ))}
          </tr>
        </thead>
        <tbody>
          {STATES.map(({ state, label }) => (
            <Tr key={state}>
              <Td>{label}</Td>
              {data.environments.map((e) => (
                <Td key={e.id} align="right" className={`nums ${e.states[state] === 0 ? "text-text-faint" : ""}`}>
                  {formatNumber(e.states[state])}
                </Td>
              ))}
            </Tr>
          ))}
        </tbody>
      </Table>
    </TableWrap>
  );
}

function AgainModal({ builds, onClose }: { builds: number; onClose: () => void }) {
  const again = useReadBuildPackagesAgain();
  return (
    <Modal
      open
      onClose={onClose}
      title="Read Again For All Current Builds"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={again.isPending} onClick={() => again.mutate(undefined, { onSuccess: onClose })}>
            Read again
          </Button>
        </>
      }
    >
      <p className="text-sm">
        The lock files of {builds === 1 ? "the one current build that has them" : `up to ${formatNumber(builds)} current builds`} are downloaded again, one at a time and behind new builds. Only their build packages are read: nothing else about the builds changes, and
        what is known stays until the new answer is there.
      </p>
      <FormError error={again.error} />
    </Modal>
  );
}
