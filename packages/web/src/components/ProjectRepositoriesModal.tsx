import { Link } from "react-router";
import type { RepositoryLinkSuggestion } from "@sbom/shared";
import {
  useAcceptSuggestion,
  useDismissSuggestion,
  useLinkRepository,
  useProjectRepositoryLinks,
  useRepositoryServers,
  useRepositorySuggestions,
  useUnlinkRepository,
} from "../lib/repositories.ts";
import { formatDayMonthYear } from "../lib/format.ts";
import { RepositoryFinder, RepositoryStateBadge } from "./RepositoryFinder.tsx";
import { Badge, Button, ErrorBanner, FormError, LoadingBlock, Modal } from "./ui.tsx";

const ORIGIN: Record<string, string> = { manual: "Linked", suggestion: "Suggestion accepted", ci: "From the pipeline" };

export function suggestionReason(s: Pick<RepositoryLinkSuggestion, "reason" | "commitSha">): string {
  return s.reason === "ci"
    ? "Its pipeline sends this repository with each build."
    : s.reason === "name_and_commit"
      ? `Same name, and it holds the last built commit${s.commitSha ? ` (${s.commitSha.slice(0, 8)})` : ""}.`
      : "Same name. No build has sent a commit to confirm it.";
}

/** The reason in two or three words, strongest first: for a table column. */
export function SuggestionReasonBadge({ s }: { s: Pick<RepositoryLinkSuggestion, "reason" | "commitSha"> }) {
  return s.reason === "ci" ? (
    <Badge tone="ok" title={suggestionReason(s)}>Sent by pipeline</Badge>
  ) : s.reason === "name_and_commit" ? (
    <Badge tone="info" title={suggestionReason(s)}>Name and commit</Badge>
  ) : (
    <Badge tone="neutral" title={suggestionReason(s)}>Name only</Badge>
  );
}

/**
 * A project's repositories, for administrators: the ones linked, the ones suggested, and a search
 * to link another. A link is the project's, so it is the same in every environment.
 */
export function ProjectRepositoriesModal({
  open,
  onClose,
  projectId,
  projectName,
}: {
  open: boolean;
  onClose: () => void;
  projectId: string;
  projectName: string;
}) {
  return (
    <Modal open={open} onClose={onClose} title={`Repositories of ${projectName}`} xl footer={<Button onClick={onClose}>Close</Button>}>
      {open ? <Body projectId={projectId} projectName={projectName} /> : null}
    </Modal>
  );
}

function Body({ projectId, projectName }: { projectId: string; projectName: string }) {
  const servers = useRepositoryServers();
  const links = useProjectRepositoryLinks(projectId);
  const suggestions = useRepositorySuggestions(projectId);
  const link = useLinkRepository();
  const unlink = useUnlinkRepository();
  const accept = useAcceptSuggestion();
  const dismiss = useDismissSuggestion();
  const error = link.error ?? unlink.error ?? accept.error ?? dismiss.error;
  const linked = links.data ?? [];
  const proposed = suggestions.data?.suggestions ?? [];

  if (servers.isLoading || links.isLoading) return <LoadingBlock />;
  if (servers.error) return <ErrorBanner error={servers.error} />;
  if ((servers.data ?? []).length === 0) {
    return (
      <p className="text-sm text-text-muted">
        No GitLab server is connected yet.{" "}
        <Link to="/admin/repositories?part=add" className="text-accent hover:underline">
          Add one
        </Link>{" "}
        under Admin, Integrations, Repositories.
      </p>
    );
  }

  return (
    <div className="space-y-5">
      <p className="text-xs text-text-muted">The same in every environment. A project can have several repositories, and a repository several projects.</p>
      {error ? <FormError error={error} /> : null}

      <section>
        <h3 className="mb-2 text-sm font-semibold text-text-base">Linked</h3>
        {linked.length === 0 ? (
          <p className="text-sm text-text-faint">No repository yet.</p>
        ) : (
          <ul className="divide-y divide-border-base rounded-md border border-border-base">
            {linked.map((l) => (
              <li key={l.id} className="flex flex-wrap items-center gap-3 px-3 py-2">
                <div className="min-w-0 flex-1">
                  <a href={l.webUrl} target="_blank" rel="noreferrer" className="font-medium text-text-base hover:text-accent hover:underline">
                    {l.path} ↗
                  </a>
                  <RepositoryStateBadge state={l.state} />
                  <span className="block text-[11px] text-text-faint">
                    {l.serverName} · {ORIGIN[l.origin] ?? "Linked"} {formatDayMonthYear(l.linkedAt)}
                    {l.linkedBy ? ` by ${l.linkedBy}` : ""}
                  </span>
                </div>
                <Button size="sm" variant="ghost" disabled={unlink.isPending} onClick={() => unlink.mutate(l.id)}>
                  Unlink
                </Button>
              </li>
            ))}
          </ul>
        )}
      </section>

      {proposed.length > 0 ? (
        <section>
          <h3 className="mb-2 text-sm font-semibold text-text-base">Suggested</h3>
          <ul className="divide-y divide-border-base rounded-md border border-dashed border-border-strong">
            {proposed.map((s) => (
              <li key={s.id} className="flex flex-wrap items-center gap-3 px-3 py-2">
                <div className="min-w-0 flex-1">
                  <a href={s.webUrl} target="_blank" rel="noreferrer" className="font-medium text-text-base hover:text-accent hover:underline">
                    {s.path} ↗
                  </a>
                  <span className="block text-[11px] text-text-faint">
                    {s.serverName} · {suggestionReason(s)}
                  </span>
                </div>
                <Button size="sm" variant="primary" disabled={accept.isPending} onClick={() => accept.mutate(s.id)}>
                  Link
                </Button>
                <Button size="sm" variant="ghost" disabled={dismiss.isPending} onClick={() => dismiss.mutate(s.id)}>
                  Dismiss
                </Button>
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      <section>
        <h3 className="mb-2 text-sm font-semibold text-text-base">Link a Repository</h3>
        <RepositoryFinder
          servers={servers.data!}
          compact
          initial={projectName}
          action={(hit, serverId) =>
            hit.linkedTo.some((l) => l.projectId === projectId) ? (
              <span className="text-xs text-text-faint">Linked</span>
            ) : (
              <Button size="sm" disabled={link.isPending} onClick={() => link.mutate({ projectId, serverId, repoId: hit.id })}>
                Link
              </Button>
            )
          }
        />
      </section>
    </div>
  );
}
