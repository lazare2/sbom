import { useState } from "react";
import type { SquadDetail } from "@sbom/shared";
import { useDirectoryGroups, useLinkSquad, useUnlinkSquad } from "../lib/directory.ts";
import { useDebounced } from "../lib/useDebounced.ts";
import { Badge, Button, ErrorBanner, FormError, LoadingBlock, TextInput } from "./ui.tsx";

/**
 * The squad window's AD Group tab: which AD group gives the squad its members, and linking,
 * changing or unlinking it. Each action applies at once, not with the window's Save.
 */
export function SquadDirectoryTab({ squad, enabled }: { squad: SquadDetail; enabled: boolean }) {
  const link = squad.directoryLink;
  const unlink = useUnlinkSquad();
  const [picking, setPicking] = useState(!link);
  return (
    <div className="h-full space-y-4 overflow-y-auto p-5 text-sm">
      {link ? (
        <div className="space-y-2 rounded-md border border-border-base p-4">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-text-muted">Members come from the AD group</span>
            <strong className="text-text-base">{link.groupName}</strong>
            {link.status === "gone" ? (
              <Badge tone="danger">Group gone</Badge>
            ) : link.status === "unmatched" ? (
              <Badge tone="warn">No longer matches the rule</Badge>
            ) : (
              <Badge tone="ok">In sync</Badge>
            )}
          </div>
          <div className="text-xs break-all text-text-faint">{link.groupDn}</div>
          <div className="text-xs text-text-muted">
            {link.origin === "rule" ? "Approved from the squad-group rule" : "Linked by hand"} on{" "}
            {new Date(link.linkedAt).toLocaleDateString()}
            {link.status !== "ok" && link.statusSince ? ` · marked since ${new Date(link.statusSince).toLocaleDateString()}` : ""}
          </div>
          {link.status === "gone" ? (
            <p className="text-xs text-text-muted">
              The group no longer exists in AD. The squad is left as it is: link it to another group, unlink it or delete it.
            </p>
          ) : link.status === "unmatched" ? (
            <p className="text-xs text-text-muted">
              The group was renamed and no longer matches the rule. The squad is left as it is: unlink it, delete it, or change the rule.
            </p>
          ) : null}
          <FormError error={unlink.error} />
          <div className="flex gap-2 pt-1">
            {enabled ? (
              <Button size="sm" onClick={() => setPicking(!picking)}>
                {picking ? "Cancel" : "Change group"}
              </Button>
            ) : null}
            <Button
              size="sm"
              variant="ghost"
              disabled={unlink.isPending}
              onClick={() => {
                if (window.confirm(`Unlink "${squad.name}"? Its ${squad.memberCount} members stay, as members added by hand.`)) {
                  unlink.mutate(squad.id);
                }
              }}
            >
              Unlink
            </Button>
          </div>
        </div>
      ) : (
        <p className="text-text-muted">
          Members are set by hand. Link an AD group and its members join this squad, kept up to date by the sync.
          People you added stay.
        </p>
      )}
      {!enabled ? (
        <p className="text-xs text-text-faint">Switch the directory on under Admin → Sign-in & Directory → Active Directory to link groups.</p>
      ) : picking ? (
        <GroupPicker squadId={squad.id} initial={link ? "" : squad.name} onDone={() => setPicking(false)} />
      ) : null}
    </div>
  );
}

function GroupPicker({ squadId, initial, onDone }: { squadId: string; initial: string; onDone: () => void }) {
  const [q, setQ] = useState(initial);
  const term = useDebounced(q, 300);
  const groups = useDirectoryGroups(term);
  const link = useLinkSquad();
  return (
    <div className="space-y-2">
      <TextInput value={q} onChange={setQ} placeholder="Search AD groups by name" ariaLabel="Search AD groups" />
      <FormError error={link.error} />
      {term.trim().length < 2 ? (
        <p className="text-xs text-text-faint">Type at least two letters of the group's name.</p>
      ) : groups.isLoading ? (
        <LoadingBlock />
      ) : groups.error ? (
        <ErrorBanner error={groups.error} onRetry={() => void groups.refetch()} />
      ) : (groups.data ?? []).length === 0 ? (
        <p className="text-xs text-text-muted">No group's name contains “{term.trim()}”.</p>
      ) : (
        <ul className="divide-y divide-border-base rounded-md border border-border-base">
          {groups.data!.map((g) => (
            <li key={g.id} className="flex items-center justify-between gap-2 px-3 py-1.5">
              <div className="min-w-0">
                <div className="text-sm text-text-base">{g.name}</div>
                <div className="truncate text-[11px] text-text-faint">{g.dn}</div>
              </div>
              <Button
                size="sm"
                variant="primary"
                disabled={link.isPending}
                onClick={() => void link.mutateAsync({ squadId, groupId: g.id }).then(onDone)}
              >
                Link
              </Button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
