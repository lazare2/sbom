import { useState } from "react";
import { Link } from "react-router";
import { DEFAULT_ROLE_LABELS, type RoleOverview } from "@sbom/shared";
import { useRolesOverview } from "../../lib/queries.ts";
import { useUpdateRoleLabels } from "../../lib/mutations.ts";
import { Button, Card, CardHeader, ErrorBanner, FormError, LoadingBlock } from "../../components/ui.tsx";
import { formatNumber } from "../../lib/format.ts";

const HOLDERS_LINK: Record<RoleOverview["key"], string> = {
  admin: "/admin/access/users?role=admin",
  tribe_manager: "/admin/access/users?role=tribe_manager",
  squad_lead: "/admin/access/users?role=squad_lead",
  member: "/admin/access/users",
};

/**
 * The four roles: rename them and describe them in your organisation's words. What each role
 * may do is fixed and listed beside it, so a new name never grants more.
 */
export function AdminRolesPage() {
  const roles = useRolesOverview();
  return (
    <Card>
      <CardHeader
        title="Roles"
        subtitle="Rename the roles and describe them in your organisation's words. The new names show everywhere in the platform. What each role may do stays the same. Give someone a role from Users → Roles."
      />
      {roles.isLoading ? (
        <LoadingBlock label="Loading roles" />
      ) : roles.error || !roles.data ? (
        <div className="p-4">
          <ErrorBanner error={roles.error} onRetry={() => void roles.refetch()} />
        </div>
      ) : (
        <div className="grid gap-4 p-4 lg:grid-cols-2">
          {roles.data.roles.map((role) => (
            <RoleCard key={role.key} role={role} />
          ))}
        </div>
      )}
    </Card>
  );
}

function RoleCard({ role }: { role: RoleOverview }) {
  const save = useUpdateRoleLabels();
  const [name, setName] = useState(role.name);
  const [description, setDescription] = useState(role.description);
  const [saved, setSaved] = useState(false);
  const dirty = name.trim() !== role.name || description.trim() !== role.description;
  const fallback = DEFAULT_ROLE_LABELS[role.key];
  const isDefault = role.name === fallback.name && role.description === fallback.description;

  async function submit(next: { name: string; description: string }) {
    setSaved(false);
    await save.mutateAsync({ roles: [{ key: role.key, ...next }] });
    setName(next.name);
    setDescription(next.description);
    setSaved(true);
  }

  return (
    <div className="flex flex-col rounded-lg border border-border-base bg-bg-raised">
      <div className="flex items-center justify-between gap-2 border-b border-border-base px-4 py-2.5">
        <span className="text-[11px] font-semibold tracking-wide text-text-faint uppercase">
          {fallback.name === role.name ? "Role" : `Role · originally ${fallback.name}`}
        </span>
        <Link to={HOLDERS_LINK[role.key]} className="text-xs text-accent hover:underline">
          {formatNumber(role.holders)} {role.holders === 1 ? "person" : "people"} →
        </Link>
      </div>
      <div className="flex flex-1 flex-col gap-3 p-4">
        <label className="block">
          <span className="mb-1 block text-[11px] font-medium text-text-muted">Name</span>
          <input
            value={name}
            maxLength={40}
            onChange={(e) => {
              setName(e.target.value);
              setSaved(false);
            }}
            className="w-full rounded-md border border-border-strong bg-bg-raised px-2.5 py-1.5 text-base font-semibold text-text-base focus:border-accent"
          />
        </label>
        <label className="block">
          <span className="mb-1 block text-[11px] font-medium text-text-muted">Description</span>
          <textarea
            value={description}
            maxLength={240}
            rows={2}
            onChange={(e) => {
              setDescription(e.target.value);
              setSaved(false);
            }}
            className="w-full resize-y rounded-md border border-border-strong bg-bg-raised px-2.5 py-1.5 text-sm text-text-base focus:border-accent"
          />
        </label>
        <div>
          <span className="mb-1 block text-[11px] font-medium text-text-muted">Can</span>
          <ul className="space-y-1">
            {role.permissions.map((p) => (
              <li key={p} className="flex items-start gap-2 text-xs text-text-base">
                <span aria-hidden="true" className="mt-px text-ok">
                  ✓
                </span>
                {p}
              </li>
            ))}
          </ul>
        </div>
        <FormError error={save.error} />
        <div className="mt-auto flex items-center justify-end gap-2 pt-1">
          {saved && !dirty ? <span className="text-xs text-ok">Saved</span> : null}
          {!isDefault && !dirty ? (
            <Button size="sm" variant="ghost" onClick={() => void submit(fallback)} disabled={save.isPending}>
              Reset to default
            </Button>
          ) : null}
          {dirty ? (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                setName(role.name);
                setDescription(role.description);
              }}
            >
              Undo
            </Button>
          ) : null}
          <Button
            size="sm"
            variant="primary"
            disabled={!dirty || name.trim() === "" || save.isPending}
            onClick={() => void submit({ name: name.trim(), description: description.trim() })}
          >
            {save.isPending ? "Saving…" : "Save"}
          </Button>
        </div>
      </div>
    </div>
  );
}
