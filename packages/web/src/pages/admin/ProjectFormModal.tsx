import { useEffect, useState } from "react";
import type { ProjectInEnvironmentDetail, ProjectInEnvironment, Attributes } from "@sbom/shared";
import { AttributeFields, missingRequiredAttributes } from "../../components/AttributeFields.tsx";
import { useCreateProject, useUpdateProjectInstance, useUpdateProject } from "../../lib/mutations.ts";
import { useAttributeDefinitions } from "../../lib/queries.ts";
import { formatDateTime, formatDayMonthYear } from "../../lib/format.ts";
import { Button, FormError, FormRow, Modal, Select, TextInput } from "../../components/ui.tsx";

/** "Payments, Platform" as names; team attributes hold a comma-separated list. */
function teamNames(value: unknown): string[] {
  return String(value ?? "").split(",").map((n) => n.trim()).filter(Boolean);
}

function sameTeams(a: unknown, b: unknown): boolean {
  const key = (v: unknown) => teamNames(v).map((n) => n.toLowerCase()).sort().join();
  return key(a) === key(b);
}

/**
 * Create or edit a project.
 *
 * One component for both, because the fields are identical and the only real
 * difference is which mutation fires. Reached from the admin projects table
 * and from the project detail page.
 */
export function ProjectFormModal({
  open,
  onClose,
  existing,
  onSaved,
}: {
  open: boolean;
  onClose: () => void;
  /** Omit to create. */
  existing?: ProjectInEnvironment | ProjectInEnvironmentDetail | null;
  onSaved?: (app: ProjectInEnvironmentDetail) => void;
}) {
  const definitions = useAttributeDefinitions();
  const createApp = useCreateProject();
  const updateApp = useUpdateProjectInstance();
  const updateProject = useUpdateProject();

  const [name, setName] = useState("");
  const [status, setStatus] = useState<"active" | "inactive">("active");
  const [attributes, setAttributes] = useState<Attributes>({});

  const isEdit = Boolean(existing);

  // Reseed whenever the modal opens on a different record, so an edit never
  // shows the previous project's values for a moment.
  useEffect(() => {
    if (!open) return;
    setName(existing?.name ?? "");
    setStatus(existing && existing.status !== "pending_confirmation" ? existing.status : "active");
    setAttributes(existing?.attributes ?? {});
    createApp.reset();
    updateApp.reset();
    updateProject.reset();
    // eslint-disable-next-line react-hooks/exhaustive-deps -- mutation objects are new every render
  }, [open, existing?.id]);

  const pending = createApp.isPending || updateApp.isPending || updateProject.isPending;
  const error = createApp.error ?? updateProject.error ?? updateApp.error;
  const missing = missingRequiredAttributes(definitions.data ?? [], attributes);
  const renaming = isEdit && existing !== undefined && existing !== null && name !== existing.name;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    try {
      if (existing) {
        // Everything here belongs to the project and the server writes it to every environment.
        // Name, squads and tribes go through the project address, the rest through this one.
        const { squad, tribe, ...own } = attributes;
        const everywhere = {
          ...(renaming ? { name } : {}),
          ...(sameTeams(squad, existing.attributes.squad) ? {} : { squads: teamNames(squad) }),
          ...(sameTeams(tribe, existing.attributes.tribe) ? {} : { tribes: teamNames(tribe) }),
        };
        if (Object.keys(everywhere).length > 0) {
          await updateProject.mutateAsync({ id: existing.id, body: everywhere });
        }
        const result = await updateApp.mutateAsync({
          id: existing.id,
          body: {
            attributes: own,
            // A pending project's status is resolved through confirm/merge,
            // not edited here, so it is omitted rather than sent unchanged.
            ...(existing.status === "pending_confirmation" ? {} : { status }),
          },
        });
        onSaved?.(result.project);
      } else {
        const result = await createApp.mutateAsync({ name, status, attributes });
        onSaved?.(result.project);
      }
      onClose();
    } catch {
      // Rendered from the mutation error state.
    }
  }

  return (
    <Modal
      open={open}
      xl
      onClose={onClose}
      title={isEdit ? `Edit ${existing?.name}` : "Register a project"}
      footer={
        <>
          <Button onClick={onClose} disabled={pending}>
            Cancel
          </Button>
          <Button
            variant="primary"
            type="submit"
            form="project-form"
            disabled={!name.trim() || pending || missing.length > 0}
          >
            {pending ? "Saving…" : isEdit ? "Save changes" : "Create project"}
          </Button>
        </>
      }
    >
      <form id="project-form" onSubmit={submit} className="space-y-3" noValidate>
        <FormError error={error} />

        {existing ? (
          <p className="text-xs text-text-muted" title={formatDateTime(existing.createdAt)}>
            Created on {formatDayMonthYear(existing.createdAt)}
            {existing.createdBy ? ` by ${existing.createdBy}` : ""}
          </p>
        ) : null}

        <FormRow
          label="Name"
          htmlFor="app-name"
          hint={
            isEdit
              ? undefined
              : "Must match the app_name your CI pipeline posts, or the first scan will create a second, unconfirmed record."
          }
        >
          <TextInput id="app-name" value={name} onChange={setName} autoFocus required />
        </FormRow>

        {renaming ? (
          <div className="rounded-md border border-warn bg-warn-subtle px-3 py-2 text-xs text-warn">
            This renames the project in every environment, and frees the old name. If CI still posts{" "}
            <code className="font-mono">{existing?.name}</code>, the next build will create a new
            unconfirmed project instead of landing here - add it as an alias afterwards to avoid that.
          </div>
        ) : null}

        {existing?.status === "pending_confirmation" ? null : (
          <FormRow
            label="Status"
            htmlFor="app-status"
            hint="Applies in every environment. Inactive projects are hidden from the default list but keep their full scan history."
          >
            <Select
              id="app-status"
              value={status}
              onChange={(v) => setStatus(v as "active" | "inactive")}
              options={[
                { value: "active", label: "Active" },
                { value: "inactive", label: "Inactive" },
              ]}
            />
          </FormRow>
        )}

        <div className="border-t border-border-base pt-3">
          <p className="mb-2 text-xs text-text-muted">
            {existing
              ? "Changes apply in every environment."
              : "The project is created in every environment. Each environment gets its own scans."}
          </p>
          <AttributeFields
            definitions={definitions.data ?? []}
            values={attributes}
            onChange={setAttributes}
          />
          {missing.length > 0 ? (
            <p className="mt-2 text-xs text-warn">
              Required before saving: {missing.join(", ")}.
            </p>
          ) : null}
        </div>
      </form>
    </Modal>
  );
}
