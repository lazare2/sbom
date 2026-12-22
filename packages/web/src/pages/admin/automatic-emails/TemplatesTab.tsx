import { useEffect, useRef, useState } from "react";
import type { EmailBlockInfo, EmailTemplate, EmailTemplateBlock, EmailTemplateList } from "@sbom/shared";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Checkbox,
  ErrorBanner,
  FormError,
  LoadingBlock,
  MenuButton,
  Modal,
  Select,
  Table,
  TableWrap,
  Td,
  Textarea,
  TextInput,
  Th,
  Tr,
} from "../../../components/ui.tsx";
import {
  useDeleteTemplate,
  useDuplicateTemplate,
  useEmailChoices,
  useEmailPreview,
  useEmailTemplates,
  useRestoreTemplate,
  useSaveTemplate,
} from "../../../lib/automaticEmails.ts";
import { useEnvironments } from "../../../lib/queries.ts";
import { useDebounced } from "../../../lib/useDebounced.ts";
import { Choice, EmailFrame, Switch } from "./parts.tsx";

const emails = (n: number) => `${n} automatic ${n === 1 ? "email" : "emails"}`;

export function TemplatesTab({ editing, onEdit }: { editing: string; onEdit: (id: string) => void }) {
  const query = useEmailTemplates();
  const duplicate = useDuplicateTemplate();
  const remove = useDeleteTemplate();
  const restore = useRestoreTemplate();
  const [confirm, setConfirm] = useState<{ what: "delete" | "restore"; template: EmailTemplate } | null>(null);

  if (query.isLoading) return <LoadingBlock />;
  if (query.error) return <ErrorBanner error={query.error} onRetry={() => void query.refetch()} />;
  const data = query.data!;
  const open = data.items.find((t) => t.id === editing);

  const act = confirm?.what === "restore" ? restore : remove;
  const dialog = confirm ? (
    <Modal
      open
      onClose={() => setConfirm(null)}
      title={confirm.what === "restore" ? "Restore Default" : "Delete Template"}
      footer={
        <>
          <Button onClick={() => setConfirm(null)}>Cancel</Button>
          <Button
            variant={confirm.what === "restore" ? "primary" : "danger"}
            disabled={act.isPending}
            onClick={() => act.mutate(confirm.template.id, { onSuccess: () => { setConfirm(null); onEdit(""); } })}
          >
            {confirm.what === "restore" ? "Restore default" : "Delete"}
          </Button>
        </>
      }
    >
      <p className="text-sm text-text-muted">
        {confirm.what === "restore" ? (
          <>The changes made to <b>{confirm.template.name}</b> are lost{confirm.template.usedBy > 0 ? `, also for the ${emails(confirm.template.usedBy)} using it` : ""}.</>
        ) : (
          <><b>{confirm.template.name}</b> is deleted. No automatic email uses it.</>
        )}
      </p>
      <FormError error={act.error} />
    </Modal>
  ) : null;

  if (open) {
    return (
      <>
        <TemplateEditor key={`${open.id}|${open.edited}`} template={open} data={data} onClose={() => onEdit("")} onRestore={() => setConfirm({ what: "restore", template: open })} />
        {dialog}
      </>
    );
  }
  return (
    <Card>
      <CardHeader title="Templates" subtitle="What an email says. A change applies to every automatic email that uses the template." />
      <TableWrap>
        <Table>
          <thead>
            <tr>
              <Th wide>Template</Th>
              <Th>Kind</Th>
              <Th>Sent</Th>
              <Th>Used by</Th>
              <Th />
            </tr>
          </thead>
          <tbody>
            {data.items.map((t) => {
              const type = data.types.find((x) => x.type === t.type)!;
              return (
                <Tr key={t.id} onClick={() => onEdit(t.id)}>
                  <Td>
                    <span className="font-medium">{t.name}</span>{" "}
                    {t.builtin ? <Badge>{t.edited ? "Built-in, edited" : "Built-in"}</Badge> : null}
                  </Td>
                  <Td>{type.label}</Td>
                  <Td>{type.trigger === "check" ? "After a check" : "On a schedule"}</Td>
                  <Td>{t.usedBy > 0 ? emails(t.usedBy) : <span className="text-text-faint">Not used</span>}</Td>
                  <Td align="right">
                    <span onClick={(e) => e.stopPropagation()}>
                      <MenuButton
                        ariaLabel={`Actions for ${t.name}`}
                        items={[
                          { label: "Edit", onSelect: () => onEdit(t.id) },
                          { label: "Duplicate", onSelect: () => duplicate.mutate(t.id, { onSuccess: (made) => onEdit(made.id) }) },
                          t.builtin
                            ? { label: "Restore default", disabled: !t.edited, onSelect: () => setConfirm({ what: "restore", template: t }) }
                            : { label: "Delete", danger: true, disabled: t.usedBy > 0, onSelect: () => setConfirm({ what: "delete", template: t }) },
                        ]}
                      />
                    </span>
                  </Td>
                </Tr>
              );
            })}
          </tbody>
        </Table>
      </TableWrap>
      {duplicate.error ? <div className="p-4"><ErrorBanner error={duplicate.error} /></div> : null}
      {dialog}
    </Card>
  );
}

/** A new block with every option at its default. */
function newBlock(info: EmailBlockInfo): EmailTemplateBlock {
  return { id: crypto.getRandomValues(new Uint32Array(2)).join("-"), type: info.type, enabled: true, options: Object.fromEntries(info.options.map((o) => [o.key, o.default])) };
}

function TemplateEditor({ template, data, onClose, onRestore }: { template: EmailTemplate; data: EmailTemplateList; onClose: () => void; onRestore: () => void }) {
  const save = useSaveTemplate();
  const [name, setName] = useState(template.name);
  const [subject, setSubject] = useState(template.subject);
  const [blocks, setBlocks] = useState(template.blocks);
  const info = new Map(data.blocks.map((b) => [b.type, b]));
  const fits = data.blocks.filter((b) => b.fits.includes(template.type));
  const addable = fits.filter((b) => b.repeatable || !blocks.some((x) => x.type === b.type));
  const placeholders = data.placeholders.filter((p) => p.fits.includes(template.type));
  const dirty = name !== template.name || subject !== template.subject || JSON.stringify(blocks) !== JSON.stringify(template.blocks);

  /** The field a clicked placeholder goes into: the one used last, else the subject. */
  const target = useRef<{ element: HTMLInputElement | HTMLTextAreaElement; block: string | null } | null>(null);
  const root = useRef<HTMLDivElement>(null);
  function insert(key: string) {
    const element = target.current?.element.isConnected ? target.current.element : null;
    const block = element ? target.current!.block : null;
    const value = block ? String(blocks.find((b) => b.id === block)?.options.text ?? "") : subject;
    const start = element?.selectionStart ?? value.length;
    const end = element?.selectionEnd ?? value.length;
    const text = `{{${key}}}`;
    const next = value.slice(0, start) + text + value.slice(end);
    if (block) option(block, "text", next);
    else setSubject(next);
    requestAnimationFrame(() => {
      const field = element ?? root.current?.querySelector<HTMLInputElement>("#template-subject");
      field?.focus();
      field?.setSelectionRange(start + text.length, start + text.length);
    });
  }
  const patch = (id: string, change: Partial<EmailTemplateBlock>) => setBlocks((all) => all.map((b) => (b.id === id ? { ...b, ...change } : b)));
  const option = (id: string, key: string, value: string | number | boolean) =>
    setBlocks((all) => all.map((b) => (b.id === id ? { ...b, options: { ...b.options, [key]: value } } : b)));
  const move = (from: number, to: number) =>
    setBlocks((all) => {
      const next = [...all];
      const [b] = next.splice(from, 1);
      next.splice(to, 0, b!);
      return next;
    });
  const [dragged, setDragged] = useState<number | null>(null);

  /** Named by the server when saving; the preview shows them as typed. */
  const unknownHere = save.data?.unknownPlaceholders ?? [];

  const [mode, setMode] = useState<"example" | "recipient">("example");
  const environments = useEnvironments();
  const choices = useEmailChoices();
  const [environmentId, setEnvironmentId] = useState("");
  const [recipient, setRecipient] = useState("");
  const environment = environmentId || environments.data?.environments[0]?.id || "";
  const input = useDebounced(
    subject.trim() === "" || (mode === "recipient" && !recipient)
      ? null
      : { templateId: template.id, draft: { subject, blocks }, ...(mode === "recipient" ? { environmentId: environment, recipient } : {}) },
    400,
  );
  const preview = useEmailPreview(input);

  useEffect(() => {
    if (!dirty) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);

  async function submit() {
    try {
      const saved = await save.mutateAsync({ id: template.id, body: { name: name.trim(), subject, blocks } });
      // Stay when something needs a look; the change is saved either way.
      if (saved.unknownPlaceholders.length === 0) onClose();
    } catch {
      // Shown below.
    }
  }

  return (
    <div className="space-y-4" ref={root}>
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div className="min-w-0">
            <h2 className="text-sm font-semibold">Edit Template: {template.name}</h2>
            <p className="mt-0.5 text-xs text-text-muted">
              {template.usedBy > 0 ? `Used by ${emails(template.usedBy)}. Saving changes ${template.usedBy === 1 ? "it" : "them"} too.` : "Not used by any automatic email yet."}
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {template.builtin && template.edited ? <Button onClick={onRestore}>Restore default</Button> : null}
            <Button onClick={onClose}>{save.isSuccess && !dirty ? "Close" : "Cancel"}</Button>
            <Button variant="primary" disabled={save.isPending || !dirty || subject.trim() === "" || name.trim() === ""} onClick={() => void submit()}>
              {save.isPending ? "Saving…" : "Save"}
            </Button>
          </div>
        </div>
        {save.error ? <div className="px-4 pb-3"><FormError error={save.error} /></div> : null}
        {unknownHere.length > 0 ? (
          <p role="status" className="mx-4 mb-3 rounded-md bg-warn-subtle px-3 py-2 text-xs">
            Saved. {unknownHere.map((p) => `{{${p}}}`).join(", ")} {unknownHere.length === 1 ? "is" : "are"} not known for this kind of email and will be shown as typed.
          </p>
        ) : null}
      </Card>
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
        <div className="space-y-4">
          <Card>
            <div className="space-y-3 p-4">
              {template.builtin ? null : (
                <label className="block text-xs font-medium text-text-muted">
                  <span className="mb-1 block">Name</span>
                  <TextInput value={name} onChange={setName} />
                </label>
              )}
              <div onFocus={(e) => (target.current = { element: e.target as HTMLInputElement, block: null })}>
                <label htmlFor="template-subject" className="mb-1 block text-xs font-medium text-text-muted">
                  Subject
                </label>
                <TextInput id="template-subject" value={subject} onChange={setSubject} />
              </div>
              <p className="text-xs font-medium text-text-muted">Blocks</p>
              <ul className="space-y-2">
                <li className="rounded-lg border border-border-base bg-bg-subtle px-3 py-2">
                  <p className="text-sm font-medium">Environment</p>
                  <p className="text-xs text-text-muted">Always first. Cannot be removed.</p>
                </li>
                {blocks.map((b, i) => {
                  const d = info.get(b.type);
                  return (
                    <li
                      key={b.id}
                      onDragOver={(e) => {
                        if (dragged === null) return;
                        e.preventDefault();
                        if (dragged !== i) {
                          move(dragged, i);
                          setDragged(i);
                        }
                      }}
                      className={`rounded-lg border border-border-base px-3 py-2 ${b.enabled ? "" : "opacity-60"} ${dragged === i ? "bg-accent-subtle" : ""}`}
                    >
                      <div className="flex items-start gap-2">
                        <span
                          draggable
                          onDragStart={(e) => {
                            e.dataTransfer.effectAllowed = "move";
                            setDragged(i);
                          }}
                          onDragEnd={() => setDragged(null)}
                          title="Drag to move"
                          aria-hidden
                          className="cursor-grab text-text-faint select-none"
                        >
                          ⋮⋮
                        </span>
                        <div className="min-w-0 flex-1">
                          <p className="text-sm font-medium">{d?.label ?? b.type}</p>
                          <p className="text-xs text-text-muted">{d?.description}</p>
                        </div>
                        <div className="flex shrink-0 items-center gap-1.5">
                          <IconButton label={`Move ${d?.label} up`} disabled={i === 0} onClick={() => move(i, i - 1)}>↑</IconButton>
                          <IconButton label={`Move ${d?.label} down`} disabled={i === blocks.length - 1} onClick={() => move(i, i + 1)}>↓</IconButton>
                          <Switch on={b.enabled} onChange={(enabled) => patch(b.id, { enabled })} label={`${d?.label} on`} />
                          <IconButton label={`Remove ${d?.label}`} onClick={() => setBlocks(blocks.filter((x) => x.id !== b.id))}>×</IconButton>
                        </div>
                      </div>
                      {d && d.options.length > 0 ? (
                        <div className="mt-2 space-y-2 pl-5" onFocus={(e) => { if (b.type === "text") target.current = { element: e.target as unknown as HTMLTextAreaElement, block: b.id }; }}>
                          {d.options.map((o) => {
                            const value = b.options[o.key] ?? o.default;
                            if (o.kind === "boolean") return <div key={o.key}><Checkbox checked={value === true} onChange={(v) => option(b.id, o.key, v)} label={o.label} /></div>;
                            if (o.kind === "longtext") return <Textarea key={o.key} rows={4} value={String(value)} onChange={(v) => option(b.id, o.key, v)} />;
                            return (
                              <label key={o.key} className="flex items-center gap-2 text-xs text-text-muted">
                                <span className="shrink-0">{o.label}</span>
                                <TextInput type={o.kind === "number" ? "number" : "text"} value={String(value)} onChange={(v) => option(b.id, o.key, o.kind === "number" ? Number(v) : v)} />
                              </label>
                            );
                          })}
                        </div>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
              {addable.length > 0 ? (
                <div className="w-52">
                  <Select
                    ariaLabel="Add block"
                    value=""
                    onChange={(type) => type && setBlocks([...blocks, newBlock(info.get(type)!)])}
                    options={[{ value: "", label: "Add block" }, ...addable.map((b) => ({ value: b.type, label: b.label }))]}
                  />
                </div>
              ) : null}
            </div>
          </Card>
          <Card>
            <CardHeader title="Placeholders" actions={<span className="text-xs text-text-muted">Click to insert</span>} />
            <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1.5 p-4 text-xs">
              {placeholders.map((p) => (
                <div key={p.key} className="contents">
                  <dt>
                    <button type="button" className="font-mono text-accent hover:underline" onMouseDown={(e) => e.preventDefault()} onClick={() => insert(p.key)}>
                      {`{{${p.key}}}`}
                    </button>
                  </dt>
                  <dd className="text-text-muted">
                    {p.description}: {p.example}
                  </dd>
                </div>
              ))}
            </dl>
          </Card>
        </div>
        <Card>
          <CardHeader
            title="Preview"
            actions={<Choice label="Preview with" value={mode} onChange={setMode} options={[{ value: "example", label: "Example data" }, { value: "recipient", label: "As a recipient" }]} />}
          />
          <div className="space-y-3 p-4">
            {mode === "recipient" ? (
              <div className="grid gap-2 sm:grid-cols-2">
                <Select ariaLabel="Environment" value={environment} onChange={setEnvironmentId} options={(environments.data?.environments ?? []).map((e) => ({ value: e.id, label: e.name }))} />
                <Select
                  ariaLabel="Recipient"
                  value={recipient}
                  onChange={setRecipient}
                  options={[
                    ...(recipient ? [] : [{ value: "", label: "Choose a recipient" }]),
                    ...(choices.data?.squads ?? []).map((s) => ({ value: `squad:${s.id}`, label: `Squad: ${s.name}` })),
                    ...(choices.data?.tribes ?? []).map((t) => ({ value: `tribe:${t.id}`, label: `Tribe: ${t.name}` })),
                    ...(choices.data?.users ?? []).map((u) => ({ value: `user:${u.id}`, label: u.name })),
                  ]}
                />
              </div>
            ) : null}
            {preview.error ? <ErrorBanner error={preview.error} /> : null}
            {mode === "recipient" && preview.data?.example && recipient ? (
              <p className="text-xs text-text-muted">There is nothing to send to this recipient now, so example data is shown.</p>
            ) : null}
            {preview.data ? <EmailFrame preview={preview.data} /> : preview.error ? null : <LoadingBlock />}
          </div>
        </Card>
      </div>
    </div>
  );
}

function IconButton({ label, onClick, disabled, children }: { label: string; onClick: () => void; disabled?: boolean; children: React.ReactNode }) {
  return (
    <button type="button" aria-label={label} title={label} disabled={disabled} onClick={onClick} className="grid size-6 place-items-center rounded border border-border-base text-xs text-text-muted hover:bg-bg-subtle disabled:opacity-40">
      {children}
    </button>
  );
}
