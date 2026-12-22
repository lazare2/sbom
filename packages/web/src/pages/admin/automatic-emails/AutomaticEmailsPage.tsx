import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import type { AutomaticEmail } from "@sbom/shared";
import { Badge, Button, Card, CardHeader, Checkbox, EmptyState, ErrorBanner, FormError, LoadingBlock, MenuButton, Modal, Table, TableWrap, Td, Th, Tr } from "../../../components/ui.tsx";
import { useAutomaticEmails, useDeleteAutomaticEmail, useEmailTemplates, useSendEmailTest, useSwitchAutomaticEmail, type HistoryFilter } from "../../../lib/automaticEmails.ts";
import { formatDateTime } from "../../../lib/format.ts";
import { EmailForm, type FormStart } from "./EmailForm.tsx";
import { HistoryTab } from "./HistoryTab.tsx";
import { PreviewModal, Switch, TestResult } from "./parts.tsx";
import { TemplatesTab } from "./TemplatesTab.tsx";

const TABS = [
  ["emails", "Automatic Emails"],
  ["templates", "Templates"],
  ["history", "History"],
] as const;

/** Monthly reports, daily summaries and alerts: who gets which template, about which environment. */
export function AutomaticEmailsPage() {
  const [params, setParams] = useSearchParams();
  const tab = TABS.find(([key]) => key === params.get("tab"))?.[0] ?? "emails";
  /** Every change starts from an empty address, so a filter never follows to another tab. */
  const go = (next: Record<string, string | number>) =>
    setParams(Object.fromEntries(Object.entries(next).filter(([, v]) => v !== "" && v !== 1).map(([k, v]) => [k, String(v)])));
  const filter: HistoryFilter = {
    email: params.get("email") ?? "",
    environmentId: params.get("in") ?? "",
    result: params.get("result") ?? "",
    page: Math.max(1, Number(params.get("page")) || 1),
  };
  const showHistory = (f: HistoryFilter) => go({ tab: "history", email: f.email, in: f.environmentId, result: f.result, page: f.page });

  return (
    <div>
      <div role="tablist" aria-label="Automatic email views" className="mb-4 flex gap-1 overflow-x-auto border-b border-border-base">
        {TABS.map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={tab === key}
            onClick={() => go(key === "emails" ? {} : { tab: key })}
            className={`-mb-px shrink-0 border-b-2 px-3 py-2 text-sm transition-colors ${
              tab === key ? "border-accent font-medium text-accent" : "border-transparent text-text-muted hover:text-text-base"
            }`}
          >
            {label}
          </button>
        ))}
      </div>
      {tab === "templates" ? (
        <TemplatesTab editing={params.get("template") ?? ""} onEdit={(template) => go({ tab: "templates", template })} />
      ) : tab === "history" ? (
        <HistoryTab filter={filter} onFilter={(patch) => showHistory({ ...filter, ...patch })} />
      ) : (
        <EmailsTab onHistory={(email) => showHistory({ email, environmentId: "", result: "", page: 1 })} />
      )}
    </div>
  );
}

function schedule(e: AutomaticEmail): string {
  if (e.templateType === "monthly_report") return `First working day, ${e.sendTime}`;
  if (e.templateType === "daily_summary") return `${e.weekdaysOnly ? "Weekdays" : "Every day"}, ${e.sendTime}`;
  return "After each check";
}

function LastResult({ email }: { email: AutomaticEmail }) {
  if (email.paused) return <Badge tone="warn" >Paused</Badge>;
  const r = email.lastResult;
  if (!r) return <span className="text-text-faint">Nothing yet</span>;
  const parts: Array<[number, string, "danger" | "warn" | "info" | "ok" | "neutral"]> = [
    [r.failed, "failed", "danger"],
    [r.unsure, "may have been sent", "warn"],
    [r.waiting, "waiting", "info"],
    [r.sent, "sent", "ok"],
    [r.skipped, "skipped", "neutral"],
  ];
  return (
    <span className="inline-flex gap-1">
      {parts.filter(([n]) => n > 0).map(([n, label, tone]) => (
        <Badge key={label} tone={tone}>
          {n} {label}
        </Badge>
      ))}
    </span>
  );
}

function EmailsTab({ onHistory }: { onHistory: (id: string) => void }) {
  const query = useAutomaticEmails();
  const templates = useEmailTemplates();
  const switchEmail = useSwitchAutomaticEmail();
  const remove = useDeleteAutomaticEmail();
  const test = useSendEmailTest();
  const [form, setForm] = useState<FormStart | null>(null);
  const [preview, setPreview] = useState<AutomaticEmail | null>(null);
  const [deleting, setDeleting] = useState<AutomaticEmail | null>(null);
  /** An alert being switched on: ask about the problems that are there already. */
  const [asking, setAsking] = useState<AutomaticEmail | null>(null);
  const [existing, setExisting] = useState(true);

  if (query.isLoading) return <LoadingBlock />;
  if (query.error) return <ErrorBanner error={query.error} onRetry={() => void query.refetch()} />;
  const data = query.data!;
  const monthly = templates.data?.items.find((t) => t.type === "monthly_report" && t.builtin);

  function flip(e: AutomaticEmail, on: boolean) {
    if (on && schedule(e) === "After each check") {
      setExisting(e.includeExisting);
      setAsking(e);
    } else switchEmail.mutate({ id: e.id, enabled: on });
  }

  return (
    <div className="space-y-4">
      {!data.mailServerReady ? (
        <p className="rounded-lg border border-warn/40 bg-warn-subtle px-4 py-3 text-sm">
          The mail server is not set up, so nothing is sent.{" "}
          <Link to="/admin/email" className="text-accent hover:underline">
            Set up the mail server
          </Link>
        </p>
      ) : null}
      {/* Only once reports are in use: a new installation is not told off for not having any. */}
      {data.items.some((e) => e.templateType === "monthly_report") && monthly
        ? data.withoutMonthlyReport.map((env) => (
            <p key={env.id} className="rounded-lg border border-border-base bg-bg-raised px-4 py-2.5 text-sm">
              <b>{env.name} has no Monthly Report.</b>{" "}
              <button type="button" className="text-accent hover:underline" onClick={() => setForm({ id: null, name: `Monthly Report - ${env.name}`, templateId: monthly.id, environmentId: env.id })}>
                Create one
              </button>
            </p>
          ))
        : null}
      <TestResult test={test} />
      {switchEmail.error ? <ErrorBanner error={switchEmail.error} /> : null}
      <Card>
        <CardHeader
          title="Automatic Emails"
          subtitle="Each one is a template, one environment and its recipients. People receive only what they can see in the platform."
          actions={
            <Button variant="primary" onClick={() => setForm({ id: null })}>
              Create Automatic Email
            </Button>
          }
        />
        {data.items.length === 0 ? (
          <EmptyState title="No automatic emails yet" hint="Create one to send a monthly report, a daily summary or an alert." />
        ) : (
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th wide>Name</Th>
                  <Th>Environment</Th>
                  <Th wide>Recipients</Th>
                  <Th wide>Schedule</Th>
                  <Th wide>Last result</Th>
                  <Th>On</Th>
                  <Th />
                </tr>
              </thead>
              <tbody>
                {data.items.map((e) => (
                  <Tr key={e.id} onClick={() => setForm({ id: e.id, from: e })} title="Edit">
                    <Td stacked>
                      <span className="font-medium">{e.name}</span>
                      <div className="mt-0.5 text-[11px] text-text-faint">{e.templateName}</div>
                    </Td>
                    <Td>{e.paused ? `${e.environmentName} (deleted)` : e.environmentName}</Td>
                    <Td>{e.recipientsLabel}</Td>
                    <Td>{schedule(e)}</Td>
                    <Td stacked>
                      <LastResult email={e} />
                      {e.paused || e.lastResult ? <div className="mt-0.5 text-[11px] text-text-faint">{e.paused ?? formatDateTime(e.lastResult!.at)}</div> : null}
                    </Td>
                    <Td>
                      <Switch on={e.enabled} disabled={e.paused !== null || switchEmail.isPending} onChange={(on) => flip(e, on)} label={`${e.name} on`} />
                    </Td>
                    <Td align="right">
                      <span onClick={(ev) => ev.stopPropagation()}>
                        <MenuButton
                          ariaLabel={`Actions for ${e.name}`}
                          items={[
                            { label: "Edit", onSelect: () => setForm({ id: e.id, from: e }) },
                            { label: "Preview", onSelect: () => setPreview(e) },
                            {
                              label: data.ownAddress ? "Send test to me" : "Send test to me (no notification email)",
                              disabled: !e.environmentId || !data.ownAddress || test.isPending,
                              onSelect: () => test.mutate({ templateId: e.templateId, environmentId: e.environmentId! }),
                            },
                            { label: "History", onSelect: () => onHistory(e.id) },
                            { label: "Duplicate", onSelect: () => setForm({ id: null, from: e, name: `${e.name} (copy)` }) },
                            { label: "Delete", danger: true, onSelect: () => setDeleting(e) },
                          ]}
                        />
                      </span>
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>
      {!data.ownAddress && data.items.length > 0 ? (
        <p className="text-xs text-text-faint">
          To send tests to yourself, add a notification email to your account in{" "}
          <Link to="/admin/access/users" className="text-accent hover:underline">
            Users
          </Link>
          , Manage, Details.
        </p>
      ) : null}

      {form ? <EmailForm start={form} timeZone={data.timeZone} ownAddress={data.ownAddress} onClose={() => setForm(null)} /> : null}
      {preview ? (
        <PreviewModal
          title={`Preview: ${preview.name}`}
          input={{ templateId: preview.templateId, ...(preview.environmentId ? { environmentId: preview.environmentId } : {}) }}
          onClose={() => setPreview(null)}
        />
      ) : null}
      {asking ? (
        <Modal
          open
          onClose={() => setAsking(null)}
          title={`Switch On: ${asking.name}`}
          footer={
            <>
              <Button onClick={() => setAsking(null)}>Cancel</Button>
              <Button
                variant="primary"
                disabled={switchEmail.isPending}
                onClick={() => switchEmail.mutate({ id: asking.id, enabled: true, includeExisting: existing }, { onSettled: () => setAsking(null) })}
              >
                Switch on
              </Button>
            </>
          }
        >
          <Checkbox checked={existing} onChange={setExisting} label="Also send the problems that are there already" />
          <p className="mt-2 text-xs text-text-muted">
            {existing ? "Each recipient gets them in one email. Problems already sent are not repeated." : "Only problems found from now on are sent."}
          </p>
        </Modal>
      ) : null}
      {deleting ? (
        <Modal
          open
          onClose={() => setDeleting(null)}
          title="Delete Automatic Email"
          footer={
            <>
              <Button onClick={() => setDeleting(null)}>Cancel</Button>
              <Button variant="danger" disabled={remove.isPending} onClick={() => remove.mutate(deleting.id, { onSuccess: () => setDeleting(null) })}>
                Delete
              </Button>
            </>
          }
        >
          <p className="text-sm text-text-muted">
            <b>{deleting.name}</b> is deleted and messages not sent yet are cancelled. Its history stays.
          </p>
          <FormError error={remove.error} />
        </Modal>
      ) : null}
    </div>
  );
}
