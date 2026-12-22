import type { EmailMessageResult } from "@sbom/shared";
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBanner, LoadingBlock, Pagination, Select, Table, TableWrap, Td, Th, Tr } from "../../../components/ui.tsx";
import { useAutomaticEmails, useEmailHistory, useRetryEmail, type HistoryFilter } from "../../../lib/automaticEmails.ts";
import { useEnvironments } from "../../../lib/queries.ts";
import { formatDateTime } from "../../../lib/format.ts";

export const RESULTS: Record<EmailMessageResult, { label: string; tone: "ok" | "neutral" | "danger" | "warn" | "info" }> = {
  sent: { label: "Sent", tone: "ok" },
  skipped: { label: "Skipped", tone: "neutral" },
  failed: { label: "Failed", tone: "danger" },
  queued: { label: "Waiting", tone: "info" },
  sending: { label: "Sending", tone: "info" },
  unsure: { label: "May have been sent", tone: "warn" },
  cancelled: { label: "Cancelled", tone: "neutral" },
};

export function HistoryTab({ filter, onFilter }: { filter: HistoryFilter; onFilter: (patch: Partial<HistoryFilter>) => void }) {
  const history = useEmailHistory(filter);
  const emails = useAutomaticEmails();
  const environments = useEnvironments();
  const retry = useRetryEmail();
  const data = history.data;
  const filtered = filter.email !== "" || filter.environmentId !== "" || filter.result !== "";

  return (
    <Card>
      <CardHeader title="History" />
      <div className="flex flex-wrap gap-2 border-b border-border-base px-4 py-3">
        <Select ariaLabel="Automatic email" value={filter.email} onChange={(email) => onFilter({ email, page: 1 })} options={[{ value: "", label: "All emails" }, ...(emails.data?.items ?? []).map((e) => ({ value: e.id, label: e.name }))]} />
        <Select ariaLabel="Environment" value={filter.environmentId} onChange={(environmentId) => onFilter({ environmentId, page: 1 })} options={[{ value: "", label: "All environments" }, ...(environments.data?.environments ?? []).map((e) => ({ value: e.id, label: e.name }))]} />
        <Select ariaLabel="Result" value={filter.result} onChange={(result) => onFilter({ result, page: 1 })} options={[{ value: "", label: "All results" }, ...Object.entries(RESULTS).map(([value, r]) => ({ value, label: r.label }))]} />
      </div>
      {history.error ? <ErrorBanner error={history.error} onRetry={() => void history.refetch()} /> : null}
      {!data ? (
        history.error ? null : <LoadingBlock />
      ) : data.items.length === 0 ? (
        <EmptyState title={filtered ? "Nothing matches these filters" : "Nothing sent yet"} hint={filtered ? undefined : "Every message appears here, also the skipped ones and why."} />
      ) : (
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th wide>Time</Th>
                <Th wide>Automatic email</Th>
                <Th>Environment</Th>
                <Th wide>Recipient</Th>
                <Th>Result</Th>
                <Th wide>Reason</Th>
                <Th />
              </tr>
            </thead>
            <tbody>
              {data.items.map((m) => (
                <Tr key={m.id}>
                  <Td>{formatDateTime(m.at)}</Td>
                  <Td stacked>
                    {m.emailName}
                    <div className="mt-0.5 text-[11px] text-text-faint">{m.templateName}</div>
                  </Td>
                  <Td>{m.environmentName}</Td>
                  <Td stacked>
                    {m.recipientName}
                    {m.address && m.address !== m.recipientName ? <div className="mt-0.5 text-[11px] text-text-faint">{m.address}</div> : null}
                  </Td>
                  <Td>
                    <Badge tone={RESULTS[m.result].tone}>{RESULTS[m.result].label}</Badge>
                  </Td>
                  <Td>
                    {m.result === "failed" ? `After ${m.attempts} ${m.attempts === 1 ? "try" : "tries"}: ` : ""}
                    {m.reason ?? <span className="text-text-faint">-</span>}
                    {m.result === "queued" && m.attempts > 0 && m.nextAttemptAt ? ` (next try ${formatDateTime(m.nextAttemptAt)})` : ""}
                  </Td>
                  <Td align="right">
                    {m.canRetry ? (
                      <Button size="sm" disabled={retry.isPending} onClick={() => retry.mutate(m.id)}>
                        {m.result === "unsure" ? "Send again" : "Retry"}
                      </Button>
                    ) : null}
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      )}
      {retry.error ? <div className="p-4"><ErrorBanner error={retry.error} /></div> : null}
      {data ? (
        <>
          <Pagination page={data.page} pageSize={data.pageSize} total={data.total} totalPages={Math.max(1, Math.ceil(data.total / data.pageSize))} onPageChange={(page) => onFilter({ page })} isFetching={history.isFetching} />
          <p className="px-4 pb-3 text-xs text-text-faint">Kept for {data.keptDays} days.</p>
        </>
      ) : null}
    </Card>
  );
}
