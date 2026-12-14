import { useEffect, useState } from "react";
import {
  SIGN_IN_LOG_DAYS,
  SIGN_IN_METHOD_LABELS,
  SIGN_IN_OUTCOME_LABELS,
  signInMethods,
  type SignInEvent,
  type SignInMethod,
} from "@sbom/shared";
import { FilterField } from "../../components/FilterBar.tsx";
import { ExportTableButton, exportDate, type ExportColumn } from "../../components/ExportTable.tsx";
import { Badge, Card, CardHeader, EmptyState, ErrorBanner, LoadingBlock, Pagination, Select, Table, TableWrap, Td, TextInput, Th, Tr } from "../../components/ui.tsx";
import { formatDate, formatRelative } from "../../lib/format.ts";
import { useDebounced } from "../../lib/useDebounced.ts";
import { useSignIns } from "../../lib/queries.ts";
import { readEnum, readNumber, readString, useUrlState } from "../../lib/useUrlState.ts";

const RESULTS = ["", "ok", "refused", "created"] as const;
const METHODS = ["", ...signInMethods] as const;

const spec = {
  defaults: { tab: "sign-ins", search: "", method: "" as (typeof METHODS)[number], result: "" as (typeof RESULTS)[number], page: 1 },
  parse: (p: URLSearchParams) => ({
    tab: "sign-ins",
    search: readString(p, "search"),
    method: readEnum(p, "method", METHODS, ""),
    result: readEnum(p, "result", RESULTS, ""),
    page: readNumber(p, "page", 1),
  }),
};

const COLUMNS: ExportColumn<SignInEvent>[] = [
  { header: "When", value: (e) => exportDate(e.at), width: 20 },
  { header: "User Name", value: (e) => e.login, width: 32 },
  { header: "How", value: (e) => SIGN_IN_METHOD_LABELS[e.method], width: 16 },
  { header: "Result", value: (e) => SIGN_IN_OUTCOME_LABELS[e.outcome], width: 32 },
  { header: "Account Created", value: (e) => (e.accountCreated ? "Yes" : ""), width: 10 },
  { header: "Squads Added", value: (e) => e.squadsAdded.join(", "), width: 40 },
  { header: "IP Address", value: (e) => e.ipAddress ?? "", width: 16 },
];

/** Admin > Users > Sign-ins: every attempt of the last 90 days, newest first. */
export function SignInsTab() {
  const { state, setState } = useUrlState(spec);
  const [typed, setTyped] = useState(state.search);
  const search = useDebounced(typed, 300);
  useEffect(() => {
    if (search !== state.search) setState({ search });
  }, [search, state.search, setState]);
  useEffect(() => setTyped(state.search), [state.search]);

  const query = {
    search: state.search || undefined,
    method: state.method || undefined,
    result: state.result || undefined,
    page: state.page,
    pageSize: 50,
  };
  const signIns = useSignIns(query);
  const data = signIns.data;

  return (
    <Card>
      <CardHeader
        title="Sign-ins"
        subtitle={`Every sign-in of the last ${SIGN_IN_LOG_DAYS} days, newest first. On a refusal the user name is what was typed. Passwords are never kept.`}
        actions={data && data.items.length > 0 ? <ExportTableButton title="Sign-ins" filename="sign-ins" columns={COLUMNS} rows={data.items} /> : null}
      />
      <div className="flex flex-wrap items-end gap-2 border-b border-border-base p-3">
        <FilterField label="User name" className="min-w-[220px] flex-[2]">
          <TextInput value={typed} onChange={setTyped} placeholder="name@corp.example" ariaLabel="User name" />
        </FilterField>
        <FilterField label="How">
          <Select
            value={state.method}
            onChange={(method) => setState({ method })}
            options={[{ value: "", label: "Any" }, ...signInMethods.map((m: SignInMethod) => ({ value: m, label: SIGN_IN_METHOD_LABELS[m] }))]}
            ariaLabel="How"
          />
        </FilterField>
        <FilterField label="Result">
          <Select
            value={state.result}
            onChange={(result) => setState({ result })}
            options={[
              { value: "", label: "Any" },
              { value: "ok", label: "Signed in" },
              { value: "refused", label: "Refused" },
              { value: "created", label: "Account created" },
            ]}
            ariaLabel="Result"
          />
        </FilterField>
      </div>
      {signIns.isLoading ? <LoadingBlock /> : null}
      {signIns.error ? <ErrorBanner error={signIns.error} onRetry={() => void signIns.refetch()} /> : null}
      {data && data.items.length === 0 ? (
        <EmptyState
          title={query.search || query.method || query.result ? "No sign-ins match these filters" : "No sign-ins yet"}
          hint={query.search || query.method || query.result ? undefined : "Each sign-in is listed here from now on."}
        />
      ) : null}
      {data && data.items.length > 0 ? (
        <>
          <TableWrap>
            <Table>
              <thead>
                <tr>
                  <Th>When</Th>
                  <Th>User Name</Th>
                  <Th>How</Th>
                  <Th>Result</Th>
                  <Th>Squads Added</Th>
                  <Th>IP Address</Th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((e) => (
                  <Tr key={e.id}>
                    <Td>
                      <span title={formatDate(e.at)}>{formatRelative(e.at)}</span>
                    </Td>
                    <Td>
                      <span className="font-medium text-text-base">{e.login}</span>
                      {e.userId === null && e.outcome !== "ok" ? <span className="ml-2 text-xs text-text-muted">no account</span> : null}
                    </Td>
                    <Td>{SIGN_IN_METHOD_LABELS[e.method]}</Td>
                    <Td>
                      <Badge tone={e.outcome === "ok" ? "ok" : e.outcome === "no_account" ? "warn" : "danger"}>{SIGN_IN_OUTCOME_LABELS[e.outcome]}</Badge>
                      {e.accountCreated ? (
                        <span className="ml-1">
                          <Badge tone="info">Account created</Badge>
                        </span>
                      ) : null}
                    </Td>
                    <Td>{e.squadsAdded.length > 0 ? e.squadsAdded.join(", ") : <span className="text-text-faint">-</span>}</Td>
                    <Td>
                      <span className="nums text-text-muted">{e.ipAddress ?? "-"}</span>
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
          <Pagination
            page={data.page}
            pageSize={data.pageSize}
            total={data.total}
            totalPages={data.totalPages}
            onPageChange={(page) => setState({ page })}
            isFetching={signIns.isFetching}
          />
        </>
      ) : null}
    </Card>
  );
}
