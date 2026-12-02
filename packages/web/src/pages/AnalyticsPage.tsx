import { reportPeriodPresets } from "@sbom/shared";
import { readTeamFilterParams, TEAM_FILTER_URL_DEFAULTS } from "../components/TeamFilter.tsx";
import { FullTextTables, PageHeader } from "../components/ui.tsx";
import { readEnum, readNumber, readString, useUrlState } from "../lib/useUrlState.ts";
import { ManagementReportView, type ReportSettings } from "./ManagementReportView.tsx";

const reportUrlSpec = {
  defaults: { period: "last_month" as ReportSettings["period"], from: "", to: "", history: 4, ...TEAM_FILTER_URL_DEFAULTS },
  parse: (params: URLSearchParams) => ({
    period: readEnum(params, "period", reportPeriodPresets, "last_month") as ReportSettings["period"],
    from: readString(params, "from"),
    to: readString(params, "to"),
    history: Math.min(12, Math.max(2, readNumber(params, "history", 4))),
    ...readTeamFilterParams(params),
  }),
};

/**
 * Analytics: the management report. Where vulnerabilities stand at the end of a period, what
 * changed during it, and how it compares with the periods before. The squad / tribe / group
 * filter and the period live in the URL, so a link carries the same view.
 */
export function AnalyticsPage() {
  const { state, setState } = useUrlState(reportUrlSpec);
  const { period, from, to, history, ...filter } = state;
  return (
    <>
      <PageHeader
        title="Analytics"
        subtitle="Where vulnerabilities stand at the end of a period, what changed during it, and how it compares with the periods before."
      />
      {/* The report shows exactly what the printed report holds: tables wrap, nothing is cut or opens. */}
      <FullTextTables>
        <ManagementReportView
          settings={{ period, from, to, history }}
          onSettings={(patch) => setState(patch)}
          filter={filter}
          onFilter={(next) => setState(next)}
        />
      </FullTextTables>
    </>
  );
}
