import { AdvisoryId } from "../../components/AdvisoryId.tsx";
import { shownId } from "@sbom/shared";
import { ExportTableButton, exportDate } from "../../components/ExportTable.tsx";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import type {
  SuppressionSummary,
  VexJustification,
  VexStatus,
  VulnDbUpdateAttempt,
  SeverityDisplay,
  VulnScanStatus,
  VulnScanner,
  XrayCoverage,
  XrayFreshness,
  XrayDiagnosis,
  XrayProgress,
} from "@sbom/shared";
import {
  DEFAULT_SEVERITY_DISPLAY,
  vulnScanners,
  VULN_SCANNER_LABELS,
  XRAY_PARALLEL_LIMITS,
  XRAY_ROUND_LIMITS,
  requiresJustification,
  xrayUrlIsPlaintext,
  vexJustifications,
  vexStatuses,
  VEX_JUSTIFICATION_LABELS,
  VEX_STATUS_HINTS,
  VEX_STATUS_LABELS,
} from "@sbom/shared";
import {
  useImportVulnDb,
  useRunVulnSweep,
  useUpdateVulnDb,
  useUpdateVulnSettings,
  useUpdateSeverityDisplay,
  useDeleteSuppression,
  useClassifySuppression,
  useSetFixSources,
  useSetVulnProvider,
  useSetXrayConnection,
  useSetXrayParallel,
  useSetXrayRound,
  useTestXrayConnection,
} from "../../lib/mutations.ts";
import {
  useFixSources,
  useVulnAdminStatus,
  useVulnHistory,
  useVulnProvider,
  useVulnStatus,
  useVulnSuppressions,
} from "../../lib/queries.ts";
import { formatDateTime, formatNumber, formatRelative } from "../../lib/format.ts";
import { CveRecordsPart } from "./CveRecordsPart.tsx";
import { PackageVersionsPart } from "./PackageVersionsPart.tsx";
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Checkbox,
  EmptyState,
  ErrorBanner,
  Field,
  FormError,
  FormRow,
  LoadingBlock,
  Modal,
  TextInput,
  Mono,
  Select,
  Table,
  TableWrap,
  Td,
  Th,
  Tr,
} from "../../components/ui.tsx";
import { SeverityBadge, SEVERITY_ORDER } from "../../components/Severity.tsx";
import { useClientSort } from "../../lib/useSort.ts";
import { VulnIntervalCard } from "./AdminSettingsPages.tsx";
import { Switch } from "./automatic-emails/parts.tsx";
import { useRepositoryPackagesStatus } from "../../lib/repository-packages.ts";

/**
 * Admin control panel for vulnerability scanning.
 *
 * Answers four questions, in the order an administrator asks them: is scanning on, does
 * the scanner work, how old is the data, and what happened the last time it tried to
 * update. Each is reported separately because they fail independently - a working binary
 * with no database and a current database with no binary need different fixes, and one
 * "healthy" light would hide which.
 *
 * There is deliberately no field for the grype binary path. That would let an admin
 * session choose which executable the server runs, which is a remote-code-execution
 * primitive; it stays in the environment where changing it needs deployment access. What
 * the panel shows instead is where the binary was looked for and what was found there.
 */
export function AdminVulnerabilitiesPage() {
  const { data: status, isLoading, error, refetch } = useVulnAdminStatus();

  if (isLoading) return <LoadingBlock label="Loading scanner status" />;
  if (error) return <ErrorBanner error={error} onRetry={() => void refetch()} />;
  if (!status) return null;

  return (
    <div className="space-y-4">
      <ProviderCard status={status} />
      <FixSourcesCard />
      <EnableCard status={status} />
      <DatabaseCard status={status} />
      <div id="update-interval" className="scroll-mt-20">
        <VulnIntervalCard />
      </div>
      <CoverageCard status={status} />
      <HistoryCard />
    </div>
  );
}

/** Fixes the scanners leave out. Each source is a switch of its own, off until somebody wants it. */
function FixSourcesCard() {
  const query = useFixSources();
  const save = useSetFixSources();
  const s = query.data;
  if (query.error) return <Card><ErrorBanner error={query.error} onRetry={() => void query.refetch()} /></Card>;
  if (!s) return <Card><LoadingBlock /></Card>;
  const { done, total } = s.packages;
  return (
    <Card>
      <CardHeader title="Fixes From Other Sources" subtitle="A scanner names a fix only when the advisory gives one to exactly this package. These sources can know more." />
      <div className="space-y-2 p-4">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0 space-y-1.5">
            <p className="text-sm font-medium text-text-base">Use fixes named for other packages of the same advisory</p>
            <p className="text-xs text-text-muted">
              Some findings then move from Waiting to Needs a decision, as "Possible fix" or "Fixed in another package". A possible fix is never recommended as an upgrade.
              Switching this off brings the earlier answers back at once. Nothing is sent anywhere: the advisories come with the OSV database.
            </p>
          </div>
          <Switch on={s.otherPackages} onChange={(otherPackages) => save.mutate({ otherPackages })} disabled={save.isPending} label="Use fixes named for other packages of the same advisory" />
        </div>
        {!s.osvOn ? (
          <p className="text-xs text-warn">OSV is switched off above. Its advisories are needed for this, so it has no effect now.</p>
        ) : (
          <p className="text-xs text-text-muted" role="status">
            {total === 0
              ? "No application packages yet."
              : done < total
                ? `The advisories are read for ${formatNumber(done)} of ${formatNumber(total)} application packages. The others keep the earlier answer until OSV has checked them again.`
                : `The advisories are read for all ${formatNumber(total)} application packages.`}
            {s.working ? " The stored findings are being updated." : ""}
          </p>
        )}
        <FormError error={save.error} />
      </div>
      <CveRecordsPart status={s} />
      <PackageVersionsPart status={s} />
    </Card>
  );
}

/** Admin, Security, Accepted Risks: findings assessed and excluded from every count. */
export function AdminAcceptedRisksPage() {
  return (
    <div className="space-y-4">
      <SuppressionsCard />
    </div>
  );
}


// ---------------------------------------------------------------------------
// Which vulnerability database
// ---------------------------------------------------------------------------

/**
 * Choosing between the local Grype database and the organization's own JFrog Xray.
 *
 * First on the page, above the switch that enables scanning at all, because it decides what
 * every card below it is describing: the database card is about a local file under Grype and
 * about somebody else's server under Xray.
 *
 * ## The coverage result is the point of the test button
 *
 * Xray answers an ecosystem it holds no data for exactly the way it answers a package it
 * checked and found safe - with nothing. So the test submits a known-vulnerable package in
 * each ecosystem and reports which came back. Without that, a base-image figure of zero
 * would be unreadable: it could mean a clean image or an unasked question, and on a typical
 * container image two thirds of the packages are operating-system ones.
 */
/** What each scanner is, in one line, for the row that switches it. */
const SCANNER_DESCRIPTIONS: Record<VulnScanner, string> = {
  grype: "Anchore's database: GitHub advisories, NVD and every major Linux distribution's security feed.",
  trivy: "Aqua Security's database: the same upstream feeds assembled independently, with vendor fix data for many more releases.",
  osv: "OSV.dev, Google's open vulnerability database, matched locally from downloaded copies.",
  xray: "Your organization's JFrog Xray, queried over the network. Off unless you switch it on.",
};

function ProviderCard({ status }: { status: VulnScanStatus }) {
  const query = useVulnProvider();
  const setProvider = useSetVulnProvider();
  const saveConnection = useSetXrayConnection();
  const test = useTestXrayConnection();
  const saveParallel = useSetXrayParallel();
  const [parallel, setParallel] = useState("");
  const saveRound = useSetXrayRound();
  const [round, setRound] = useState("");

  const [baseUrl, setBaseUrl] = useState("");
  const [username, setUsername] = useState("");
  const [token, setToken] = useState("");
  const [allowSelfSigned, setAllowSelfSigned] = useState(false);
  const [seeded, setSeeded] = useState(false);

  const settings = query.data;

  // Seeded once from the server, then left alone so typing is not overwritten by a refetch.
  useEffect(() => {
    if (settings && !seeded) {
      setBaseUrl(settings.xray.connection?.baseUrl ?? "");
      setUsername(settings.xray.connection?.username ?? "");
      setAllowSelfSigned(settings.xray.connection?.allowSelfSignedCertificate ?? false);
      setParallel(String(settings.xrayParallelRequests));
      setRound(String(settings.xrayRoundHours));
      setSeeded(true);
    }
  }, [settings, seeded]);

  if (query.isLoading) {
    return (
      <Card>
        <LoadingBlock />
      </Card>
    );
  }
  if (query.error || !settings) {
    return (
      <Card>
        <ErrorBanner error={query.error} onRetry={() => void query.refetch()} />
      </Card>
    );
  }

  const scanners = settings.scanners;
  const connection = settings.xray.connection;
  const coverage = settings.xray.coverage;
  /* A saved token may be kept; a connection that has never had one must be given one. */
  const canSave =
    baseUrl.trim() !== "" &&
    username.trim() !== "" &&
    (token.trim() !== "" || connection?.tokenConfigured === true);

  const connectionInput = {
    baseUrl: baseUrl.trim(),
    username: username.trim(),
    ...(token.trim() === "" ? {} : { token: token.trim() }),
    allowSelfSignedCertificate: allowSelfSigned,
  };

  return (
    <Card>
      <CardHeader
        title="Scanners"
        subtitle="Every package is matched against each switched-on scanner and their findings are merged: the same flaw reported by several is one finding, at the highest severity any of them gave, with every fix any of them knows. Each finding shows which scanners reported it."
      />
      <div className="space-y-4 p-4">
        <div className="overflow-hidden rounded-md border border-border-base">
          <ul className="divide-y divide-border-base">
            {vulnScanners.map((name) => {
              const state = status.scanners.find((s) => s.name === name);
              const on = scanners[name];
              const onlyOneLeft = on && vulnScanners.filter((n) => scanners[n]).length === 1;
              const xrayLocked = name === "xray" && !on && !connection?.tokenConfigured;
              return (
                <li key={name} className="flex flex-wrap items-start gap-x-4 gap-y-2 px-3 py-3">
                  <div className="min-w-[220px] flex-1">
                    <Checkbox
                      checked={on}
                      onChange={(next) => setProvider.mutate({ ...scanners, [name]: next })}
                      /*
                        The last one cannot be switched off - there would be nothing to match
                        against - and Xray cannot be switched on before a connection exists;
                        the server refuses both, and a box that fails is worse than one that
                        says why it is unavailable.
                      */
                      disabled={setProvider.isPending || onlyOneLeft || xrayLocked}
                      label={VULN_SCANNER_LABELS[name]}
                    />
                    <p className="mt-0.5 pl-5 text-[11px] text-text-faint">{SCANNER_DESCRIPTIONS[name]}</p>
                    {xrayLocked ? (
                      <p className="mt-0.5 pl-5 text-[11px] text-text-muted">Save and test a connection below first.</p>
                    ) : null}
                  </div>
                  <div className="min-w-[260px] flex-[2] text-xs">
                    {!on ? (
                      <span className="text-text-faint">Switched off</span>
                    ) : !state ? (
                      <span className="text-text-faint">Checking…</span>
                    ) : state.problem ? (
                      <span className="text-warn">{state.problem}</span>
                    ) : (
                      <span className="text-ok">Ready</span>
                    )}
                    {state && on ? (
                      <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-[11px] text-text-muted">
                        <dt className="text-text-faint">Version</dt>
                        <dd>{state.version ?? " - "}</dd>
                        <dt className="text-text-faint">{name === "xray" ? "Progress" : "Database"}</dt>
                        <dd>
                          {name === "xray" ? (
                            status.xray ? <XrayPace xray={status.xray} /> : "Starting…"
                          ) : state.database.builtAt ? (
                            <span title={formatDateTime(state.database.builtAt)}>
                              {name === "osv" ? "updated " : "built "}
                              {formatRelative(state.database.builtAt)}
                            </span>
                          ) : (
                            "not downloaded yet"
                          )}
                        </dd>
                        {state.updateSource ? (
                          <>
                            <dt className="text-text-faint">{name === "xray" ? "Server" : "Downloads from"}</dt>
                            <dd>
                              <Mono>{state.updateSource}</Mono>
                            </dd>
                          </>
                        ) : null}
                        {state.timing ? (
                          <>
                            <dt className="text-text-faint">Speed</dt>
                            <dd title={`Last batch ${formatDateTime(state.timing.at)}; ${formatNumber(state.timing.batches)} batches since the service started.`}>
                              {/* A handful of packages is mostly start-up time: no rate from those. */}
                              {state.timing.lastBatchPackages >= 100
                                ? `${state.timing.secondsPer1000} s per 1,000 packages (last batch: ${formatNumber(state.timing.lastBatchPackages)} in ${state.timing.lastBatchSeconds} s)`
                                : `Last batch: ${formatNumber(state.timing.lastBatchPackages)} ${state.timing.lastBatchPackages === 1 ? "package" : "packages"} in ${state.timing.lastBatchSeconds} s`}
                            </dd>
                          </>
                        ) : null}
                      </dl>
                    ) : null}
                  </div>
                </li>
              );
            })}
          </ul>
        </div>

        <RepositoryPackagesProgress />

        <FormError error={setProvider.error} />

        {/*
          Said once, where the choice is made. Switching is safe and reversible, and an
          administrator who does not know that will not try it.
        */}
        <p className="text-xs text-text-muted">
          New uploads are always checked first, with the databases already installed. After a
          database update, or a change here, every package is checked again in the background and
          shows its previous results until then. A scanner that cannot run yet - its database not
          downloaded, its address not yet allowed through the firewall - is left out until it can.
          Xray works at its own pace, and the others never wait for it. Each scanner downloads its own database through the proxy configured for this
          service, and a certificate in the CA directory is trusted by all of them.
        </p>

        <div className="space-y-3 border-t border-border-base pt-4">
          <h3 className="text-xs font-medium text-text-muted">JFrog Xray connection</h3>

          {!settings.secretsKeyConfigured ? (
            <div className="rounded-md border border-warn/40 bg-warn-subtle p-2.5 text-[11px] text-warn">
              <code>SECRETS_KEY</code> is not set on this deployment, so an API token cannot be
              stored. Add it to the environment and restart before saving a connection.
            </div>
          ) : null}

          <div className="grid gap-3 sm:grid-cols-2">
            <FormRow label="Xray URL" htmlFor="xray-url" hint="The Artifactory or Xray base URL.">
              <TextInput
                id="xray-url"
                value={baseUrl}
                onChange={setBaseUrl}
                placeholder="https://artifactory.example.org"
              />
            </FormRow>
            <FormRow label="User name" htmlFor="xray-user">
              <TextInput id="xray-user" value={username} onChange={setUsername} placeholder="svc-sbom" />
            </FormRow>
            <FormRow
              label="API token"
              htmlFor="xray-token"
              /*
                The token *type* is named because getting it wrong produces a message that
                blames the credential rather than the way it was sent. An enterprise reference
                token is not a JWT, so a client that presents it as a bearer token is told the
                token is invalid - which reads as "wrong token", not "wrong scheme". This
                platform always sends it as a password, so either kind works, and saying so is
                what stops someone going to look for a different token they do not need.
              */
              hint={
                connection?.tokenConfigured
                  ? "A token is stored. Leave blank to keep it."
                  : "An access token or a reference token - either works. Stored encrypted, and never shown again."
              }
            >
              <TextInput
                id="xray-token"
                type="password"
                value={token}
                onChange={setToken}
                placeholder={connection?.tokenConfigured ? "••••••••" : "Paste the token"}
                autoComplete="off"
              />
            </FormRow>
            <div className="flex items-end pb-1">
              <Checkbox
                checked={allowSelfSigned}
                onChange={setAllowSelfSigned}
                label="Accept a private certificate authority"
              />
            </div>
          </div>

          {xrayUrlIsPlaintext(baseUrl) ? (
            /*
              Stated, not enforced. Refusing http here is what previously made this feature
              unusable against an Artifactory published on port 80 - which is a common way to
              run it inside a corporate network, and the exact server this was built for. The
              administrator can see their own network; this validator cannot.
            */
            <p className="text-[11px] text-warn">
              This is a plain <code>http</code> address, so the user name and API token are sent
              over the network unencrypted on every request. Fine on a trusted internal network;
              use <code>https</code> if your Xray offers it.
            </p>
          ) : null}

          {allowSelfSigned ? (
            /* What the checkbox gives up, said plainly. Silently disabling verification
               would be worse than not offering it. */
            <p className="text-[11px] text-warn">
              The certificate will not be verified. Better: put your organization's root CA in
              the installation's <code>ca</code> folder and leave this off, so the certificate is
              still checked.
            </p>
          ) : null}

          <div className="flex flex-wrap items-center gap-3">
            <Button
              variant="primary"
              size="sm"
              disabled={!canSave || saveConnection.isPending || !settings.secretsKeyConfigured}
              onClick={() => saveConnection.mutate(connectionInput)}
            >
              {saveConnection.isPending ? "Saving…" : "Save connection"}
            </Button>
            <Button
              size="sm"
              disabled={test.isPending || baseUrl.trim() === "" || username.trim() === ""}
              onClick={() => test.mutate(connectionInput)}
              title="Connects, then asks about a known-vulnerable package in each ecosystem."
            >
              {test.isPending ? "Testing…" : "Test connection"}
            </Button>
          </div>

          <FormError error={saveConnection.error ?? test.error} />
          <XrayTestResult diagnosis={test.data ?? null} />
          {!test.data && coverage ? <CoverageSummary coverage={coverage} /> : null}

          {connection ? (
            <div className="flex flex-wrap items-end gap-3 pt-1">
              <FormRow
                label="Requests at the same time"
                htmlFor="xray-parallel"
                hint={`${XRAY_PARALLEL_LIMITS.min} to ${XRAY_PARALLEL_LIMITS.max}. Xray is often shared with build pipelines, so start low; ${XRAY_PARALLEL_LIMITS.default} is the default.`}
              >
                <TextInput id="xray-parallel" value={parallel} onChange={setParallel} />
              </FormRow>
              <Button
                size="sm"
                disabled={
                  saveParallel.isPending ||
                  !/^\d+$/.test(parallel.trim()) ||
                  Number(parallel) < XRAY_PARALLEL_LIMITS.min ||
                  Number(parallel) > XRAY_PARALLEL_LIMITS.max ||
                  Number(parallel) === settings.xrayParallelRequests
                }
                onClick={() => saveParallel.mutate(Number(parallel))}
              >
                {saveParallel.isPending ? "Saving…" : "Save"}
              </Button>
              <FormError error={saveParallel.error} />
            </div>
          ) : null}
          {connection ? (
            <div className="flex flex-wrap items-end gap-3">
              <FormRow
                label="Check every package once in (hours)"
                htmlFor="xray-round"
                hint={`${XRAY_ROUND_LIMITS.min} to ${XRAY_ROUND_LIMITS.max}; ${XRAY_ROUND_LIMITS.default} is the default. Requests of a few hundred packages are spread evenly over this time. New packages are sent at once.`}
              >
                <TextInput id="xray-round" value={round} onChange={setRound} />
              </FormRow>
              <Button
                size="sm"
                disabled={
                  saveRound.isPending ||
                  !/^\d+$/.test(round.trim()) ||
                  Number(round) < XRAY_ROUND_LIMITS.min ||
                  Number(round) > XRAY_ROUND_LIMITS.max ||
                  Number(round) === settings.xrayRoundHours
                }
                onClick={() => saveRound.mutate(Number(round))}
              >
                {saveRound.isPending ? "Saving…" : "Save"}
              </Button>
              <FormError error={saveRound.error} />
            </div>
          ) : null}
        </div>
      </div>
    </Card>
  );
}

/** Packages only repositories have, counted apart. Nothing while there are none. */
function RepositoryPackagesProgress() {
  const s = useRepositoryPackagesStatus().data;
  if (!s || s.onlyInRepositories === 0) return null;
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 rounded-md border border-border-base p-3 text-xs">
      <dt className="text-text-muted">Packages only in repositories</dt>
      <dd>
        {formatNumber(s.checked)} of {formatNumber(s.onlyInRepositories)} checked, after the packages of builds
      </dd>
      {s.askedXray !== null ? (
        <>
          <dt className="text-text-muted">The same, by Xray</dt>
          <dd>
            {formatNumber(s.askedXray)} of {formatNumber(s.onlyInRepositories)} asked
          </dd>
        </>
      ) : null}
    </dl>
  );
}

/** How far Xray is with its round, in one or two lines. */
function XrayPace({ xray }: { xray: XrayProgress }) {
  const late = xray.oldestCheckedAt !== null && Date.now() - new Date(xray.oldestCheckedAt).getTime() > xray.roundHours * 3_600_000 * 1.1;
  return (
    <>
      <span>
        {formatNumber(xray.checkedInRound)} of {formatNumber(xray.packages)} packages checked in the last{" "}
        {xray.roundHours} hours
      </span>
      {xray.neverAsked > 0 ? (
        <span className="block">{formatNumber(xray.neverAsked)} new packages waiting for their first check</span>
      ) : null}
      {late ? (
        <span className="block text-warn" title={formatDateTime(xray.oldestCheckedAt!)}>
          Behind: the oldest check is from {formatRelative(xray.oldestCheckedAt!)}. Older results stay in use.
        </span>
      ) : null}
      {xray.unsupported > 0 ? (
        <span className="block text-text-faint">{formatNumber(xray.unsupported)} more are of a kind Xray cannot check</span>
      ) : null}
      <XrayFreshnessLine freshness={xray.freshness} />
      {xray.problem ? (
        <span className="block text-warn">
          The last request failed{xray.retryAt ? `; trying again ${formatRelative(xray.retryAt)}` : ""}: {xray.problem}
        </span>
      ) : null}
    </>
  );
}

/** Whether Xray knows the newest vulnerabilities the other scanners found here. */
function XrayFreshnessLine({ freshness }: { freshness: XrayFreshness | null }) {
  if (!freshness) return null;
  if (freshness.state === "unknown") {
    return (
      <span className="block text-text-faint">
        Too few recent vulnerabilities here yet to tell whether its data is up to date
      </span>
    );
  }
  if (freshness.state === "current") {
    return (
      <span className="block" title="One per package, reported by at least two of the other scanners.">
        Knows {freshness.known} of the {freshness.compared} newest vulnerabilities found here
      </span>
    );
  }
  const examples = freshness.missing.slice(0, 3).map((m) => `${m.vulnerabilityId} (${m.packageName})`);
  return (
    <span className="mt-1 block rounded-md border border-warn/40 bg-warn-subtle p-2 text-warn">
      <strong>Xray data may be outdated.</strong> It misses the {freshness.missing.length} newest vulnerabilities the other
      scanners found here, such as {examples.join(", ")}. "Nothing found" by Xray does not count for much until its
      database is updated on the Xray server.
    </span>
  );
}

/** The connection test's answer: what happened, what to change, and what came back. */
function XrayTestResult({ diagnosis }: { diagnosis: XrayDiagnosis | null }) {
  if (!diagnosis) return null;

  return (
    <div
      className={`space-y-2 rounded-md border p-3 text-xs ${
        diagnosis.ok
          ? "border-ok/40 bg-ok-subtle text-ok"
          : "border-danger/40 bg-danger-subtle text-danger"
      }`}
    >
      <p className="font-medium">{diagnosis.summary}</p>
      {diagnosis.hint ? <p className="opacity-90">{diagnosis.hint}</p> : null}
      {diagnosis.detail ? (
        <p className="font-mono text-[11px] break-all opacity-75">{diagnosis.detail}</p>
      ) : null}
      {diagnosis.coverage ? <CoverageSummary coverage={diagnosis.coverage} /> : null}
      {diagnosis.maliciousCheck ? (
        <p className={diagnosis.maliciousCheck.ok ? "text-ok" : "text-warn"}>
          {diagnosis.maliciousCheck.ok
            ? "Malicious-package check: the token can read issue records, and JFrog's example (XRAY-189057) comes back flagged."
            : `Malicious-package check will not work: ${diagnosis.maliciousCheck.detail ?? "issue records could not be read."}`}
        </p>
      ) : null}
    </div>
  );
}

/**
 * Which ecosystems this Xray answered for.
 *
 * Rendered as two lists rather than a percentage, because the useful question is never "how
 * much is covered" but "is the thing I care about covered" - and for a container estate the
 * thing that matters is whether `deb`, `rpm` or `apk` is in the second list.
 */
function CoverageSummary({ coverage }: { coverage: XrayCoverage }) {
  const osUncovered = coverage.uncovered.filter((eco) => ["deb", "rpm", "apk"].includes(eco));

  return (
    <div className="space-y-1.5 text-[11px]">
      <p className="text-text-muted">
        Coverage measured {formatRelative(coverage.checkedAt)} by asking about a known
        vulnerable package in each ecosystem.
      </p>
      <div className="flex flex-wrap gap-1">
        {coverage.covered.map((eco) => (
          <span key={eco} className="rounded bg-ok-subtle px-1.5 py-0.5 text-ok">
            {eco}
          </span>
        ))}
        {coverage.uncovered.map((eco) => (
          <span key={eco} className="rounded bg-warn-subtle px-1.5 py-0.5 text-warn">
            {eco} - no data
          </span>
        ))}
      </div>
      {coverage.recent ? (
        <p className={coverage.recent.found ? "text-ok" : "text-warn"}>
          {coverage.recent.found
            ? `Recent data: it knows ${coverage.recent.vulnerabilityId} in ${coverage.recent.label}.`
            : `Xray data may be outdated: it does not know ${coverage.recent.vulnerabilityId} in ${coverage.recent.label}. Ask whoever runs Xray to check its database updates.`}
        </p>
      ) : null}
      {osUncovered.length > 0 ? (
        <p className="text-warn">
          Operating-system packages ({osUncovered.join(", ")}) are not covered, and on a
          container image those are most of the packages. Runtime-image findings will read as not
          assessed rather than as zero.
        </p>
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Enable / interval
// ---------------------------------------------------------------------------

function EnableCard({ status }: { status: VulnScanStatus }) {
  const update = useUpdateVulnSettings();

  return (
    <Card>
      <CardHeader
        title="Vulnerability Scanning"
        subtitle="When off, this platform is a dependency inventory and nothing is matched against a vulnerability database."
      />
      <div className="space-y-4 p-4">
        <Checkbox
          checked={status.enabled}
          onChange={(enabled) => update.mutate({ enabled })}
          label={status.enabled ? "Enabled - packages are matched against the databases" : "Enable vulnerability scanning"}
        />

        {status.enabled ? (
          <p className="text-xs text-text-muted">
            Newly ingested SBOMs are matched within seconds of arriving. Ingestion never waits for
            it - a build's <Mono>curl -f</Mono> returns as soon as the SBOM is stored.
          </p>
        ) : (
          <p className="text-xs text-text-muted">
            Switching this on matches everything already in the estate, which takes a couple of
            minutes for a few tens of thousands of packages. Without that backfill the feature would
            appear to do nothing until the next build arrived.
          </p>
        )}

        {/*
          The interval is set under Configuration, but its current value belongs here: the
          question "when will this next look for a database" is asked while reading the
          database status below, not while editing a form on another page.
        */}
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-border-base pt-4 text-xs text-text-faint">
          <span>
            Checks for a new database every {status.updates.intervalHours}{" "}
            {status.updates.intervalHours === 1 ? "hour" : "hours"}.
          </span>
          {status.updates.nextCheckAt ? (
            <span>Next check {formatRelative(status.updates.nextCheckAt)}.</span>
          ) : (
            /* Honest about the schedule not running, rather than showing a time that will not happen. */
            <span>No scheduled checks while scanning is disabled.</span>
          )}
          <a href="#update-interval" className="text-accent hover:underline">
            Change interval
          </a>
        </div>

        <FormError error={update.error} />
      </div>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Severities shown in tables
// ---------------------------------------------------------------------------

const SEVERITY_DISPLAY_OPTIONS: Array<{ value: SeverityDisplay; label: string; hint: string }> = [
  {
    value: "critical-high",
    label: "Critical and High",
    hint: "The findings somebody has to act on. Tables stay narrow.",
  },
  {
    value: "all",
    label: "Critical, High, Medium and Low",
    hint: "Every rated finding. Tables gain two columns wherever severities are shown.",
  },
];

/**
 * Which severities every table shows as columns. One choice for everybody, so two people
 * looking at the same page see the same columns.
 */
export function SeverityDisplayCard() {
  const status = useVulnStatus();
  const update = useUpdateSeverityDisplay();
  const current = update.isPending ? update.variables : (status.data?.severities ?? DEFAULT_SEVERITY_DISPLAY);

  return (
    <Card>
      <CardHeader
        title="Severities Shown In Tables"
        subtitle="Applies to everybody. Tables show one column per severity; exports follow the same choice. Negligible and unrated findings are counted in totals but never get a column."
      />
      <div className="space-y-2 p-4" role="radiogroup" aria-label="Severities shown in tables">
        {SEVERITY_DISPLAY_OPTIONS.map((option) => (
          <label
            key={option.value}
            className={`flex cursor-pointer items-start gap-3 rounded-md border px-3 py-2 ${
              current === option.value ? "border-accent bg-accent-subtle" : "border-border-base hover:border-border-strong"
            }`}
          >
            <input
              type="radio"
              name="severity-display"
              className="mt-0.5"
              checked={current === option.value}
              disabled={update.isPending}
              onChange={() => update.mutate(option.value)}
            />
            <span>
              <span className="block text-sm font-medium text-text-base">{option.label}</span>
              <span className="block text-xs text-text-muted">{option.hint}</span>
            </span>
          </label>
        ))}
        <FormError error={update.error} />
      </div>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Scanner
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Database
// ---------------------------------------------------------------------------

/** Grype refuses to consider a database current past five days; surfaced as a warning. */
const STALE_AFTER_HOURS = 120;

function DatabaseCard({ status }: { status: VulnScanStatus }) {
  const { database, updates } = status;
  const runUpdate = useUpdateVulnDb();
  const runImport = useImportVulnDb();
  const fileInput = useRef<HTMLInputElement>(null);

  const stale = database.ageHours !== null && database.ageHours > STALE_AFTER_HOURS;
  const result = runUpdate.data ?? runImport.data;
  const busy = runUpdate.isPending || runImport.isPending || updates.inProgress;

  return (
    <Card>
      <CardHeader
        title="Vulnerability Databases"
        subtitle="Each scanner keeps its own database, downloaded at runtime rather than shipped in the image - together several gigabytes, each rebuilt daily, so a bundled copy would arrive stale. Update now refreshes every switched-on scanner's."
        actions={
          database.present ? (
            stale ? (
              <Badge tone="warn">{Math.round(database.ageHours! / 24)} days old</Badge>
            ) : (
              <Badge tone="ok">Current</Badge>
            )
          ) : (
            <Badge tone="warn">Not installed</Badge>
          )
        }
      />

      <dl className="grid grid-cols-2 gap-4 p-4 sm:grid-cols-4">
        {/* The figure the user asked for by name: when was it last updated. */}
        <Field label="Last updated">
          {database.builtAt ? (
            <span title={formatDateTime(database.builtAt)}>{formatRelative(database.builtAt)}</span>
          ) : (
            <span className="text-text-faint">never</span>
          )}
        </Field>
        <Field label="Built">{database.builtAt ? formatDateTime(database.builtAt) : " - "}</Field>
        <Field label="Scanners in use">{database.schemaVersion?.split("+").join(", ") ?? " - "}</Field>
        <Field label="Age">
          {database.ageHours === null
            ? " - "
            : database.ageHours < 48
              ? `${Math.round(database.ageHours)} hours`
              : `${Math.round(database.ageHours / 24)} days`}
        </Field>
        <div className="col-span-2 sm:col-span-4">
          <Field label="Update sources">
            <Mono>{updates.listingUrl}</Mono>
          </Field>
        </div>
        {database.error ? (
          <div className="col-span-2 sm:col-span-4">
            <Field label="Reported problem">
              <span className="text-warn">{database.error}</span>
            </Field>
          </div>
        ) : null}
      </dl>

      <div className="flex flex-wrap items-center gap-2 border-t border-border-base px-4 py-3">
        <Button
          variant="primary"
          size="sm"
          disabled={busy}
          onClick={() => runUpdate.mutate()}
          // A disabled button with no explanation is the most annoying state in any admin
          // panel. If another attempt holds the claim, say since when.
          title={
            updates.inProgress && updates.last
              ? `An update has been running since ${formatDateTime(updates.last.startedAt)}.`
              : undefined
          }
        >
          {runUpdate.isPending ? "Checking…" : updates.inProgress ? "Update running…" : "Update now"}
        </Button>
        <Button size="sm" disabled={busy} onClick={() => fileInput.current?.click()}>
          {runImport.isPending ? "Importing…" : "Import from file…"}
        </Button>
        <input
          ref={fileInput}
          type="file"
          accept=".tar.zst,.zst,.tar,.tar.gz,.tgz,application/octet-stream"
          className="hidden"
          onChange={(e) => {
            const file = e.target.files?.[0];
            if (file) runImport.mutate(file);
            e.target.value = "";
          }}
        />
        <p className="text-xs text-text-faint">
          Import is for machines with no internet access - download Grype's <Mono>.tar.zst</Mono>{" "}
          or Trivy's <Mono>db.tar.gz</Mono> elsewhere and upload it here. OSV databases can only be
          downloaded.
        </p>
      </div>

      {result ? <UpdateOutcome result={result} /> : null}
      <div className="px-4 pb-3">
        <FormError error={runUpdate.error ?? runImport.error} />
      </div>
    </Card>
  );
}

/**
 * The result of an update attempt.
 *
 * `unreachable` is rendered as information, not as an error, and that is the whole point:
 * a server with no route to the internet is in a normal state that needs a different
 * response from a genuine failure. The message carries the exact URL that could not be
 * reached, so nobody has to guess what to allow through a firewall.
 */
function UpdateOutcome({ result }: { result: { outcome: string; message: string } }) {
  const tone =
    result.outcome === "updated" || result.outcome === "imported"
      ? "border-ok bg-ok-subtle text-ok"
      : result.outcome === "already-current"
        ? "border-border-base bg-bg-subtle text-text-muted"
        : result.outcome === "unreachable"
          ? "border-warn bg-warn-subtle text-warn"
          : "border-danger bg-danger-subtle text-danger";

  const heading =
    result.outcome === "updated"
      ? "Database updated - every package will be checked again in the background"
      : result.outcome === "imported"
        ? "Database imported - every package will be checked again in the background"
        : result.outcome === "already-current"
          ? "Already up to date"
          : result.outcome === "unreachable"
            ? "No internet connection"
            : result.outcome === "busy"
              ? "An update is already running"
              : "Update failed";

  return (
    <div className={`mx-4 mb-3 rounded-md border px-3 py-2.5 text-xs ${tone}`} role="status">
      <p className="font-semibold">{heading}</p>
      <p className="mt-1 break-words">{result.message}</p>
      {result.outcome === "unreachable" ? (
        <p className="mt-1.5">
          Nothing else is affected: ingestion, search and the dashboards continue as normal, and the
          previously installed database is untouched. Use <strong>Import from file</strong> to update
          without network access.
        </p>
      ) : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Coverage
// ---------------------------------------------------------------------------

function CoverageCard({ status }: { status: VulnScanStatus }) {
  const sweep = useRunVulnSweep();
  const { coverage } = status;
  const total = coverage.scanned + coverage.pending;
  const recheck = coverage.pending - coverage.neverChecked;
  const pct = total === 0 ? 0 : Math.round((coverage.scanned / total) * 100);

  return (
    <Card>
      <CardHeader
        title="Match Coverage"
        subtitle="Packages checked against the databases installed now. After an update they are checked again in the background; new uploads always go first."
        actions={
          coverage.sweeping ? <Badge tone="info">Checking…</Badge> : <Badge tone="neutral">Idle</Badge>
        }
      />
      <div className="space-y-3 p-4">
        <div className="flex items-center gap-3">
          <span className="inline-flex h-2 flex-1 overflow-hidden rounded-full bg-neutral-subtle">
            <span className="bg-accent" style={{ width: `${pct}%` }} />
          </span>
          <span className="nums w-32 text-right text-xs text-text-muted">
            {formatNumber(coverage.scanned)} / {formatNumber(total)} ({pct}%)
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-4 text-xs text-text-muted">
          {coverage.neverChecked > 0 ? <span>{formatNumber(coverage.neverChecked)} new packages not checked yet</span> : null}
          {recheck > 0 ? (
            <span>
              {formatNumber(recheck)} still to re-check with the newer databases; they show their previous results until then
            </span>
          ) : null}
          {coverage.pending === 0 ? <span>Everything is up to date</span> : null}
          {coverage.lastSweepFinishedAt ? (
            <span title={formatDateTime(coverage.lastSweepFinishedAt)}>
              Last check finished {formatRelative(coverage.lastSweepFinishedAt)}
            </span>
          ) : null}
          <Button size="sm" disabled={sweep.isPending || coverage.sweeping} onClick={() => sweep.mutate()}>
            {sweep.isPending ? "Checking…" : "Check now"}
          </Button>
        </div>
        {sweep.data ? (
          <p className="text-xs text-text-muted">
            {sweep.data.message} ({formatNumber(sweep.data.componentsScanned)} matched,{" "}
            {formatNumber(sweep.data.remaining)} remaining)
          </p>
        ) : null}
        <FormError error={sweep.error} />
      </div>
    </Card>
  );
}

// ---------------------------------------------------------------------------
// History
// ---------------------------------------------------------------------------

/** Client-side: the endpoint returns the last 20 attempts in one response. */
const HISTORY_COLUMNS = {
  startedAt: "date",
  trigger: "text",
  outcome: "text",
  actor: "text",
} as const;

function HistoryCard() {
  const { data: attempts, isLoading } = useVulnHistory(20);

  const sort = useClientSort(
    attempts,
    HISTORY_COLUMNS,
    { sortBy: "startedAt" },
    (attempt, field) => {
      switch (field) {
        case "trigger":
          return attempt.trigger;
        case "outcome":
          return attempt.outcome;
        // Null for the scheduler, which is the system rather than a person.
        case "actor":
          return attempt.actorEmail;
        case "startedAt":
        default:
          return attempt.startedAt;
      }
    },
    (attempt) => attempt.id,
  );

  return (
    <Card>
      <CardHeader
        title="Update History"
        subtitle="Every attempt, including the ones that found no route to the internet - that is how an old database becomes explainable rather than mysterious."
        actions={
          <ExportTableButton
            title="Database update history"
            filename="vulnerability-db-history"
            rows={sort.rows}
            columns={[
              { header: "Started", value: (a) => exportDate(a.startedAt), width: 18 },
              { header: "Finished", value: (a) => exportDate(a.finishedAt), width: 18 },
              { header: "Trigger", value: (a) => a.trigger, width: 12 },
              { header: "Outcome", value: (a) => a.outcome ?? "running", width: 14 },
              { header: "Who", value: (a) => a.actorEmail, width: 24 },
              { header: "Database Built Before", value: (a) => exportDate(a.dbBuiltBefore), width: 20 },
              { header: "Database Built After", value: (a) => exportDate(a.dbBuiltAfter), width: 20 },
              { header: "Schema", value: (a) => a.schemaVersion, width: 10 },
              { header: "Message", value: (a) => a.message, width: 50 },
              { header: "Source", value: (a) => a.sourceUrl, width: 50 },
            ]}
          />
        }
      />
      {isLoading ? (
        <LoadingBlock label="Loading history" />
      ) : !attempts || attempts.length === 0 ? (
        <EmptyState title="No update has been attempted yet" />
      ) : (
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th onSort={() => sort.toggle("startedAt")} sorted={sort.stateOf("startedAt")} width="170px">
                  Started
                </Th>
                <Th onSort={() => sort.toggle("trigger")} sorted={sort.stateOf("trigger")} width="110px">
                  Trigger
                </Th>
                <Th onSort={() => sort.toggle("outcome")} sorted={sort.stateOf("outcome")} width="130px">
                  Outcome
                </Th>
                {/* Free-text detail, often a multi-line grype error. Not orderable usefully. */}
                <Th>Detail</Th>
                <Th onSort={() => sort.toggle("actor")} sorted={sort.stateOf("actor")} width="150px">
                  Actor
                </Th>
              </tr>
            </thead>
            <tbody>
              {sort.rows.map((attempt) => (
                <Tr key={attempt.id}>
                  <Td title={formatDateTime(attempt.startedAt)}>{formatDateTime(attempt.startedAt)}</Td>
                  <Td className="text-text-muted">{attempt.trigger}</Td>
                  <Td>
                    <OutcomeBadge attempt={attempt} />
                  </Td>
                  <Td className="text-text-muted" title={attempt.message ?? undefined}>
                    {attempt.message ?? " - "}
                  </Td>
                  <Td className="text-text-muted">{attempt.actorEmail ?? "scheduled"}</Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------------------
// Suppressions
// ---------------------------------------------------------------------------

/** Client-side: accepted risks are a short, deliberately curated list. */
const SUPPRESSION_COLUMNS = {
  vulnerability: "text",
  severity: "number",
  scope: "text",
  acceptedBy: "text",
  expiresAt: "date",
} as const;

function SuppressionsCard() {
  const { data: suppressions, isLoading } = useVulnSuppressions();
  const remove = useDeleteSuppression();
  const [classifying, setClassifying] = useState<SuppressionSummary | null>(null);

  /*
    Counted from the list already loaded rather than from a second request. These are a short,
    curated set by design, so the client has all of them; an endpoint returning a number the
    page could compute would be one more thing able to disagree with the table beside it.
  */
  const unclassified = (suppressions ?? []).filter((s) => s.vexStatus === null).length;

  const sort = useClientSort(
    suppressions,
    SUPPRESSION_COLUMNS,
    { sortBy: "severity" },
    (row, field) => {
      switch (field) {
        // Ranked, not alphabetical: `critical` must not sort below `low`.
        case "severity":
          return row.severity ? SEVERITY_ORDER.length - SEVERITY_ORDER.indexOf(row.severity) : 0;
        case "scope":
          /*
            Sorted so the broadest suppressions surface first in the natural direction.
            Estate-wide is the biggest decision on this screen and the one most worth
            reviewing, so it should not be scattered among per-project rows.
          */
          return `${row.projectName ?? ""} ${row.componentName ?? ""}`.trim();
        case "acceptedBy":
          return row.createdByEmail;
        case "expiresAt":
          return row.expiresAt;
        case "vulnerability":
        default:
          return shownId(row);
      }
    },
    (row) => row.id,
  );

  return (
    <Card>
      <CardHeader
        title="Accepted Risks"
        subtitle="Findings an administrator has assessed and excluded from every count. Excluded, never deleted - so the decision stays auditable."
        actions={
          <ExportTableButton
            title="Accepted risks"
            filename="accepted-risks"
            rows={sort.rows}
            columns={[
              { header: "Advisory", value: (s) => shownId(s), width: 22 },
              { header: "Severity", value: (s) => s.severity, width: 10 },
              { header: "Project", value: (s) => s.projectName ?? "Every project", width: 30 },
              {
                header: "Package",
                value: (s) => (s.componentName ? `${s.componentName} ${s.componentVersion ?? ""}`.trim() : "Every package"),
                width: 30,
              },
              { header: "Status", value: (s) => (s.vexStatus ? VEX_STATUS_LABELS[s.vexStatus] : null), width: 20 },
              { header: "Justification", value: (s) => (s.vexJustification ? VEX_JUSTIFICATION_LABELS[s.vexJustification] : null), width: 30 },
              { header: "Reason", value: (s) => s.reason, width: 50 },
              { header: "Accepted By", value: (s) => s.createdByEmail, width: 24 },
              { header: "Accepted", value: (s) => exportDate(s.createdAt), width: 18 },
              { header: "Expires", value: (s) => exportDate(s.expiresAt), width: 18 },
              { header: "Expired", value: (s) => (s.expired ? "yes" : "no"), width: 9 },
            ]}
          />
        }
      />
      {unclassified > 0 ? (
        <div
          role="note"
          className="mx-4 mb-3 rounded-lg border border-border bg-surface-sunken px-4 py-3 text-xs text-text-muted"
        >
          <strong className="font-semibold text-text">
            {formatNumber(unclassified)} accepted risk{unclassified === 1 ? "" : "s"} carry no
            published status.
          </strong>{" "}
          They are excluded from every count exactly as intended, and are left out of VEX
          exports rather than being guessed at. "The scanner was wrong" and "this is real and
          we accept it" are opposite claims, and only the person who made the decision can say
          which it was.
        </div>
      ) : null}
      {isLoading ? (
        <LoadingBlock label="Loading accepted risks" />
      ) : !suppressions || suppressions.length === 0 ? (
        <EmptyState
          title="Nothing has been accepted"
          hint="Accept a risk from a findings list when a vulnerability does not apply in context. Every count on the dashboards then excludes it."
        />
      ) : (
        <TableWrap>
          <Table>
            <thead>
              <tr>
                <Th onSort={() => sort.toggle("vulnerability")} sorted={sort.stateOf("vulnerability")} width="190px">
                  Advisory
                </Th>
                <Th onSort={() => sort.toggle("severity")} sorted={sort.stateOf("severity")} width="90px">
                  Severity
                </Th>
                <Th onSort={() => sort.toggle("scope")} sorted={sort.stateOf("scope")} width="200px">
                  Scope
                </Th>
                {/* Free text written by whoever accepted the risk. */}
                <Th>Reason</Th>
                {/*
                  What this suppression says to anybody outside the organization. Internally
                  all three read the same -- the finding is excluded either way -- so this
                  column exists to make the published claim visible to the people responsible
                  for it.
                */}
                <Th width="150px">Published As</Th>
                <Th onSort={() => sort.toggle("acceptedBy")} sorted={sort.stateOf("acceptedBy")} width="150px">
                  Accepted By
                </Th>
                <Th onSort={() => sort.toggle("expiresAt")} sorted={sort.stateOf("expiresAt")} width="120px">
                  Expires
                </Th>
                <Th width="80px" />
              </tr>
            </thead>
            <tbody>
              {sort.rows.map((s) => (
                <Tr key={s.id}>
                  <Td>
                    <AdvisoryId id={s.vulnerabilityId} aliases={s.aliases} />
                  </Td>
                  <Td>{s.severity ? <SeverityBadge severity={s.severity} /> : " - "}</Td>
                  <Td className="text-xs text-text-muted">
                    {/* Spelled out: an estate-wide suppression is a much bigger decision than a
                        per-package one, and the table has to make the difference obvious. */}
                    {s.componentName
                      ? `${s.componentName}${s.componentVersion ? ` ${s.componentVersion}` : ""}`
                      : s.projectName
                        ? s.projectName
                        : "Everywhere"}
                  </Td>
                  <Td className="" title={s.reason}>
                    {s.reason}
                  </Td>
                  <Td>
                    {s.vexStatus ? (
                      <span className="flex flex-col gap-0.5">
                        <Badge tone="neutral" title={VEX_STATUS_HINTS[s.vexStatus]}>
                          {VEX_STATUS_LABELS[s.vexStatus]}
                        </Badge>
                        {s.vexJustification ? (
                          <span className="text-[11px] leading-snug text-text-faint">
                            {VEX_JUSTIFICATION_LABELS[s.vexJustification]}
                          </span>
                        ) : null}
                      </span>
                    ) : (
                      /*
                        Not a badge and not a warning colour. This row is doing its job -- the
                        finding is excluded exactly as intended. All that is missing is a
                        machine-readable form of a decision somebody already made, so it reads
                        as an action available rather than as a fault.
                      */
                      <Button size="sm" variant="ghost" onClick={() => setClassifying(s)}>
                        Not classified
                      </Button>
                    )}
                  </Td>
                  <Td className="text-text-muted">{s.createdByEmail ?? " - "}</Td>
                  <Td className="text-text-muted">
                    {s.expiresAt ? (
                      s.expired ? (
                        <Badge tone="warn" title="Past its review date, so it no longer applies.">
                          expired
                        </Badge>
                      ) : (
                        formatDateTime(s.expiresAt)
                      )
                    ) : (
                      "never"
                    )}
                  </Td>
                  <Td>
                    <Button size="sm" variant="ghost" onClick={() => remove.mutate(s.id)}>
                      Remove
                    </Button>
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      )}
      <ClassifySuppressionModal suppression={classifying} onClose={() => setClassifying(null)} />
    </Card>
  );
}

/**
 * Saying what an existing suppression actually claims.
 *
 * The reason it was accepted is shown, uneditable, above the choice. Whoever is classifying
 * these is often not the person who wrote them, and the only evidence of what was meant is
 * that sentence -- so it has to be in front of them while they decide, rather than something
 * they have to remember from the row behind the dialog.
 */
function ClassifySuppressionModal({
  suppression,
  onClose,
}: {
  suppression: SuppressionSummary | null;
  onClose: () => void;
}) {
  const classify = useClassifySuppression();
  const [status, setStatus] = useState<VexStatus | "">("");
  const [justification, setJustification] = useState<VexJustification | "">("");

  if (!suppression) return null;
  const target = suppression;

  const needsJustification = status !== "" && requiresJustification(status);
  const complete = status !== "" && (!needsJustification || justification !== "");

  function submit() {
    if (status === "") return;
    classify.mutate(
      {
        id: target.id,
        body: {
          vexStatus: status,
          ...(requiresJustification(status) && justification !== ""
            ? { vexJustification: justification }
            : {}),
        },
      },
      {
        onSuccess: () => {
          setStatus("");
          setJustification("");
          onClose();
        },
      },
    );
  }

  return (
    <Modal
      open
      onClose={onClose}
      title={"Classify " + shownId(target)}
      footer={
        <>
          <Button onClick={onClose} disabled={classify.isPending}>
            Cancel
          </Button>
          <Button variant="primary" disabled={!complete || classify.isPending} onClick={submit}>
            {classify.isPending ? "Saving…" : "Save"}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="rounded border border-border bg-surface-sunken p-3">
          <p className="text-[11px] uppercase tracking-wide text-text-faint">Stated reason</p>
          <p className="mt-1 text-xs text-text-muted">{target.reason}</p>
          {target.createdByEmail ? (
            <p className="mt-2 text-[11px] text-text-faint">Accepted by {target.createdByEmail}</p>
          ) : null}
        </div>

        <p className="text-xs text-text-muted">
          This changes nothing about what is counted - the finding is already excluded. It
          decides what a VEX document tells other organizations about it.
        </p>

        <FormRow label="What does this claim?" htmlFor="classify-status">
          <Select
            id="classify-status"
            value={status}
            onChange={(v) => {
              setStatus(v as VexStatus | "");
              // Cleared on every change, so a justification chosen for "not affected" cannot
              // survive a switch to a status where it would describe the wrong thing.
              setJustification("");
            }}
            ariaLabel="VEX status"
            options={[
              { value: "", label: "Choose one…" },
              ...vexStatuses.map((v) => ({ value: v, label: VEX_STATUS_LABELS[v] })),
            ]}
          />
        </FormRow>

        {status !== "" ? (
          <p className="-mt-2 border-l-2 border-border-strong pl-3 text-xs text-text-muted">
            {VEX_STATUS_HINTS[status]}
          </p>
        ) : null}

        {needsJustification ? (
          <FormRow label="Why is it not affected?" htmlFor="classify-justification">
            <Select
              id="classify-justification"
              value={justification}
              onChange={(v) => setJustification(v as VexJustification | "")}
              ariaLabel="VEX justification"
              options={[
                { value: "", label: "Choose one…" },
                ...vexJustifications.map((j) => ({ value: j, label: VEX_JUSTIFICATION_LABELS[j] })),
              ]}
            />
          </FormRow>
        ) : null}

        <FormError error={classify.error} />
      </div>
    </Modal>
  );
}

function OutcomeBadge({ attempt }: { attempt: VulnDbUpdateAttempt }) {
  if (attempt.finishedAt === null) return <Badge tone="info">running</Badge>;
  switch (attempt.outcome) {
    case "updated":
    case "imported":
      return <Badge tone="ok">{attempt.outcome}</Badge>;
    case "already-current":
      return <Badge tone="neutral">up to date</Badge>;
    case "unreachable":
      // Warn, not danger: being air-gapped is a state, not a fault.
      return <Badge tone="warn">no connection</Badge>;
    default:
      return <Badge tone="danger">failed</Badge>;
  }
}

