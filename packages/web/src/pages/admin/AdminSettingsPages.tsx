import { useEffect, useState } from "react";
import { Link } from "react-router";
import {
  REPORT_RECIPIENT_LIMIT,
  REPORT_TEMPLATE_PLACEHOLDERS,
  STALE_THRESHOLD_MAX_DAYS,
  STALE_THRESHOLD_MIN_DAYS,
  SMTP_PRESETS,
  VULN_DB_INTERVAL_MAX_HOURS,
  VULN_DB_INTERVAL_MIN_HOURS,
  smtpEncryptions,
  smtpPairingWarning,
  type ReportSettings,
  type SmtpConnection,
  type SmtpDiagnosis,
  type SmtpEncryption,
} from "@sbom/shared";
import {
  useSbomBackfillStatus,
  usePlatformSettings,
  useReportSettings,
  useVulnAdminStatus,
} from "../../lib/queries.ts";
import {
  useBackfillSbom,
  useTestReportEmail,
  useUpdatePlatformSettings,
  useUpdateReportSettings,
  useUpdateVulnSettings,
  useVerifySmtp,
} from "../../lib/mutations.ts";
import { ApiError } from "../../lib/api.ts";
import { AttentionSettingsCard } from "./AttentionSettingsCard.tsx";
import { SeverityDisplayCard } from "./AdminVulnerabilitiesPage.tsx";
import { TargetDatesCard } from "./TargetDatesCard.tsx";
import {
  Button,
  Card,
  CardHeader,
  ErrorBanner,
  FormError,
  FormRow,
  LoadingBlock,
  Select,
  Textarea,
  TextInput,
} from "../../components/ui.tsx";
import { formatNumber } from "../../lib/format.ts";

/**
 * Settings pages of the admin menu, and the cards other admin pages borrow from here.
 *
 * What used to be one Configuration page is split by subject, so each setting sits where an
 * administrator looks for it: Fix Rules (target dates, needs attention, severities shown),
 * Email (the mail server), Maintenance (one-off repairs). The stale threshold sits on
 * Projects, the database interval on Vulnerability Scanning, and the report's recipients and
 * message on Monthly Report. Every card still saves on its own.
 */
export function AdminFixRulesPage() {
  return (
    <div className="space-y-4">
      <TargetDatesCard />
      <AttentionSettingsCard />
      <SeverityDisplayCard />
    </div>
  );
}

export function AdminEmailPage() {
  return (
    <div className="space-y-4">
      <ReportDeliveryCard part="email" />
    </div>
  );
}

export function AdminMaintenancePage() {
  const status = useSbomBackfillStatus();
  return (
    <div className="space-y-4">
      {status.data && status.data.pending === 0 ? (
        <Card>
          <CardHeader title="Package Provenance" subtitle="Every build already records where each package sits and what pulled it in." />
          <p className="p-4 text-sm text-text-muted">Nothing to repair.</p>
        </Card>
      ) : (
        <SbomBackfillCard />
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// estate
// ---------------------------------------------------------------------------

/**
 * Recovering derived columns from SBOMs ingested before the platform recorded them.
 *
 * Covers both component locations and component dependants: one re-parse of one stored blob
 * produces both, and they are reported separately below because they are absent for
 * unrelated reasons. An image scan yields locations for nearly every package and dependants
 * for almost none -- the dependency graph comes from a lockfile that is not in the image --
 * and one merged number would hide that entirely.
 *
 * The card renders nothing at all once the estate is fully backfilled. That restraint is
 * deliberate and matches the dashboard's malicious alert: a permanent panel reporting "0
 * scans pending" is one people stop reading, and this is a one-off migration rather than a
 * setting anybody needs to see again afterwards.
 *
 * A run is a batch, not a queue, and the button says so. An estate with tens of thousands of
 * scans needs several presses, and telling the operator how many are left after each one is
 * more honest than a progress bar over work whose duration depends on blob-store latency.
 */
export function SbomBackfillCard() {
  const status = useSbomBackfillStatus();
  const backfill = useBackfillSbom();

  // Undefined while loading, and 0 once there is nothing left to do. Neither is worth a card.
  if (!status.data || status.data.pending === 0) return null;

  return (
    <Card>
      <CardHeader
        title="Package Provenance"
        subtitle="Builds ingested before the platform recorded where each package sits and what pulled it in. Both can be recovered from the SBOMs already in storage."
        actions={
          <Button
            variant="primary"
            disabled={backfill.isPending || status.data.running}
            onClick={() => backfill.mutate(undefined)}
          >
            {backfill.isPending || status.data.running ? "Extracting…" : "Extract next batch"}
          </Button>
        }
      />
      <div className="space-y-3 p-4">
        <FormError error={backfill.error} />

        <p className="text-sm text-text-muted">
          <strong className="text-text-base">{formatNumber(status.data.pending)}</strong>{" "}
          {status.data.pending === 1 ? "build has" : "builds have"} not been processed. Until
          they are, their package lists say &ldquo;not extracted yet&rdquo; rather than showing
          where a package sits or what depends on it.
        </p>

        {backfill.data ? (
          <p className="text-xs text-text-muted">
            Last batch: {formatNumber(backfill.data.processed)} processed,{" "}
            {formatNumber(backfill.data.locationsUpdated)} packages located,{" "}
            {formatNumber(backfill.data.dependantsUpdated)} with dependants recorded,{" "}
            {formatNumber(backfill.data.remaining)} remaining.
            {backfill.data.unreadable > 0 ? (
              <>
                {" "}
                <span className="text-warn">
                  {formatNumber(backfill.data.unreadable)} could not be read - the raw SBOM is no
                  longer in storage, so those builds cannot be backfilled.
                </span>
              </>
            ) : null}
          </p>
        ) : null}

        <p className="text-xs text-text-faint">
          Runs in batches so the request returns rather than holding a connection open. Press
          again until nothing remains; each batch commits as it goes, so an interrupted run
          loses nothing.
        </p>
      </div>
    </Card>
  );
}

export function StaleThresholdCard() {
  const query = usePlatformSettings();
  const update = useUpdatePlatformSettings();
  const current = query.data?.settings.staleThresholdDays;

  const [days, setDays] = useState("");
  // Seeded from the server once it arrives, and re-seeded if it changes underneath -- but
  // not on every render, or typing would be overwritten by the in-flight query.
  useEffect(() => {
    if (current !== undefined) setDays(String(current));
  }, [current]);

  const parsed = Number(days);
  const valid =
    days.trim() !== "" &&
    Number.isInteger(parsed) &&
    parsed >= STALE_THRESHOLD_MIN_DAYS &&
    parsed <= STALE_THRESHOLD_MAX_DAYS;
  const changed = current !== undefined && parsed !== current;

  return (
    <Card>
      <CardHeader
        title="No Recent Build (Stale Projects)"
        subtitle="How long a project can go without a scan before it is reported as stale."
      />
      {query.isLoading ? (
        <LoadingBlock />
      ) : query.error ? (
        <ErrorBanner error={query.error} onRetry={() => void query.refetch()} />
      ) : (
        <div className="space-y-4 p-4">
          <div className="max-w-xs">
            <FormRow label="Days without a scan">
              <TextInput value={days} onChange={setDays} ariaLabel="Days without a scan" />
            </FormRow>
          </div>
          <p className="text-xs text-text-muted">
            {/*
              Named consequences rather than a bare range. The number decides what the
              overview, the projects list and the analytics report each call stale, and
              a reader deserves to know that before changing it.
            */}
            Between {STALE_THRESHOLD_MIN_DAYS} and {formatDays(STALE_THRESHOLD_MAX_DAYS)}. This
            is the right number for how often your teams actually build: weekly releases and
            quarterly releases disagree about it by an order of magnitude. Changing it takes
            effect immediately across the overview, the projects list and the analytics
            report - no scan has to run, and none of the underlying data changes.
          </p>
          {!valid && days.trim() !== "" ? (
            <p className="text-xs text-danger">
              Enter a whole number between {STALE_THRESHOLD_MIN_DAYS} and{" "}
              {STALE_THRESHOLD_MAX_DAYS}.
            </p>
          ) : null}
          <div className="flex items-center gap-3">
            <Button
              variant="primary"
              size="sm"
              disabled={!valid || !changed || update.isPending}
              onClick={() => update.mutate({ staleThresholdDays: parsed })}
            >
              {update.isPending ? "Saving…" : "Save threshold"}
            </Button>
            {current !== undefined ? (
              <span className="text-xs text-text-faint">Currently {formatDays(current)}.</span>
            ) : null}
          </div>
          {update.error ? <ErrorBanner error={update.error} /> : null}
        </div>
      )}
    </Card>
  );
}

/** "30 days", but "1 day" rather than "1 days". */
function formatDays(n: number): string {
  return `${n} ${n === 1 ? "day" : "days"}`;
}

// ---------------------------------------------------------------------------
// vulnerability database
// ---------------------------------------------------------------------------

export function VulnIntervalCard() {
  const query = useVulnAdminStatus();
  const update = useUpdateVulnSettings();
  const status = query.data;
  const current = status?.updates.intervalHours;

  const [hours, setHours] = useState("");
  useEffect(() => {
    if (current !== undefined) setHours(String(current));
  }, [current]);

  const parsed = Number(hours);
  const valid =
    Number.isFinite(parsed) &&
    parsed >= VULN_DB_INTERVAL_MIN_HOURS &&
    parsed <= VULN_DB_INTERVAL_MAX_HOURS;
  const changed = current !== undefined && parsed !== current;

  return (
    <Card>
      <CardHeader
        title="Vulnerability Database Updates"
        subtitle="How often to check Anchore for a newer database."
      />
      {query.isLoading ? (
        <LoadingBlock />
      ) : query.error ? (
        <ErrorBanner error={query.error} onRetry={() => void query.refetch()} />
      ) : (
        <div className="space-y-4 p-4">
          <div className="max-w-xs">
            <FormRow
              label="Check for updates every"
              htmlFor="vuln-interval"
              hint={`Hours. ${VULN_DB_INTERVAL_MIN_HOURS}-${VULN_DB_INTERVAL_MAX_HOURS} allowed.`}
            >
              <TextInput id="vuln-interval" value={hours} onChange={setHours} />
            </FormRow>
          </div>
          {/*
            Anchore rebuilds roughly daily, so a 3-hour check is a cheap listing request that
            usually finds nothing - worth saying, because "every 3 hours" otherwise sounds
            like eight 141 MB downloads a day.
          */}
          <p className="text-xs text-text-muted">
            A check fetches a small listing file first and only downloads when the published
            database is newer. Anchore rebuilds it about once a day, so most checks transfer
            nothing.
          </p>
          {!valid && hours.trim() !== "" ? (
            <p className="text-xs text-danger">
              Enter a number between {VULN_DB_INTERVAL_MIN_HOURS} and{" "}
              {VULN_DB_INTERVAL_MAX_HOURS}.
            </p>
          ) : null}
          <div className="flex flex-wrap items-center gap-3">
            <Button
              variant="primary"
              size="sm"
              disabled={!valid || !changed || update.isPending}
              onClick={() => update.mutate({ intervalHours: parsed })}
            >
              {update.isPending ? "Saving…" : "Save interval"}
            </Button>
            {/*
              The switch itself lives with the scanner status that justifies flipping it, so
              this states the current position rather than silently ignoring it: an interval
              that will never fire is worth knowing about while editing it.
            */}
            {status && !status.enabled ? (
              <span className="text-xs text-text-faint">Scanning is off, so no checks are scheduled.</span>
            ) : null}
          </div>
          {update.error ? <ErrorBanner error={update.error} /> : null}
        </div>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------------------
// monthly report delivery
// ---------------------------------------------------------------------------

const ENCRYPTION_LABELS: Record<SmtpEncryption, string> = {
  none: "Automatic (encrypt if offered)",
  starttls: "STARTTLS",
  tls: "TLS (implicit)",
};

const ENCRYPTION_HINTS: Record<SmtpEncryption, string> = {
  none: "Encrypted if the relay offers it, plain text if not. The relay's certificate is not checked.",
  starttls: "Always encrypted. The relay's certificate must be trusted and match its name.",
  tls: "Always encrypted. The relay's certificate must be trusted and match its name.",
};

/** Recipients are edited as one address per line, which is how people paste a list. */
function parseRecipients(text: string): string[] {
  return text
    .split(/[\n,;]+/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

/**
 * The monthly report's delivery settings, in two parts that save one settings object: `email`
 * is the mail server and its tests (Admin, Email), `report` is when it is sent, to whom and
 * what it says (Admin, Monthly Report). Each part sends the other's saved values unchanged.
 */
export function ReportDeliveryCard({ part }: { part: "email" | "report" }) {
  const query = useReportSettings();
  const update = useUpdateReportSettings();
  const test = useTestReportEmail();

  const verify = useVerifySmtp();

  const [form, setForm] = useState<ReportSettings | null>(null);
  const [recipientText, setRecipientText] = useState("");
  const [portText, setPortText] = useState("25");
  const [testAddress, setTestAddress] = useState("");

  useEffect(() => {
    if (query.data) {
      setForm(query.data);
      setRecipientText(query.data.recipients.join("\n"));
      setPortText(String(query.data.smtpPort));
    }
  }, [query.data]);

  if (query.isLoading) {
    return (
      <Card>
        <LoadingBlock />
      </Card>
    );
  }
  if (query.error) {
    return (
      <Card>
        <ErrorBanner error={query.error} onRetry={() => void query.refetch()} />
      </Card>
    );
  }
  if (!form) return null;

  const recipients = parseRecipients(recipientText);
  const set = <K extends keyof ReportSettings>(key: K, value: ReportSettings[K]) =>
    setForm({ ...form, [key]: value });

  const tooMany = recipients.length > REPORT_RECIPIENT_LIMIT;
  const parsedPort = Number(portText.trim());
  const port = Number.isInteger(parsedPort) && parsedPort > 0 ? parsedPort : 0;

  /*
    The server's own per-field messages, shown against the field each one names.

    They were in the response all along and never displayed: the page rendered a single
    banner reading "Body validation failed", which names no field and suggests no
    correction. Reading them here means the rules live in one place instead of being
    restated in the browser, where the two copies drift apart and the form starts refusing
    values the API would have accepted.
  */
  const fieldError = (field: string): string | undefined =>
    update.error instanceof ApiError ? update.error.fieldErrors[field]?.[0] : undefined;

  /** What the test buttons use: the values on screen, not the ones last saved. */
  const connection: SmtpConnection = {
    smtpHost: form.smtpHost.trim(),
    smtpPort: port,
    smtpEncryption: form.smtpEncryption,
    smtpFrom: form.smtpFrom.trim(),
  };
  // Both actions need somewhere to connect and an address to send as.
  const testable = connection.smtpHost !== "" && connection.smtpFrom !== "" && port > 0;
  const pairing = smtpPairingWarning(port, form.smtpEncryption);

  /** The last thing either test button reported. Only one is shown, whichever ran last. */
  const diagnosis = test.data ?? verify.data ?? null;
  const testing = test.isPending || verify.isPending;

  function applyPreset(preset: (typeof SMTP_PRESETS)[number]) {
    setPortText(String(preset.port));
    set("smtpEncryption", preset.encryption);
  }

  return (
    <Card>
      <CardHeader
        title={part === "email" ? "Mail Server" : "Delivery"}
        subtitle={
          part === "email"
            ? "Sends the monthly report and malicious package alerts."
            : "When the report is sent, to whom, and what the email says."
        }
      />
      <div className="space-y-4 p-4">
        {/*
          `enabled` is not edited here -- it stays on the report tab beside the history that
          shows whether delivery is working. It rides along in the saved object untouched,
          which is why the form is seeded from the server rather than field by field.
        */}
        {part === "report" ? (
          <p className="text-xs text-text-muted">
            The report is sent on the first working day of each month, at the hour below,
            covering the month that has just finished. Weekends are skipped. The mail server is
            set under{" "}
            <Link to="/admin/email" className="text-accent hover:underline">
              Email
            </Link>
            .
          </p>
        ) : null}

        <div className="grid gap-3 sm:grid-cols-2">
          {part === "email" ? (
            <>
              {/*
                Port and encryption are one decision wearing two controls, and getting the pair
                wrong is the failure that looks least like a configuration mistake: the
                connection simply hangs until it times out. Offering the three real-world
                combinations as one click each is most of the fix.

                They set the fields rather than replacing them. A relay on 2525 is somebody's
                actual network, and a preset that became the only way to choose would be this
                page deciding it knows better.
              */}
              <div className="sm:col-span-2">
                <span className="mb-1 block text-xs font-medium text-text-muted">Common setups</span>
                <div className="flex flex-wrap gap-1.5">
                  {SMTP_PRESETS.map((preset) => {
                    const active = port === preset.port && form.smtpEncryption === preset.encryption;
                    return (
                      <button
                        key={preset.label}
                        type="button"
                        aria-pressed={active}
                        title={preset.hint}
                        onClick={() => applyPreset(preset)}
                        className={`rounded-md border px-2 py-1 text-xs transition-colors ${
                          active
                            ? "border-accent/40 bg-accent-subtle font-medium text-accent"
                            : "border-border-base text-text-muted hover:bg-bg-subtle hover:text-text-base"
                        }`}
                      >
                        {preset.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              <FormRow
                label="Mail server"
                htmlFor="smtp-host"
                hint="Host name or IP address on its own."
                error={fieldError("smtpHost")}
              >
                <TextInput
                  id="smtp-host"
                  value={form.smtpHost}
                  onChange={(value) => set("smtpHost", value)}
                  placeholder="smtp.example.org"
                />
              </FormRow>
              <FormRow
                label="Port"
                htmlFor="smtp-port"
                hint="25 for an internal relay."
                error={fieldError("smtpPort")}
              >
                <TextInput
                  id="smtp-port"
                  value={portText}
                  /*
                    Held as text while it is being edited. Coercing each keystroke to a number
                    meant clearing the field produced 0, and the save then failed complaining
                    about a value nobody had typed.
                  */
                  onChange={setPortText}
                  placeholder="25"
                />
              </FormRow>
              <FormRow
                label="Encryption"
                htmlFor="smtp-encryption"
                hint={ENCRYPTION_HINTS[form.smtpEncryption]}
                error={fieldError("smtpEncryption")}
              >
                <Select<SmtpEncryption>
                  id="smtp-encryption"
                  value={form.smtpEncryption}
                  onChange={(value) => set("smtpEncryption", value)}
                  options={smtpEncryptions.map((value) => ({
                    value,
                    label: ENCRYPTION_LABELS[value],
                  }))}
                />
              </FormRow>

              {/*
                Advice, never a block. An unusual pairing is somebody's deliberate choice often
                enough that refusing it would be this page being wrong about their network - but
                it is a mistake often enough to be worth saying out loud, because the symptom is
                a timeout that reads as "the relay is down".
              */}
              {pairing ? (
                <p className="text-xs text-warn sm:col-span-2">{pairing}</p>
              ) : null}
              <FormRow
                label="From address"
                htmlFor="smtp-from"
                hint="The address the report appears to come from."
                error={fieldError("smtpFrom")}
              >
                <TextInput
                  id="smtp-from"
                  value={form.smtpFrom}
                  onChange={(value) => set("smtpFrom", value)}
                  placeholder="sbom-platform@example.org"
                />
              </FormRow>
            </>
          ) : null}
          {part === "report" ? (
            <>
              <FormRow
                label="Time zone"
                htmlFor="report-tz"
                hint="Decides both the reporting month and the hour it is sent."
              >
                <TextInput
                  id="report-tz"
                  value={form.timeZone}
                  onChange={(value) => set("timeZone", value)}
                  placeholder="Asia/Tbilisi"
                />
              </FormRow>
              <FormRow label="Send at (hour, 24h)" htmlFor="report-hour">
                <TextInput
                  id="report-hour"
                  value={String(form.sendHour)}
                  onChange={(value) => set("sendHour", Number(value) || 0)}
                  placeholder="9"
                />
              </FormRow>
            </>
          ) : null}
        </div>

        {part === "report" ? (
          <>
            <FormRow
              label="Recipients"
              htmlFor="report-recipients"
              hint={`One address per line. ${recipients.length} of ${REPORT_RECIPIENT_LIMIT} used.`}
              error={
                tooMany ? `At most ${REPORT_RECIPIENT_LIMIT} recipients.` : fieldError("recipients")
              }
            >
              <Textarea
                id="report-recipients"
                rows={4}
                value={recipientText}
                onChange={setRecipientText}
                placeholder={"management@example.org\nsecurity@example.org"}
              />
            </FormRow>

          </>
        ) : null}
        {/*
          No password field, and the absence is stated rather than left as a gap someone
          later "fixes". A secret held in this table would be readable by every administrator
          and written to the audit log the moment it changed.
        */}
        {part === "email" ? (
          <>
            <p className="text-xs text-text-faint">
              There is no username or password: the report is sent through a relay that accepts
              mail from this server without authenticating it. If your relay requires credentials,
              they belong in the deployment environment rather than on this page.
            </p>
          </>
        ) : null}
        {part === "report" ? (
          <>
            <div className="space-y-3 border-t border-border-base pt-4">
              <FormRow label="Email subject" htmlFor="report-subject">
                <TextInput
                  id="report-subject"
                  value={form.subjectTemplate}
                  onChange={(value) => set("subjectTemplate", value)}
                />
              </FormRow>
              <FormRow
                label="Email body"
                htmlFor="report-body"
                hint="Plain text. The report itself is attached as a PDF."
              >
                <Textarea
                  id="report-body"
                  rows={10}
                  value={form.bodyTemplate}
                  onChange={(value) => set("bodyTemplate", value)}
                />
              </FormRow>
              <div className="text-xs text-text-faint">
                Available placeholders:{" "}
                {REPORT_TEMPLATE_PLACEHOLDERS.map((placeholder, index) => (
                  <span key={placeholder}>
                    {index > 0 ? ", " : ""}
                    <code className="rounded bg-bg-subtle px-1 py-0.5 text-[11px]">{placeholder}</code>
                  </span>
                ))}
                . Anything else is left exactly as typed, so a misspelled placeholder shows up in
                the email rather than disappearing.
              </div>
            </div>

          </>
        ) : null}
        {/*
          Two tests, and the order is the point. Checking the connection costs nobody an
          email, and it catches every failure except a refused recipient - so it is the one
          to reach for while a setting is still being guessed at. Sending is the
          confirmation afterwards.

          Both use the values on screen rather than what is saved, so a relay can be tried
          before it replaces a working configuration.
        */}
        <div className="space-y-3 border-t border-border-base pt-4">
          <div className="flex flex-wrap items-center gap-3">
            <Button
              variant="primary"
              size="sm"
              disabled={update.isPending || (part === "report" && tooMany)}
              onClick={() => update.mutate({ ...form, smtpPort: port, recipients })}
            >
              {update.isPending ? "Saving…" : part === "email" ? "Save mail server" : "Save delivery settings"}
            </Button>

            {part === "email" ? (
              <>
                <Button
                  size="sm"
                  disabled={!testable || testing}
                  onClick={() => {
                    test.reset();
                    verify.mutate(connection);
                  }}
                  title={
                    testable
                      ? "Open the connection and stop before sending anything."
                      : "Needs a mail server, a port and a sender address."
                  }
                >
                  {verify.isPending ? "Checking…" : "Test connection"}
                </Button>
              </>
            ) : null}
          </div>

          {part === "email" ? (
            <>
              <div className="flex flex-wrap items-center gap-3">
                <span className="text-xs text-text-faint">Send a test message to:</span>
                <div className="w-64">
                  <TextInput
                    value={testAddress}
                    onChange={setTestAddress}
                    ariaLabel="Test recipient"
                    placeholder="you@example.org"
                  />
                </div>
                <Button
                  size="sm"
                  disabled={!testable || testing || testAddress.trim() === ""}
                  onClick={() => {
                    verify.reset();
                    test.mutate({ recipient: testAddress.trim(), connection });
                  }}
                >
                  {test.isPending ? "Sending…" : "Send test"}
                </Button>
              </div>

              <SmtpResult diagnosis={diagnosis} />
            </>
          ) : null}
        </div>

        {/*
          These two remain error banners because they are genuine request failures - the API
          was unreachable, or refused the body. A relay that declines to talk is not one of
          them: it comes back as a normal answer and is rendered by `SmtpResult` above.
        */}
        {test.error ? <ErrorBanner error={test.error} /> : null}
        {verify.error ? <ErrorBanner error={verify.error} /> : null}
        {update.error ? <ErrorBanner error={update.error} /> : null}
      </div>
    </Card>
  );
}

/**
 * What the relay said, in three layers.
 *
 * The failure this replaces was a banner reading "Internal server error", which is wrong in
 * the most expensive way: it says the platform is broken when the platform is working and
 * the relay is not, sending whoever reads it to the wrong system entirely.
 *
 * So the summary says what happened, the hint says what to change, and the relay's own words
 * are kept verbatim underneath - that last part is not for the administrator to interpret,
 * it is for them to paste to whoever runs the mail server.
 */
function SmtpResult({ diagnosis }: { diagnosis: SmtpDiagnosis | null }) {
  if (!diagnosis) return null;

  return (
    <div
      className={`rounded-md border p-3 text-xs ${
        diagnosis.ok
          ? "border-ok/40 bg-ok-subtle text-ok"
          : "border-danger/40 bg-danger-subtle text-danger"
      }`}
    >
      <p className="font-medium">{diagnosis.summary}</p>
      {diagnosis.hint ? <p className="mt-1 opacity-90">{diagnosis.hint}</p> : null}
      {diagnosis.detail ? (
        <p className="mt-1.5 font-mono text-[11px] break-all opacity-75">{diagnosis.detail}</p>
      ) : null}
    </div>
  );
}
