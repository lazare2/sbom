import { useRef } from "react";
import { CVE_COPYRIGHT, CVE_LICENSE, CVE_TERMS_URL, type FixSourcesStatus } from "@sbom/shared";
import { Button, FormError, Select } from "../../components/ui.tsx";
import { formatDateTime, formatNumber, formatRelative } from "../../lib/format.ts";
import { useLoadCveRecords, useSetFixSources } from "../../lib/mutations.ts";
import { Switch } from "./automatic-emails/parts.tsx";

const LABEL = "Use the vendors' CVE records";
/** Older than two weekly loads. The list changes every few minutes. */
const isOld = (iso: string) => Date.now() - new Date(iso).getTime() > 15 * 86_400_000;

/** The second source of the card Fixes From Other Sources: its switch, how old the records are, and loading them. */
export function CveRecordsPart({ status }: { status: FixSourcesStatus }) {
  const save = useSetFixSources();
  const load = useLoadCveRecords();
  const fileInput = useRef<HTMLInputElement>(null);
  const { inUse, last, loading, read } = status.cve;
  const failed = last !== null && (last.outcome === "failed" || last.outcome === "unreachable") ? last : null;
  const leftOut = [
    inUse?.unreadable ? `${formatNumber(inUse.unreadable)} could not be read` : null,
    inUse?.tooLarge ? `${formatNumber(inUse.tooLarge)} ${inUse.tooLarge === 1 ? "was" : "were"} too large` : null,
  ].filter(Boolean);
  const busy = loading || load.isPending;

  return (
    <div className="space-y-2 border-t border-border-base p-4">
      <div className="flex items-start justify-between gap-4">
        <div className="min-w-0 space-y-1.5">
          <p className="text-sm font-medium text-text-base">{LABEL}</p>
          <p className="text-xs text-text-muted">
            The vendor's own record in the CVE List can name a fixed version that the advisory leaves out. Alone it gives a "Possible fix", and the finding moves
            from Waiting to Needs a decision. Where the advisory names no fix for this package, a version that the record calls affected is not recommended, unless a
            scanner names it.
          </p>
          <p className="text-xs text-text-muted">
            The records are downloaded from GitHub, about 230 MB each time. Nothing about your packages is sent. Switching this off brings the earlier answers back
            at once. The stored records stay in the database, about 80 MB, but they are not used and not refreshed.
          </p>
        </div>
        <Switch on={status.cveRecords} onChange={(cveRecords) => save.mutate({ cveRecords })} disabled={save.isPending} label={LABEL} />
      </div>

      {!status.osvOn ? <p className="text-xs text-warn">OSV is switched off above. A record gives an answer only together with an OSV advisory, so this has no effect now.</p> : null}

      <div className="space-y-1 text-xs text-text-muted" role="status">
        {inUse ? (
          <p>
            Records loaded <span title={formatDateTime(inUse.finishedAt!)}>{formatRelative(inUse.finishedAt!)}</span>
            {inUse.trigger === "import" ? " from a file" : ""}: {formatNumber(inUse.published ?? 0)} published, {formatNumber(inUse.kept ?? 0)} of them with a version range.{" "}
            {leftOut.length > 0 ? `Files left out: ${leftOut.join(", ")}.` : "No file was left out."}
          </p>
        ) : (
          <p>No records are loaded yet.</p>
        )}
        {inUse?.newest ? (
          <p className={isOld(inUse.newest) ? "text-warn" : undefined}>
            Newest record: {formatDateTime(inUse.newest)}, {formatRelative(inUse.newest)}.{isOld(inUse.newest) ? " Fixes that vendors named since then are missing." : ""}
          </p>
        ) : null}
        {failed && !loading ? (
          <p className="break-words text-warn">
            The last load, <span title={formatDateTime(failed.startedAt)}>{formatRelative(failed.startedAt)}</span>, did not work. {failed.message}
            {inUse ? " The records above stay in use." : ""}
          </p>
        ) : null}
        {loading ? <p>{read ? `Reading the records: ${formatNumber(read)} so far.` : "Downloading the archive of the records. This can take several minutes."} {inUse ? "The earlier ones are used until all are read." : ""}</p> : null}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <div className="w-40">
          <Select
            value={status.cveRecordsEvery}
            onChange={(cveRecordsEvery) => save.mutate({ cveRecordsEvery })}
            options={[{ value: "day", label: "Every night" }, { value: "week", label: "Once a week" }]}
            ariaLabel="How often the CVE records are loaded"
            disabled={save.isPending}
          />
        </div>
        <Button onClick={() => load.mutate(null)} disabled={busy || !status.cveRecords}>Load now</Button>
        <Button onClick={() => fileInput.current?.click()} disabled={busy}>Import a file</Button>
        <input
          ref={fileInput}
          type="file"
          accept=".tar.gz,.tgz,.gz,application/gzip"
          aria-label="Archive of the CVE List"
          className="hidden"
          onChange={(e) => {
            const file = e.target.files?.[0];
            if (file) load.mutate(file);
            e.target.value = "";
          }}
        />
        <p className="min-w-0 text-xs text-text-faint">A file is for servers without internet: <a href="https://codeload.github.com/CVEProject/cvelistV5/tar.gz/refs/heads/main" className="underline">the archive of the CVE List</a>, about 230 MB.</p>
      </div>
      <FormError error={save.error ?? load.error} />

      <details className="text-xs text-text-faint">
        <summary className="cursor-pointer">{CVE_COPYRIGHT}</summary>
        <div className="mt-1.5 space-y-1.5">
          {CVE_LICENSE.map((p) => <p key={p}>{p}</p>)}
          <p><a href={CVE_TERMS_URL} target="_blank" rel="noreferrer" className="underline">Terms of use of the CVE List</a></p>
        </div>
      </details>
    </div>
  );
}
