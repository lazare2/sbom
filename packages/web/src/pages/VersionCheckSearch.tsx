import { useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router";
import { CHECKABLE_ECOSYSTEMS } from "@sbom/shared";
import { VersionCheckResult } from "../components/VersionCheckResult.tsx";
import { Button, Card, CardHeader, ErrorBanner, FormRow, LoadingBlock, Select, TextInput } from "../components/ui.tsx";
import { useVersionCheck } from "../lib/queries.ts";

/**
 * Package Search, "Check a version": any version of any package, whether a build here has it or
 * not, such as the one a team is about to upgrade to. What was asked is in the address, so the
 * answer can be linked to.
 */
export function VersionCheckSearch() {
  const [params, setParams] = useSearchParams();
  const asked = {
    ecosystem: params.get("ecosystem") ?? "",
    name: params.get("name") ?? "",
    version: params.get("version") ?? "",
  };
  const [ecosystem, setEcosystem] = useState(asked.ecosystem || "maven");
  const [name, setName] = useState(asked.name);
  const [version, setVersion] = useState(asked.version);
  const complete = asked.ecosystem !== "" && asked.name !== "" && asked.version !== "";
  const check = useVersionCheck(asked.ecosystem, asked.name, complete ? asked.version : null);
  const kind = CHECKABLE_ECOSYSTEMS.find((e) => e.id === ecosystem) ?? CHECKABLE_ECOSYSTEMS[0];
  // Maven names have two parts, and nothing can be looked up with one of them.
  const needsGroup = kind.id === "maven" && name.trim() !== "" && !/^[^:\s]+:[^:\s]+$/.test(name.trim());

  function submit(e: FormEvent) {
    e.preventDefault();
    if (!name.trim() || !version.trim() || needsGroup) return;
    setParams({ mode: "version", ecosystem, name: name.trim(), version: version.trim() });
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader
          title="Check A Version"
          subtitle="Asks the scanners about one version of a package, whether a project uses it or not. Nothing is stored in any project."
        />
        <form onSubmit={submit} className="grid items-start gap-3 p-4 sm:grid-cols-[200px_1fr_180px_auto]">
          <FormRow label="Kind" htmlFor="check-kind">
            <Select
              id="check-kind"
              value={ecosystem}
              onChange={setEcosystem}
              options={CHECKABLE_ECOSYSTEMS.map((e) => ({ value: e.id, label: e.label }))}
            />
          </FormRow>
          <FormRow
            label="Package"
            htmlFor="check-name"
            hint={needsGroup ? "Write a Maven package as group:artifact." : undefined}
          >
            <TextInput id="check-name" value={name} onChange={setName} placeholder={kind.example} />
          </FormRow>
          <FormRow label="Version" htmlFor="check-version">
            <TextInput id="check-version" value={version} onChange={setVersion} placeholder="11.0.30" />
          </FormRow>
          <div className="sm:pt-5">
            <Button type="submit" variant="primary" disabled={!name.trim() || !version.trim() || needsGroup || check.isFetching}>
              {check.isFetching ? "Checking…" : "Check"}
            </Button>
          </div>
        </form>
      </Card>

      {complete ? (
        <Card>
          <CardHeader
            title={`${asked.name} ${asked.version}`}
            actions={
              <Link
                to={`/search?${new URLSearchParams({ name: asked.name, match: "exact" })}`}
                className="text-sm text-accent hover:underline"
              >
                Which projects use this package
              </Link>
            }
          />
          <div className="p-4 text-sm">
            {check.isFetching ? (
              <LoadingBlock label="Asking the scanners. This can take up to a minute while they are busy." />
            ) : check.error ? (
              <ErrorBanner error={check.error} />
            ) : check.data ? (
              <VersionCheckResult result={check.data} />
            ) : null}
          </div>
        </Card>
      ) : null}
    </div>
  );
}
