import { Badge, Button, Card, CardHeader, ErrorBanner, FormError, LoadingBlock, Mono } from "../../components/ui.tsx";
import { useSetModuleEnabled } from "../../lib/mutations.ts";
import { useSecretScanning } from "../../lib/queries.ts";

/**
 * Administration -> Security -> Secret Scanning.
 *
 * The switch for the secrets module (the same one as Administration -> Modules) and whether the
 * server has gitleaks. Scanning repositories comes in a later version; this page says so.
 */
export function AdminSecretScanningPage() {
  const settings = useSecretScanning();
  const setEnabled = useSetModuleEnabled();

  if (settings.isLoading) return <LoadingBlock />;
  if (settings.error || !settings.data) return <ErrorBanner error={settings.error} onRetry={() => void settings.refetch()} />;

  const { enabled, gitleaks } = settings.data;
  const otherVersion = gitleaks.version !== null && gitleaks.version !== gitleaks.pinnedVersion;

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader
          title="Secret Scanning"
          subtitle="Finds passwords, keys and tokens committed to GitLab repositories, with gitleaks."
          actions={
            enabled ? (
              <Button onClick={() => setEnabled.mutate({ id: "secrets", enabled: false })} disabled={setEnabled.isPending}>
                Switch off
              </Button>
            ) : (
              <Button variant="primary" onClick={() => setEnabled.mutate({ id: "secrets", enabled: true })} disabled={setEnabled.isPending}>
                Switch on
              </Button>
            )
          }
        />
        <div className="flex flex-col gap-2 px-4 py-3 text-sm">
          <div className="flex items-center gap-2">
            <span className="text-text-muted">Secret scanning is</span>
            {enabled ? <Badge tone="ok">On</Badge> : <Badge tone="neutral">Off</Badge>}
          </div>
          <p className="text-text-muted">
            This version installs gitleaks and this switch. Scanning repositories comes in a later version: until then,
            switching on changes nothing else, and your choice is kept for when it arrives.
          </p>
          {setEnabled.error ? <FormError error={setEnabled.error} /> : null}
        </div>
      </Card>

      <Card>
        <CardHeader title="gitleaks" subtitle="The program that looks for secrets. It comes with the server, pinned to one version." />
        <div className="flex flex-col gap-2 px-4 py-3 text-sm">
          {gitleaks.found && gitleaks.version ? (
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="ok">Installed</Badge>
              <span>
                Version <Mono>{gitleaks.version}</Mono>
              </span>
              {otherVersion ? (
                <Badge tone="warn">This release was built with {gitleaks.pinnedVersion}</Badge>
              ) : null}
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="danger">{gitleaks.found ? "Does not run" : "Not installed"}</Badge>
              <span className="text-text-muted">{gitleaks.problem}</span>
            </div>
          )}
          {gitleaks.path ? (
            <p className="text-xs text-text-muted">
              Found at <Mono>{gitleaks.path}</Mono>
            </p>
          ) : null}
        </div>
      </Card>
    </div>
  );
}
