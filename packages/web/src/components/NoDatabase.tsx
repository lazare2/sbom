import { useEffect, useRef, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import type { ApiErrorBody, DatabaseMoveStep, DatabaseMovingDetails } from "@sbom/shared";
import { onNoDatabase } from "../lib/api.ts";
import { formatTimeOfDay } from "../lib/format.ts";
import { Badge, Button, Card } from "./ui.tsx";

/**
 * What everybody sees while the platform has no database: it is down, or its data is being moved.
 *
 * Laid over the page instead of replacing it, so a half-filled form is still there after a short
 * outage. Shows no server names: it also appears to people who are not signed in.
 */
type State =
  | { kind: "down"; lastTriedAt: string | null }
  | { kind: "moving"; progress: DatabaseMovingDetails | null }
  | { kind: "restarting" };

/** Only the browser that started the move can stop it: nobody can sign in meanwhile. */
const STOP_TOKEN = "sbom.database-move";

let show: ((state: State) => void) | undefined;

/** Called right after the server accepted a move, before it has stopped. */
export function databaseMoveStarted(stopToken: string): void {
  sessionStorage.setItem(STOP_TOKEN, stopToken);
  show?.({ kind: "moving", progress: null });
}
/** Called after a changed connection: the server restarts, which takes some seconds. */
export function serverRestarting(): void {
  show?.({ kind: "restarting" });
}

function stateOf(code: string | undefined, details: unknown): State | null {
  if (code === "database_moving") return { kind: "moving", progress: details as DatabaseMovingDetails };
  if (code === "database_unavailable") return { kind: "down", lastTriedAt: (details as { lastTriedAt?: string } | undefined)?.lastTriedAt ?? null };
  return null;
}

export function NoDatabase({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [state, setState] = useState<State | null>(null);
  const kind = state?.kind;
  // A restart was announced, but the server may still answer for a moment: that is not the end of it.
  const announced = useRef(0);

  useEffect(() => {
    show = (s) => {
      announced.current = Date.now();
      setState(s);
    };
    onNoDatabase((error) => setState(stateOf(error.code, error.details)));
    return () => {
      show = undefined;
      onNoDatabase(undefined);
    };
  }, []);

  useEffect(() => {
    if (!kind) return;
    let stopped = false;
    let seenAway = false;
    const timer = setInterval(() => {
      void (async () => {
        const response = await fetch("/api/v1/auth/me", { cache: "no-store" }).catch(() => null);
        if (stopped) return;
        if (response && (response.ok || response.status === 401)) {
          if (!seenAway && announced.current > 0 && Date.now() - announced.current < 30_000) return;
          stopped = true;
          if (kind === "down") {
            setState(null);
            void queryClient.invalidateQueries();
            return;
          }
          sessionStorage.removeItem(STOP_TOKEN);
          window.location.reload();
          return;
        }
        seenAway = true;
        const body = (await response?.json().catch(() => null)) as ApiErrorBody | null;
        const next = stateOf(body?.error?.code, body?.error?.details);
        // Anything else (the web server cannot reach the API for some seconds) keeps what is shown.
        if (next && !stopped) setState(next);
      })();
    }, kind === "down" ? 3000 : 1000);
    return () => {
      stopped = true;
      clearInterval(timer);
    };
  }, [kind, queryClient]);

  return (
    <>
      {children}
      {state ? (
        <Overlay>
          {state.kind === "moving" ? <Moving progress={state.progress} /> : state.kind === "down" ? <Down lastTriedAt={state.lastTriedAt} /> : <Restarting />}
        </Overlay>
      ) : null}
    </>
  );
}

/** A dialog of the whole window, so it also covers a popup that was open, and nothing under it can be used. */
function Overlay({ children }: { children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    dialog?.showModal();
    return () => dialog?.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label="The platform is not available"
      onCancel={(e) => e.preventDefault()}
      className="fixed inset-0 m-0 h-dvh max-h-none w-dvw max-w-none overflow-y-auto bg-bg px-4 py-16 text-text-base"
    >
      <div className="mx-auto max-w-xl">{children}</div>
    </dialog>
  );
}

function Restarting() {
  return (
    <Card className="p-4">
      <h1 className="text-sm font-semibold">Restarting With the New Connection</h1>
      <p className="mt-2 text-sm text-text-muted">This takes some seconds. The page comes back by itself.</p>
    </Card>
  );
}

function Down({ lastTriedAt }: { lastTriedAt: string | null }) {
  return (
    <Card>
      <div className="flex flex-wrap items-center gap-2.5 border-b border-border-base px-4 py-3">
        <h1 className="text-sm font-semibold">The Platform Cannot Reach Its Database</h1>
        <Badge tone="danger">Not connected</Badge>
      </div>
      <div className="space-y-3 p-4 text-sm">
        <p>
          Nobody can sign in until the database answers. Uploads are refused, and pipelines are told to try again. The
          platform keeps trying, and this page comes back by itself.
        </p>
        {lastTriedAt ? <p className="text-xs text-text-muted">Last tried at {formatTimeOfDay(lastTriedAt)}.</p> : null}
        <details>
          <summary className="cursor-pointer text-[13px] font-medium">For the administrator of the server</summary>
          <p className="mt-2 text-xs text-text-muted">On the machine the platform runs on. The first command says what is wrong, the second corrects a connection to another server.</p>
          <pre className="mt-2 overflow-x-auto rounded-md bg-bg-subtle px-3 py-2 font-mono text-xs leading-relaxed">
            {"sudo sh /opt/sbom-platform/database.sh status\nsudo sh /opt/sbom-platform/database.sh change"}
          </pre>
        </details>
      </div>
    </Card>
  );
}

const STEPS: [step: DatabaseMoveStep, title: string, text: string][] = [
  ["prepare", "Pause", "Uploads are refused, and pipelines are told to try again"],
  ["copy", "Copy", "Every table"],
  ["compare", "Compare", "Every row of every table"],
  ["switch", "Switch", "The platform restarts with the new database"],
];

function Moving({ progress }: { progress: DatabaseMovingDetails | null }) {
  const [stopping, setStopping] = useState(false);
  const token = sessionStorage.getItem(STOP_TOKEN);
  const now = STEPS.findIndex(([step]) => step === (progress?.step ?? "prepare"));
  const percent = progress?.percent ?? 0;
  return (
    <Card>
      <div className="border-b border-border-base px-4 py-3">
        <h1 className="text-sm font-semibold">The Platform Is Moving Its Data</h1>
      </div>
      <div className="space-y-3.5 p-4 text-sm">
        <div role="progressbar" aria-label="Progress of the move" aria-valuemin={0} aria-valuemax={100} aria-valuenow={percent} className="h-2 overflow-hidden rounded-full bg-bg-subtle">
          <div className="h-full bg-accent transition-[width]" style={{ width: `${percent}%` }} />
        </div>
        <ul className="divide-y divide-border-base rounded-md border border-border-base">
          {STEPS.map(([step, title, text], i) => (
            <li key={step} className={`flex gap-3 px-3 py-2 text-[13px] ${i > now ? "text-text-faint" : ""}`}>
              <span className={`w-4 shrink-0 ${i < now ? "font-bold text-ok" : ""}`} aria-hidden="true">{i < now ? "✓" : i === now ? "…" : "–"}</span>
              <span className="w-20 shrink-0 font-medium">{title}</span>
              <span className={i > now ? "" : "text-text-muted"}>
                {i === now && progress && progress.tablesTotal > 0 && (step === "copy" || step === "compare")
                  ? progress.tablesDone < progress.tablesTotal
                    ? `${progress.tablesDone} of ${progress.tablesTotal} tables`
                    : "Making the indexes"
                  : text}
              </span>
            </li>
          ))}
        </ul>
        <p className="text-xs text-text-muted">
          The present database is only read and stays as it is. If anything fails, the platform goes on with it. This page
          comes back by itself.
        </p>
        {token && progress?.step !== "switch" ? (
          <Button
            disabled={stopping || !progress}
            onClick={() => {
              setStopping(true);
              void fetch("/api/v1/database-move/stop", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token }) })
                .then((r) => { if (!r.ok) setStopping(false); })
                .catch(() => setStopping(false));
            }}
          >
            {stopping ? "Stopping…" : "Stop, and keep the present database"}
          </Button>
        ) : null}
      </div>
    </Card>
  );
}
