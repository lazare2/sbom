/** The server ends with this code to be started again by start.ts, on the database that is then in use. */
export const RESTART_EXIT_CODE = 75;

let restart: (() => void) | undefined;

/** Set by server.ts when start.ts runs it. */
export function onRestartRequested(handler: () => void): void {
  restart = handler;
}

export const canRestart = (): boolean => restart !== undefined;

/** Restarts the server once the answer to the present request is on its way. */
export function requestRestart(): void {
  const handler = restart;
  if (handler) setTimeout(handler, 300);
}
