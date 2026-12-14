import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useSearchParams } from "react-router";
import type { Environment } from "@sbom/shared";
import { defaultEnvironment, environmentFromLink } from "./choose.ts";
import { api, setRequestEnvironment } from "../lib/api.ts";
import { Card, EmptyState, LoadingBlock, ErrorBanner } from "../components/ui.tsx";

/**
 * Which estate the whole application is currently reading.
 *
 * The selection is deliberately *not* in the router. It is not a property of the page
 * you are on -- it applies to every page at once, survives navigation, and is what the
 * user thinks of as "where I am working". Putting it in each page's query string would
 * mean every internal link had to carry it, and the first link that forgot would move
 * the user to another estate without saying so.
 *
 * The cost of that choice is that a pasted URL does not carry the estate. The switcher
 * is visible in the header on every page, and a link that lands on a project in
 * another estate still opens it -- single entities are fetched by the caller's whole
 * readable set, not the current selection -- so the page a link points at is the page
 * that opens.
 */

const STORAGE_KEY = "sbom.environment";

interface EnvironmentContextValue {
  environments: Environment[];
  current: Environment;
  select: (id: string) => void;
}

const EnvironmentContext = createContext<EnvironmentContextValue | null>(null);

export function useEnvironment(): EnvironmentContextValue {
  const value = useContext(EnvironmentContext);
  if (!value) throw new Error("useEnvironment must be used inside EnvironmentProvider");
  return value;
}

function readStored(): string | null {
  try {
    return window.localStorage.getItem(STORAGE_KEY);
  } catch {
    // Private mode, or storage disabled by policy. Falls back to the default estate.
    return null;
  }
}

/** The address parameter naming the environment, so a copied link opens the same one. */
const URL_PARAM = "environment";

function writeStored(id: string): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, id);
  } catch {
    // Not being able to remember the choice is survivable; failing the switch is not.
  }
}

/**
 * Loads the estates this account may read and settles on one before anything else renders.
 *
 * Children do not mount until a selection exists, and that is the point rather than a
 * loading nicety: `setRequestEnvironment` has to be in place before the first scoped
 * request leaves the browser. A page that mounted first would fetch with no environment,
 * be answered from the caller's default estate, and render numbers for an estate the
 * switcher is not pointing at.
 */
export function EnvironmentProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [selectedId, setSelectedId] = useState<string | null>(readStored);
  const [searchParams, setSearchParams] = useSearchParams();

  const query = useQuery({
    queryKey: ["environments"],
    queryFn: () => api.get<{ environments: Environment[] }>("/environments"),
    // Estates are created a handful of times in a deployment's life.
    staleTime: 5 * 60 * 1000,
  });

  const environments = query.data?.environments ?? [];

  /*
    A stored id that is no longer granted -- the environment was deleted, or access was
    withdrawn -- falls back to the first estate rather than erroring. The alternative is a
    user who cannot use the platform at all until somebody tells them to clear their
    browser storage.
  */
  const fromLink = environmentFromLink(environments, searchParams.get(URL_PARAM));
  const current = fromLink ?? environments.find((e) => e.id === selectedId) ?? defaultEnvironment(environments);

  /*
    Set during render, before children exist. An effect would run after the first child
    render, which is exactly when the first scoped request goes out.
  */
  if (current) setRequestEnvironment(current.id);

  const select = useCallback(
    (id: string) => {
      writeStored(id);
      setSelectedId(id);
      shownId.current = id;
      // The address names the environment too, or the link's choice would win over this one.
      const name = environments.find((e) => e.id === id)?.name;
      if (name) {
        setSearchParams(
          (prev) => {
            const next = new URLSearchParams(prev);
            next.set(URL_PARAM, name);
            return next;
          },
          { replace: true },
        );
      }

      /*
        Every cached answer belonged to the estate that was selected when it was fetched,
        and none of it is true of this one. Dropping it is not an optimisation in reverse:
        without this, switching estates shows the previous one's projects, counts and
        charts until each query happens to refetch, and the header would be naming an
        environment the page is not showing.

        Removed rather than invalidated, so nothing is briefly rendered from stale data
        while the refetch is in flight. The two exempt keys are the session and the
        environment list itself -- neither belongs to an estate, and clearing them would
        make every switch flash the whole application through a loading state.
      */
      queryClient.removeQueries({
        predicate: (query) => {
          const root = query.queryKey[0];
          return root !== "auth" && root !== "environments";
        },
      });
    },
    [queryClient, environments, setSearchParams],
  );

  /*
    A link's environment becomes the remembered choice. Nothing is cleared here: the page has
    used the link's environment from its first render, and clearing would throw away answers
    still on their way (a page waiting on one then waits for ever).
  */
  useEffect(() => {
    if (fromLink && fromLink.id !== selectedId) {
      writeStored(fromLink.id);
      setSelectedId(fromLink.id);
    }
  }, [fromLink, selectedId]);

  /*
    The environment shown changed without the switcher (the back button to a link naming
    another one): the previous one's answers are reset, which also asks again for every answer
    on screen. The switcher clears them itself, before the change, and moves this marker so it
    is not done twice.
  */
  const shownId = useRef<string | null>(current?.id ?? null);
  useEffect(() => {
    if (!current) return;
    if (shownId.current !== null && shownId.current !== current.id) {
      void queryClient.resetQueries({
        predicate: (query) => {
          const root = query.queryKey[0];
          return root !== "auth" && root !== "environments";
        },
      });
    }
    shownId.current = current.id;
  }, [current, queryClient]);

  // The address always names the environment shown, so any copied link reopens it.
  useEffect(() => {
    if (!current || searchParams.get(URL_PARAM) === current.name || fromLink) return;
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.set(URL_PARAM, current.name);
        return next;
      },
      { replace: true },
    );
  }, [current, fromLink, searchParams, setSearchParams]);

  const value = useMemo<EnvironmentContextValue | null>(
    () => (current ? { environments, current, select } : null),
    [environments, current, select],
  );

  if (query.isPending) return <LoadingBlock label="Loading environments" />;
  if (query.error) {
    return (
      <div className="mx-auto max-w-[1600px] px-5 py-6">
        <ErrorBanner error={query.error} onRetry={() => void query.refetch()} />
      </div>
    );
  }

  /*
    A signed-in account with no environments. Legitimate and recoverable, but every data
    route will refuse, so say so plainly here rather than letting eleven pages each render
    their own permission error.
  */
  if (!value) {
    return (
      <div className="mx-auto max-w-[1600px] px-5 py-6">
        <Card>
          {/*
            Worded for the person most likely to land here now: somebody whose account was
            created by their first organization sign-in and who has been given nothing yet.
            Telling them they are in, and what happens next, beats a bare "no environments".
          */}
          <EmptyState
            title="You're signed in, but have no access yet"
            hint="Your account exists, but it has not been given access to any projects. An administrator grants access from Admin → People & access → Users, or by adding you to your team's squad. Once they have, reload this page."
          />
        </Card>
      </div>
    );
  }

  return <EnvironmentContext.Provider value={value}>{children}</EnvironmentContext.Provider>;
}

/**
 * Runs `reset` when the header's environment changes, not on the first render.
 *
 * For pages that keep their own environment choice in the address (Inventory, Analytics): they
 * start on the header's environment, and switching the header takes them back to it. Without
 * this, a choice made on the page would quietly outlive a switch at the top, and the page would
 * describe one environment while the header names another.
 */
export function useOnEnvironmentSwitch(reset: () => void): void {
  const { current } = useEnvironment();
  const previous = useRef(current.id);
  const latestReset = useRef(reset);
  latestReset.current = reset;
  useEffect(() => {
    if (previous.current === current.id) return;
    previous.current = current.id;
    latestReset.current();
  }, [current.id]);
}
