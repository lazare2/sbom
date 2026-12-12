import { useEffect, type ReactNode } from "react";
import { Navigate, useLocation, useNavigate, useParams } from "react-router";
import { useQuery } from "@tanstack/react-query";
import { ApiError, api } from "../lib/api.ts";
import { projectPath } from "../lib/projectPaths.ts";
import { useEnvironment, useOnEnvironmentSwitch } from "../environments/EnvironmentProvider.tsx";
import { Card, EmptyState, ErrorBanner, LoadingBlock } from "../components/ui.tsx";

/**
 * Keeps `/projects/:id/environments/:environment` and the environment selector in step.
 *
 * Opening an address selects its environment, so the header always names the one on the page.
 * Switching the header opens the same project in the other environment.
 */
export function ProjectEnvironmentRoute({ children }: { children: ReactNode }) {
  const { id, environment } = useParams<{ id: string; environment: string }>();
  const { environments, current, select } = useEnvironment();
  const navigate = useNavigate();
  const { pathname, search } = useLocation();

  // By id in our own links, by name in one typed or pasted from a script.
  const wanted = environments.find((e) => e.id === environment || e.name.toLowerCase() === environment?.toLowerCase());

  useEffect(() => {
    if (wanted && wanted.id !== current.id) select(wanted.id);
    // Only when the address changes: a change of `current` alone is the header's, handled below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wanted?.id]);

  useOnEnvironmentSwitch(() => {
    if (!id || !wanted || wanted.id === current.id) return;
    // Builds belong to one environment, so a comparison of two does not carry over.
    const onDiff = pathname.endsWith("/diff");
    navigate(`${projectPath(id, current.id, onDiff ? "/diff" : "")}${onDiff ? "" : search}`, { replace: true });
  });

  if (!wanted) {
    return (
      <Card>
        <EmptyState title="Environment not found" hint="It may have been renamed or deleted." />
      </Card>
    );
  }
  if (wanted.id !== current.id) return <LoadingBlock label="Loading project" />;
  return <>{children}</>;
}

/**
 * A link that knows only an instance id: an audit entry, or an address from before projects had
 * ids. Finds the project and goes to its page, keeping the rest of the address.
 */
export function InstanceRoute({ suffix = "" }: { suffix?: string }) {
  const { id } = useParams<{ id: string }>();
  const { search } = useLocation();
  const { data, error, refetch } = useQuery({
    queryKey: ["project-instances", id] as const,
    queryFn: () => api.get<{ projectId: string; environmentId: string }>(`/project-instances/${id}`),
    retry: (count, err) => !(err instanceof ApiError && err.status < 500) && count < 2,
  });
  if (error) return <ErrorBanner error={error} onRetry={() => void refetch()} />;
  if (!data) return <LoadingBlock label="Loading project" />;
  return <Navigate to={`${projectPath(data.projectId, data.environmentId, suffix)}${search}`} replace />;
}
