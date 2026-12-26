import { Link } from "react-router";
import { SUPPORT_LIST_AS_OF, type BaseImage, type ProjectDockerfiles } from "@sbom/shared";
import { formatDayMonthYear, shortSha } from "../lib/format.ts";
import { useProjectDockerfiles } from "../lib/repository-look.ts";
import { Badge, Field, Mono } from "./ui.tsx";

/** What is known about an image's security support. Unknown is said, never taken for fine. */
export function ImageSupport({ image }: { image: BaseImage }) {
  if (image.state !== "ok") return null;
  const s = image.support;
  if (s && (s.ended || s.endsSoon)) {
    return (
      <Badge tone={s.ended ? "danger" : "warn"} title={`From the support list shipped with this release (as of ${SUPPORT_LIST_AS_OF}).`}>
        {s.label}: support {s.ended ? "ended" : "ends"} {s.endsOn}
      </Badge>
    );
  }
  if (s) return null;
  return <span className="text-xs text-text-muted">{image.versionUnknown ? "version unknown" : "end of support not known"}</span>;
}

/** The image as the Dockerfile names it, or why it cannot be told. */
export function ImageName({ image }: { image: BaseImage }) {
  if (image.state === "set_by_build") return <span className="text-text-muted" title="An ARG without a default names it, so only the build knows.">set by the build</span>;
  if (image.state === "unreadable") return <span className="text-text-muted">could not be read</span>;
  if (image.state === "scratch") return <span className="text-text-muted">an empty image (scratch)</span>;
  return <Mono>{image.image}</Mono>;
}

/**
 * The project page's "Dockerfile" field: what the project's own repositories ask for. What the
 * image really has is under "Runs on". Shows nothing while there is no linked repository or the
 * look at repositories was never on.
 */
export function ProjectDockerfileField({ projectId, isAdmin }: { projectId: string; isAdmin: boolean }) {
  const { data } = useProjectDockerfiles(projectId);
  if (!data || data.repositories.length === 0) return null;
  return (
    <div className="col-span-2">
      <Field label="Dockerfile" wrap>
        <span className="flex flex-col gap-2" title="What the repository asks for. What the image really has is under Runs on.">
          {data.repositories.map((r) => (
            <Repository key={`${r.serverId}:${r.repoId}`} r={r} isAdmin={isAdmin} />
          ))}
        </span>
      </Field>
    </div>
  );
}

function Repository({ r, isAdmin }: { r: ProjectDockerfiles["repositories"][number]; isAdmin: boolean }) {
  const files = [...new Set(r.baseImages.map((i) => i.path))];
  const ships = r.baseImages.filter((i) => i.ships);
  const read = r.state === "read" || r.state === "incomplete";
  return (
    <span className="block min-w-0">
      <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
        {!read ? (
          <span className="text-text-faint">{r.state === "waiting" ? "Not looked at yet" : r.state === "archived" ? "Not looked at: the repository is archived" : "Could not be read"}</span>
        ) : files.length === 0 ? (
          <span className="text-text-muted">{r.state === "incomplete" ? "None found, but not every folder was looked at" : "None in the repository"}</span>
        ) : files.length === 1 ? (
          ships.map((i) => (
            <span key={i.path} className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
              <ImageName image={i} /> <ImageSupport image={i} />
            </span>
          ))
        ) : (
          <details>
            <summary className="cursor-pointer">{files.length} Dockerfiles</summary>
            <span className="mt-1 flex flex-col gap-1">
              {ships.map((i) => (
                <span key={i.path} className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                  <span className="text-text-muted">{i.path}</span> <ImageName image={i} /> <ImageSupport image={i} />
                </span>
              ))}
            </span>
          </details>
        )}
        {isAdmin ? (
          <Link to={`/admin/repository-list?repo=${r.serverId}:${r.repoId}`} className="text-xs text-text-muted underline hover:text-accent">
            Details
          </Link>
        ) : null}
      </span>
      {read && r.commitSha ? (
        <span className="block break-all text-xs text-text-muted">
          {r.path}, {r.branch}, {shortSha(r.commitSha)}, {formatDayMonthYear(r.lookedAt)}
        </span>
      ) : null}
    </span>
  );
}
