import { useEffect, useMemo, useState } from "react";

/**
 * Pages through a list the API returned whole, `pageSize` rows at a time.
 *
 * For short lists that arrive in one response (the overview's tables). A list the server
 * pages itself keeps using `Pagination` with a server query, for the reason `useClientSort`
 * gives: paging is only honest over the whole list.
 */
export function usePaged<T>(rows: readonly T[] | undefined, pageSize = 10) {
  const [page, setPage] = useState(1);
  const total = rows?.length ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  // A filter that shrinks the list must not leave the reader on a page that no longer exists.
  useEffect(() => {
    if (page > totalPages) setPage(totalPages);
  }, [page, totalPages]);
  const current = Math.min(page, totalPages);
  const pageRows = useMemo(
    () => (rows ?? []).slice((current - 1) * pageSize, current * pageSize),
    [rows, current, pageSize],
  );
  return { page: current, setPage, pageRows, total, totalPages, pageSize, offset: (current - 1) * pageSize };
}
