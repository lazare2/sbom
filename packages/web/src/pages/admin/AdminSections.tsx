import { Navigate, Outlet, useLocation } from "react-router";

/**
 * Access (users, tribes, squads, groups) and Scanners (each module that checks packages) keep
 * their nested addresses, but their pages are listed one by one in the admin menu, so these
 * parents only render the page itself.
 */
export function AdminAccessLayout() {
  return <Outlet />;
}

export function AdminScannersLayout() {
  return <Outlet />;
}

/**
 * Sends a page's old address to its new one, keeping the query string, so a bookmark or a link
 * in an email from before the reorganisation still lands on the same screen with its filters.
 */
export function MovedTo({ to }: { to: string }) {
  const { search, hash } = useLocation();
  return <Navigate to={`${to}${search}${hash}`} replace />;
}
