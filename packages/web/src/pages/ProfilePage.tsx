import { Link } from "react-router";
import { Card, CardHeader, Checkbox, ErrorBanner, Field, FormError, LoadingBlock, PageHeader } from "../components/ui.tsx";
import { useProfile, useUpdateProfile } from "../lib/automaticEmails.ts";
import { useAuth } from "../auth/AuthProvider.tsx";

/** What a person can see and decide about their own account. */
export function ProfilePage() {
  const { user } = useAuth();
  const profile = useProfile();
  const update = useUpdateProfile();
  const data = profile.data;
  return (
    <div className="max-w-2xl space-y-4">
      <PageHeader title="My Profile" />
      {profile.isLoading ? <LoadingBlock /> : null}
      {profile.error ? <ErrorBanner error={profile.error} onRetry={() => void profile.refetch()} /> : null}
      {data ? (
        <>
          <Card>
            <CardHeader title="Account" />
            <dl className="grid gap-4 p-4 sm:grid-cols-2">
              <Field label="Login name" wrap>
                {data.email}
              </Field>
              <Field label="Notification email" wrap>
                {data.notificationEmail ?? <span className="text-text-faint">Not set</span>}
              </Field>
            </dl>
            <p className="px-4 pb-4 text-xs text-text-muted">
              Automatic emails go to the notification email. The login name never receives mail. An administrator can change the address.
            </p>
          </Card>
          <Card>
            <CardHeader title="Emails" />
            <div className="space-y-2 p-4">
              <Checkbox
                checked={data.dailySummary}
                disabled={update.isPending}
                onChange={(dailySummary) => update.mutate({ dailySummary })}
                label="Send me the Daily Summary"
              />
              <p className="text-xs text-text-muted">Only the summary sent to you personally. Alerts, and mail to your squad or tribe, are not affected.</p>
              <FormError error={update.error} />
            </div>
          </Card>
          {user?.authProvider === "local" ? (
            <p className="text-sm">
              <Link to="/change-password" className="text-accent hover:underline">
                Change password
              </Link>
            </p>
          ) : null}
        </>
      ) : null}
    </div>
  );
}
