import SettingsView from "@/components/org/SettingsView";
import { logPageAccess, requirePageOrg } from "@/lib/server-org";

export const dynamic = "force-dynamic";

export default async function SettingsPage({ params }: { params: Promise<{ orgId: string }> }) {
  const orgId = Number((await params).orgId);
  const access = await requirePageOrg(orgId);
  logPageAccess(access, "assets.read");
  return (
    <SettingsView
      orgId={orgId}
      perms={{
        settings: access.can("settings.manage"),
        users: access.can("users.manage"),
        apikeys: access.can("apikeys.manage"),
        integrations: access.can("integrations.manage"),
        audit: access.can("audit.read"),
      }}
    />
  );
}
