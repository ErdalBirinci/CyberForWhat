import StaticPage from "@/components/StaticPage";
import { pageLocale } from "@/lib/page-utils";

export const dynamic = "force-dynamic";

export default async function PrivacyPage() {
  const { t } = await pageLocale();
  return (
    <StaticPage
      title={t("privacy.title")}
      back={t("app.nav.home")}
      sections={[
        { h: "1", p: t("privacy.p1") },
        { h: "2", p: t("privacy.p2") },
        { h: "3", p: t("privacy.p3") },
        { h: "4", p: t("privacy.p4") },
      ]}
    />
  );
}
