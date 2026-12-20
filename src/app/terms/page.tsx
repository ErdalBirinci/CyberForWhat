import StaticPage from "@/components/StaticPage";
import { pageLocale } from "@/lib/page-utils";

export const dynamic = "force-dynamic";

export default async function TermsPage() {
  const { t } = await pageLocale();
  return (
    <StaticPage
      title={t("terms.title")}
      back={t("app.nav.home")}
      sections={[
        { h: "1", p: t("terms.p1") },
        { h: "2", p: t("terms.p2") },
        { h: "3", p: t("terms.p3") },
      ]}
    />
  );
}
