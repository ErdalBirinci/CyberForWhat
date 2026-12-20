import StaticPage from "@/components/StaticPage";
import { pageLocale } from "@/lib/page-utils";

export const dynamic = "force-dynamic";

export default async function DocsPage() {
  const { t } = await pageLocale();
  return (
    <StaticPage
      title={t("docs.title")}
      back={t("app.nav.home")}
      sections={[
        { h: t("docs.title"), p: t("docs.intro") },
        { h: t("docs.s1"), p: t("docs.s1p") },
        { h: t("docs.s2"), p: t("docs.s2p") },
        { h: t("docs.s3"), p: t("docs.s3p") },
        { h: t("docs.s4"), p: t("docs.s4p") },
        { h: t("docs.s5"), p: t("docs.s5p") },
      ]}
    />
  );
}
