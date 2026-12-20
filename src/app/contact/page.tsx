import StaticPage from "@/components/StaticPage";
import { pageLocale } from "@/lib/page-utils";

export const dynamic = "force-dynamic";

export default async function ContactPage() {
  const { t } = await pageLocale();
  return (
    <StaticPage
      title={t("contact.title")}
      back={t("app.nav.home")}
      sections={[
        { h: t("contact.title"), p: `${t("contact.p1")}\n${t("contact.p2")}\n${t("contact.p3")}` },
      ]}
    />
  );
}
