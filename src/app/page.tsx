import Landing from "@/components/Landing";
import Localized from "@/components/Localized";
import { allPlans, seedPlansAndDefaults, type PlanLimits } from "@/lib/plans";
import { pageLocale } from "@/lib/page-utils";
import { getSession } from "@/lib/server-org";

export const dynamic = "force-dynamic";

export default async function HomePage() {
  seedPlansAndDefaults();
  const user = await getSession();
  const { locale } = await pageLocale();
  const plans = allPlans()
    .filter((p) => p.active)
    .map((p) => ({ id: p.id, name: p.name, price_month: p.price_month, price_year: p.price_year, currency: p.currency, limits: p.limits as PlanLimits, features: p.features }));
  return (
    <Localized locale={locale}>
      <Landing plans={plans} loggedIn={!!user} />
    </Localized>
  );
}
