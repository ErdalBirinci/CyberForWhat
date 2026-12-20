import { json, withApi } from "@/lib/api";
import { allPlans, seedPlansAndDefaults } from "@/lib/plans";
import { setting } from "@/lib/db";

export async function GET() {
  return withApi(async () => {
    seedPlansAndDefaults();
    const plans = allPlans().filter((p) => p.active).map((p) => ({ id: p.id, name: p.name, price_month: p.price_month, price_year: p.price_year, currency: p.currency, limits: p.limits, features: p.features }));
    return json({ plans, paymentProvider: setting("payment_provider", "not_configured") === "stripe" && !!process.env.STRIPE_SECRET_KEY ? "stripe" : "not_configured" });
  });
}
