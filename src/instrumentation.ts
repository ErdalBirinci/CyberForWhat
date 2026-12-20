export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs") {
    const { seedPlansAndDefaults } = await import("./lib/plans");
    const { startScheduler } = await import("./lib/worker");
    try {
      seedPlansAndDefaults();
    } catch (e) {
      console.error("[instrumentation] plan seed failed", e);
    }
    startScheduler();
  }
}
