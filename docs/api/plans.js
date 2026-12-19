const { PLANS } = require("./_lib/plans");
const { providerStatus } = require("./_lib/providers");

module.exports = function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Cache-Control", "public, s-maxage=60, stale-while-revalidate=300");
  return res.status(200).json({
    ok: true,
    product: "GHOST_DEFENDER",
    bundle_discount_pct: 50,
    bundle_rule: "same_email_ghost_detection_purchase",
    providers: providerStatus(),
    plans: Object.values(PLANS),
  });
};
