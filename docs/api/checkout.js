const { resolvePlan } = require("./_lib/plans");
const { checkSameEmailEntitlement } = require("./_lib/entitlements");
const { providerStatus, createIyzicoCheckout, createStripeCheckout } = require("./_lib/providers");

module.exports = async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "POST") return res.status(405).json({ ok: false, error: "Method not allowed" });

  const body = typeof req.body === "string" ? JSON.parse(req.body || "{}") : req.body || {};
  const email = String(body.email || "").trim();
  if (!email || !email.includes("@")) {
    return res.status(400).json({ ok: false, error: "Lisans teslimatı ve %50 indirim kontrolü için geçerli bir e-posta girin." });
  }

  const couponCode = String(body.coupon_code || "").trim();
  const entitlement = await checkSameEmailEntitlement(email, couponCode);
  const plan = resolvePlan(body.tier, body.cycle, { halfOff: Boolean(entitlement.eligible) });
  if (!plan) {
    return res.status(400).json({ ok: false, error: "Geçersiz Ghost Defender paketi veya dönem." });
  }

  const customerName = String(body.customer_name || "").trim() || "Ghost Defender Kullanıcısı";
  const hwid = String(body.hwid || "").replace(/\s+/g, "").toUpperCase();
  const provider = String(body.provider || "iyzico").toLowerCase() === "stripe" ? "stripe" : "iyzico";
  const status = providerStatus();

  const proto = req.headers["x-forwarded-proto"] || "https";
  const host = req.headers["x-forwarded-host"] || req.headers.host || "docs-chi-ashen-50.vercel.app";
  const siteOrigin = `${proto}://${host}`;
  const buyerIp = String(req.headers["x-forwarded-for"] || "85.34.78.112").split(",")[0].trim();

  try {
    if (provider === "iyzico" && status.iyzico_ready) {
      const out = await createIyzicoCheckout({ plan, email, customerName, hwid, siteOrigin, buyerIp });
      return res.status(out.ok ? 200 : 502).json({ ...out, discount_pct: plan.discount_pct, entitlement });
    }
    if (provider === "stripe" && status.stripe_ready) {
      const out = await createStripeCheckout({ plan, email, customerName, hwid, siteOrigin });
      return res.status(out.ok ? 200 : 502).json({ ...out, discount_pct: plan.discount_pct, entitlement });
    }

    return res.status(200).json({
      ok: true,
      mode: "pending_keys",
      provider,
      plan,
      email,
      discount_pct: plan.discount_pct,
      entitlement,
      message:
        provider === "iyzico"
          ? "iyzico canlı anahtarları (IYZICO_API_KEY, IYZICO_SECRET_KEY) Vercel ortam değişkenlerine eklendiğinde 3D Secure ödeme sayfası otomatik açılacaktır."
          : "Stripe canlı anahtarı (STRIPE_SECRET_KEY) Vercel ortam değişkenlerine eklendiğinde uluslararası kart sayfası otomatik açılacaktır.",
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: `Ödeme başlatma hatası: ${err.message || err}` });
  }
};
