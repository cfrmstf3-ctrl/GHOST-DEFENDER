const { resolvePlan } = require("../_lib/plans");
const { issueSignedLicense } = require("../_lib/license");
const { sendDefenderLicenseEmail } = require("../_lib/mailer");
const { verifyStripeSignature } = require("../_lib/providers");
const { recordDefenderPurchase } = require("../_lib/entitlements");

async function readRawBody(req) {
  if (typeof req.body === "string") return req.body;
  if (Buffer.isBuffer(req.body)) return req.body.toString("utf8");
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ ok: false, error: "Method not allowed" });
  const secret = process.env.STRIPE_WEBHOOK_SECRET || "";
  const rawBody = await readRawBody(req);
  if (!secret || !verifyStripeSignature(rawBody, req.headers["stripe-signature"], secret)) {
    return res.status(400).json({ ok: false, error: "Invalid Stripe signature" });
  }
  let event;
  try {
    event = JSON.parse(rawBody);
  } catch {
    return res.status(400).json({ ok: false, error: "Invalid JSON" });
  }

  if (event.type === "checkout.session.completed" || event.type === "invoice.paid") {
    const obj = (event.data && event.data.object) || {};
    const meta = obj.metadata || {};
    const plan = resolvePlan(meta.tier || "PRO", meta.cycle || "monthly", { halfOff: Number(meta.discount_pct || 0) >= 50 }) || resolvePlan("PRO", "monthly");
    const issued = issueSignedLicense({
      tier: plan.tier,
      durationDays: plan.duration_days,
      maxDevices: plan.max_devices,
      hwid: meta.hwid || "",
    });
    const email = (obj.customer_details && obj.customer_details.email) || obj.customer_email || "";
    if (email) {
      await recordDefenderPurchase({ email, tier: plan.tier, licenseId: issued.license_id || "", expiresYmd: issued.expires_ymd || "" });
    }
    const mailRes = issued.ok && email
      ? await sendDefenderLicenseEmail({ to: email, customerName: meta.customer_name || "", plan, issued, paymentRef: obj.id || "" })
      : { ok: false, skipped: true };
    return res.status(200).json({ ok: true, issued_ok: issued.ok, email_sent: Boolean(mailRes.ok), license_id: issued.license_id || null });
  }
  return res.status(200).json({ ok: true, ignored: event.type });
};

module.exports.config = { api: { bodyParser: false } };
