const { resolvePlan } = require("../_lib/plans");
const { issueSignedLicense } = require("../_lib/license");
const { sendDefenderLicenseEmail } = require("../_lib/mailer");
const { retrieveIyzicoCheckout } = require("../_lib/providers");
const { recordDefenderPurchase } = require("../_lib/entitlements");

function escapeHtml(s) {
  return String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).send("Method not allowed");
  const body = typeof req.body === "string" ? Object.fromEntries(new URLSearchParams(req.body)) : req.body || {};
  const token = String(body.token || "").trim();
  if (!token) return res.status(400).send("Missing iyzico token");

  try {
    const detail = await retrieveIyzicoCheckout(token);
    if (detail.status !== "success" || detail.paymentStatus !== "SUCCESS") {
      return res.status(402).send(`<h2>Ödeme tamamlanamadı</h2><p>${escapeHtml(detail.errorMessage || detail.paymentStatus)}</p><a href="/">Siteye dön</a>`);
    }
    const parts = String(detail.conversationId || "").split("|");
    const tier = parts[1] || "PRO";
    const cycle = parts[2] || "monthly";
    const hwid = parts[3] && parts[3] !== "*" ? parts[3] : "";
    const discPct = Number(parts[4] || 0);
    const plan = resolvePlan(tier, cycle, { halfOff: discPct >= 50 }) || resolvePlan("PRO", "monthly");
    const issued = issueSignedLicense({
      tier: plan.tier,
      durationDays: plan.duration_days,
      maxDevices: plan.max_devices,
      hwid,
    });
    const buyerEmail = (detail.buyer && detail.buyer.email) || "";
    const buyerName = (detail.buyer && `${detail.buyer.name || ""} ${detail.buyer.surname || ""}`.trim()) || "";
    if (buyerEmail) {
      await recordDefenderPurchase({ email: buyerEmail, tier: plan.tier, licenseId: issued.license_id || "", expiresYmd: issued.expires_ymd || "" });
    }
    const mailRes = issued.ok && buyerEmail
      ? await sendDefenderLicenseEmail({ to: buyerEmail, customerName: buyerName, plan, issued, paymentRef: detail.paymentId || "" })
      : { ok: false, skipped: true };

    const keyBlock = issued.ok
      ? `<code style="display:block;padding:14px;background:#050811;color:#10b981;border-radius:10px;word-break:break-all;font-size:15px;">${escapeHtml(issued.license_key)}</code>`
      : `<p style="color:#fbbf24;">Ödeme alındı (Ref: ${escapeHtml(detail.paymentId)}). Lisans imzalama anahtarı eklendiğinde anahtarınız e-posta ile iletilecektir.</p>`;

    res.setHeader("Content-Type", "text/html; charset=utf-8");
    return res.status(200).send(`<!doctype html><html lang="tr"><head><meta charset="utf-8"><title>Ghost Defender — Lisansınız Hazır</title></head><body style="font-family:system-ui,sans-serif;background:#050811;color:#eef3fb;display:grid;place-items:center;min-height:100vh;padding:20px;"><div style="max-width:640px;background:#0e1629;border:1px solid #1c2b4a;border-radius:16px;padding:28px;"><h1 style="margin-top:0;color:#10b981;">Ödeme Başarılı</h1><p>Paket: <strong>${escapeHtml(plan.name)} (${escapeHtml(plan.cycle_label)})</strong> — ${plan.max_devices} Cihaz</p>${keyBlock}${mailRes.ok ? `<p style="color:#38bdf8;font-size:13px;">Lisans anahtarınız <strong>${escapeHtml(buyerEmail)}</strong> adresine de gönderildi.</p>` : ""}<a href="/" style="display:inline-block;margin-top:14px;color:#38bdf8;">&larr; Ana Sayfaya Dön</a></div></body></html>`);
  } catch (err) {
    return res.status(500).send(`Webhook error: ${escapeHtml(err.message || err)}`);
  }
};
