/**
 * Automatic License Delivery Mailer for Ghost Defender (Resend HTTP API — zero npm deps).
 */

function escapeHtml(s) {
  return String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

async function sendDefenderLicenseEmail({ to, customerName, plan, issued, paymentRef = "" }) {
  const apiKey = process.env.RESEND_API_KEY;
  if (!apiKey || !to || !String(to).includes("@") || !issued || !issued.ok) {
    return { ok: false, skipped: true };
  }
  const from = process.env.GHOST_DEFENDER_MAIL_FROM || process.env.GHOST_MAIL_FROM || "Ghost Defender <onboarding@resend.dev>";
  const expiryLabel =
    issued.expires_ymd === "20991231"
      ? "Ömür Boyu"
      : `${issued.expires_ymd.slice(6, 8)}.${issued.expires_ymd.slice(4, 6)}.${issued.expires_ymd.slice(0, 4)}`;

  const html = `
  <div style="font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#050811;color:#eef3fb;padding:28px;">
    <div style="max-width:620px;margin:0 auto;background:#0e1629;border:1px solid #1c2b4a;border-radius:16px;padding:28px;">
      <h1 style="margin:0 0 8px;font-size:22px;color:#38bdf8;">Ghost Defender Lisansınız Hazır</h1>
      <p style="margin:0 0 18px;color:#cbd5e1;font-size:15px;">Merhaba <strong>${escapeHtml(customerName || "Değerli Kullanıcımız")}</strong>, ödemeniz onaylandı.</p>
      <div style="background:#050811;border:1px solid #1c2b4a;border-radius:12px;padding:16px;margin-bottom:18px;">
        <div style="font-size:12px;color:#8b9bb8;text-transform:uppercase;margin-bottom:6px;">İmzalı Ghost Defender Lisans Anahtarınız (GD2)</div>
        <div style="font-family:Consolas,monospace;font-size:14px;color:#10b981;word-break:break-all;font-weight:700;">${escapeHtml(issued.license_key)}</div>
      </div>
      <table style="width:100%;border-collapse:collapse;font-size:14px;color:#cbd5e1;">
        <tr><td style="padding:6px 0;color:#8b9bb8;">Paket</td><td style="text-align:right;"><strong>${escapeHtml(plan.name)} (${escapeHtml(plan.cycle_label)})</strong></td></tr>
        <tr><td style="padding:6px 0;color:#8b9bb8;">Cihaz Limiti</td><td style="text-align:right;"><strong>${Number(issued.max_devices)} Cihaz</strong></td></tr>
        <tr><td style="padding:6px 0;color:#8b9bb8;">Geçerlilik</td><td style="text-align:right;"><strong>${escapeHtml(expiryLabel)}</strong></td></tr>
        ${paymentRef ? `<tr><td style="padding:6px 0;color:#8b9bb8;">Ödeme Ref</td><td style="text-align:right;">${escapeHtml(paymentRef)}</td></tr>` : ""}
      </table>
    </div>
  </div>`;

  try {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({ from, to: [String(to).trim()], subject: `Ghost Defender Lisans Anahtarınız (${plan.name})`, html }),
    });
    const data = await res.json();
    return res.ok ? { ok: true, id: data.id } : { ok: false, error: data.message || "resend_error" };
  } catch (err) {
    return { ok: false, error: String(err.message || err) };
  }
}

module.exports = { sendDefenderLicenseEmail };
