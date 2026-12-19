/**
 * Ghost Defender Payment Providers: iyzico (TRY + Taksit) + Stripe (USD).
 * Zero external npm packages (native Node.js crypto + fetch).
 */

const crypto = require("crypto");

function providerStatus() {
  return {
    iyzico_ready: Boolean(process.env.IYZICO_API_KEY && process.env.IYZICO_SECRET_KEY),
    stripe_ready: Boolean(process.env.STRIPE_SECRET_KEY),
    license_signer_ready: /^[0-9a-fA-F]{64}$/.test(
      String(process.env.GHOST_DEFENDER_LICENSE_PRIVATE_KEY_HEX || process.env.GHOST_LICENSE_PRIVATE_KEY_HEX || "").trim()
    ),
    email_delivery_ready: Boolean(process.env.RESEND_API_KEY),
  };
}

function iyzicoBaseUrl() {
  return (process.env.IYZICO_BASE_URL || "https://sandbox-api.iyzipay.com").replace(/\/+$/, "");
}

function iyzicoAuthHeader(uriPath, bodyStr) {
  const apiKey = process.env.IYZICO_API_KEY;
  const secretKey = process.env.IYZICO_SECRET_KEY;
  const randomKey = `${Date.now()}${crypto.randomBytes(4).toString("hex")}`;
  const signature = crypto
    .createHmac("sha256", secretKey)
    .update(randomKey + uriPath + bodyStr)
    .digest("hex");
  const authStr = `apiKey:${apiKey}&randomKey:${randomKey}&signature:${signature}`;
  return {
    Authorization: `IYZWSv2 ${Buffer.from(authStr, "utf8").toString("base64")}`,
    "x-iyzi-rnd": randomKey,
    "Content-Type": "application/json",
  };
}

async function createIyzicoCheckout({ plan, email, customerName, hwid, siteOrigin, buyerIp }) {
  const uriPath = "/payment/iyzipos/checkoutform/initialize/auth/ecom";
  const convId = `GD2|${plan.tier}|${plan.cycle}|${String(hwid || "*").slice(0, 32)}|${plan.discount_pct || 0}`;
  const priceStr = Number(plan.price_try).toFixed(2);
  const nameParts = String(customerName || "Ghost Defender Musteri").trim().split(/\s+/);
  const firstName = nameParts[0] || "Musteri";
  const lastName = nameParts.slice(1).join(" ") || "Yetkilisi";

  const payload = {
    locale: "tr",
    conversationId: convId,
    price: priceStr,
    paidPrice: priceStr,
    currency: "TRY",
    basketId: `GD-${Date.now()}`,
    paymentGroup: "SUBSCRIPTION",
    callbackUrl: `${siteOrigin}/api/webhook/iyzico`,
    enabledInstallments: [1, 2, 3, 6, 9, 12],
    buyer: {
      id: `U-${Date.now()}`,
      name: firstName,
      surname: lastName,
      gsmNumber: "+905000000000",
      email: email || "musteri@ornek.com",
      identityNumber: "11111111110",
      registrationAddress: "Turkiye",
      ip: buyerIp || "85.34.78.112",
      city: "Istanbul",
      country: "Turkey",
    },
    shippingAddress: { contactName: `${firstName} ${lastName}`, city: "Istanbul", country: "Turkey", address: "Dijital Lisans Teslimati" },
    billingAddress: { contactName: `${firstName} ${lastName}`, city: "Istanbul", country: "Turkey", address: "Dijital Lisans Teslimati" },
    basketItems: [
      {
        id: `GD-${plan.tier}-${plan.cycle}`,
        name: `${plan.name} (${plan.cycle_label})`,
        category1: "Siber Guvenlik Yazilimi",
        itemType: "VIRTUAL",
        price: priceStr,
      },
    ],
  };

  const bodyStr = JSON.stringify(payload);
  const res = await fetch(`${iyzicoBaseUrl()}${uriPath}`, {
    method: "POST",
    headers: iyzicoAuthHeader(uriPath, bodyStr),
    body: bodyStr,
  });
  const data = await res.json();
  if (data.status !== "success") {
    return { ok: false, error: data.errorMessage || "iyzico checkout baslatilamadi" };
  }
  return { ok: true, provider: "iyzico", checkout_url: data.paymentPageUrl, token: data.token };
}

async function retrieveIyzicoCheckout(token) {
  const uriPath = "/payment/iyzipos/checkoutform/auth/ecom/detail";
  const bodyStr = JSON.stringify({ locale: "tr", token });
  const res = await fetch(`${iyzicoBaseUrl()}${uriPath}`, {
    method: "POST",
    headers: iyzicoAuthHeader(uriPath, bodyStr),
    body: bodyStr,
  });
  return res.json();
}

async function createStripeCheckout({ plan, email, customerName, hwid, siteOrigin }) {
  const secret = process.env.STRIPE_SECRET_KEY;
  const params = new URLSearchParams();
  const isSub = Boolean(plan.recurring);
  params.append("mode", isSub ? "subscription" : "payment");
  params.append("success_url", `${siteOrigin}/?payment=success&provider=stripe&session_id={CHECKOUT_SESSION_ID}#fiyatlandirma`);
  params.append("cancel_url", `${siteOrigin}/?payment=cancelled#fiyatlandirma`);
  if (email) params.append("customer_email", email);

  params.append("line_items[0][quantity]", "1");
  params.append("line_items[0][price_data][currency]", "usd");
  params.append("line_items[0][price_data][unit_amount]", String(Math.round(Number(plan.price_usd) * 100)));
  params.append("line_items[0][price_data][product_data][name]", `${plan.name} (${plan.cycle_label})`);
  params.append("line_items[0][price_data][product_data][description]", `${plan.max_devices} cihaz Ring-0/Ring-3 EDR lisansi`);
  if (isSub) {
    params.append("line_items[0][price_data][recurring][interval]", plan.cycle === "yearly" ? "year" : "month");
  }

  params.append("metadata[tier]", plan.tier);
  params.append("metadata[cycle]", plan.cycle);
  params.append("metadata[hwid]", String(hwid || ""));
  params.append("metadata[customer_name]", String(customerName || ""));
  params.append("metadata[discount_pct]", String(plan.discount_pct || 0));

  const res = await fetch("https://api.stripe.com/v1/checkout/sessions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${secret}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: params.toString(),
  });
  const data = await res.json();
  if (!res.ok || !data.url) {
    return { ok: false, error: (data.error && data.error.message) || "Stripe checkout baslatilamadi" };
  }
  return { ok: true, provider: "stripe", checkout_url: data.url, session_id: data.id };
}

function verifyStripeSignature(rawBody, sigHeader, secret, toleranceSec = 300) {
  if (!sigHeader || !secret) return false;
  const parts = {};
  for (const seg of String(sigHeader).split(",")) {
    const [k, v] = seg.split("=");
    if (k && v) parts[k.trim()] = parts[k.trim()] ? [].concat(parts[k.trim()], v.trim()) : [v.trim()];
  }
  const ts = Number((parts.t || [])[0]);
  const sigs = parts.v1 || [];
  if (!ts || !sigs.length || Math.abs(Math.floor(Date.now() / 1000) - ts) > toleranceSec) return false;
  const expected = crypto.createHmac("sha256", secret).update(`${ts}.${rawBody}`, "utf8").digest("hex");
  const expBuf = Buffer.from(expected, "hex");
  return sigs.some((s) => {
    try {
      const sb = Buffer.from(s, "hex");
      return sb.length === expBuf.length && crypto.timingSafeEqual(sb, expBuf);
    } catch {
      return false;
    }
  });
}

module.exports = {
  providerStatus,
  createIyzicoCheckout,
  retrieveIyzicoCheckout,
  createStripeCheckout,
  verifyStripeSignature,
};
