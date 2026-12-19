/**
 * Cross-Product Same-Email %50 Discount Verifier for Ghost Defender.
 *
 * Checks if the buyer's email owns an active Ghost Detection Pro purchase via:
 *   1) Ghost Detection Billing API (`GHOST_DETECTION_API_ORIGIN/api/bundle/check-email`)
 *   2) Ghost Detection Firebase Firestore (`ghost-detection-2413b/bundle_entitlements/{sha256(email)}`)
 *   3) Ghost Defender Firebase Firestore (`ghost-defender-6e91f/bundle_entitlements/{sha256(email)}`)
 *   4) Optional manual coupon (`GDEF50-XXXX-XXXXXXXX`) or Ghost Detection key (`GP2-...`)
 */

const crypto = require("crypto");

const DETECTION_API_ORIGIN = (process.env.GHOST_DETECTION_API_ORIGIN || "https://ghost-detection-pro.vercel.app").replace(/\/+$/, "");
const DETECTION_FB_PROJECT = process.env.GHOST_DETECTION_FIREBASE_PROJECT || "ghost-detection-2413b";
const DEFENDER_FB_PROJECT = process.env.GHOST_DEFENDER_FIREBASE_PROJECT || "ghost-defender-6e91f";

function normalizeEmail(raw) {
  return String(raw || "").trim().toLowerCase();
}

function emailHash(raw) {
  const clean = normalizeEmail(raw);
  if (!clean || !clean.includes("@")) return "";
  return crypto.createHash("sha256").update(clean).digest("hex");
}

function isValidManualCode(raw) {
  const c = String(raw || "").trim().toUpperCase();
  return /^GDEF50-[A-Z0-9]{4}-[A-F0-9]{8}$/.test(c) || /^GP2?-[A-Z0-9_-]{12,}$/.test(c);
}

async function checkSameEmailEntitlement(email, manualCode = "") {
  if (isValidManualCode(manualCode)) {
    return { ok: true, eligible: true, discount_pct: 50, source: "coupon" };
  }

  const clean = normalizeEmail(email);
  const hash = emailHash(clean);
  if (!hash) {
    return { ok: true, eligible: false, discount_pct: 0, source: "none" };
  }

  // 0) Optional VIP / manual test allowlist
  const vipRaw = String(process.env.GHOST_BUNDLE_VIP_EMAILS || "");
  if (vipRaw && vipRaw.split(",").map(normalizeEmail).includes(clean)) {
    return { ok: true, eligible: true, discount_pct: 50, source: "vip_list" };
  }

  // 1) Direct Firestore REST lookup on Ghost Detection project (`ghost-detection-2413b`)
  for (const proj of [DETECTION_FB_PROJECT, DEFENDER_FB_PROJECT]) {
    try {
      const r = await fetch(
        `https://firestore.googleapis.com/v1/projects/${proj}/databases/(default)/documents/bundle_entitlements/${hash}`
      );
      if (r.ok) {
        const doc = await r.json();
        const tier = (doc && doc.fields && doc.fields.tier && doc.fields.tier.stringValue) || "PRO";
        return { ok: true, eligible: true, discount_pct: 50, tier, source: `firestore:${proj}` };
      }
    } catch {}
  }

  // 2) Fallback: query Ghost Detection's serverless check-email endpoint
  try {
    const r = await fetch(`${DETECTION_API_ORIGIN}/api/bundle/check-email?email=${encodeURIComponent(clean)}`);
    if (r.ok) {
      const j = await r.json();
      if (j && j.eligible) {
        return { ok: true, eligible: true, discount_pct: 50, tier: j.tier || "PRO", source: "detection_api" };
      }
    }
  } catch {}

  return { ok: true, eligible: false, discount_pct: 0, source: "none" };
}

async function recordDefenderPurchase({ email, tier, licenseId, expiresYmd }) {
  const hash = emailHash(email);
  if (!hash) return { ok: false };
  try {
    const headers = { "Content-Type": "application/json" };
    if (process.env.FIREBASE_DEFENDER_REST_AUTH_TOKEN) {
      headers.Authorization = `Bearer ${process.env.FIREBASE_DEFENDER_REST_AUTH_TOKEN}`;
    }
    const r = await fetch(
      `https://firestore.googleapis.com/v1/projects/${DEFENDER_FB_PROJECT}/databases/(default)/documents/defender_licenses/${hash}`,
      {
        method: "PATCH",
        headers,
        body: JSON.stringify({
          fields: {
            product: { stringValue: "GHOST_DEFENDER" },
            tier: { stringValue: String(tier || "PRO").toUpperCase() },
            license_id: { stringValue: String(licenseId || "") },
            expires_ymd: { stringValue: String(expiresYmd || "") },
            updated_at: { stringValue: new Date().toISOString() },
          },
        }),
      }
    );
    return { ok: r.ok };
  } catch {
    return { ok: false };
  }
}

module.exports = { normalizeEmail, emailHash, isValidManualCode, checkSameEmailEntitlement, recordDefenderPurchase };
