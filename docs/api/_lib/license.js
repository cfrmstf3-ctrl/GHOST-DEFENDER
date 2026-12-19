/**
 * Ed25519 GD2 License Key Signer for Ghost Defender (zero npm dependencies).
 * Format: GD2-<TIER>-<YYYYMMDD>-<NN>D-<ID6>-<SIGNATURE_BASE32_103>
 *
 * Security: 32-byte Ed25519 private seed is read ONLY from
 *   process.env.GHOST_DEFENDER_LICENSE_PRIVATE_KEY_HEX (or GHOST_LICENSE_PRIVATE_KEY_HEX).
 */

const crypto = require("crypto");

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

function base32EncodeNoPad(buf) {
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < buf.length; i++) {
    value = (value << 8) | buf[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

function formatYmdUtc(dateObj) {
  const y = dateObj.getUTCFullYear();
  const m = String(dateObj.getUTCMonth() + 1).padStart(2, "0");
  const d = String(dateObj.getUTCDate()).padStart(2, "0");
  return `${y}${m}${d}`;
}

function issueSignedLicense({
  tier,
  durationDays,
  maxDevices,
  hwid = "",
  privateKeyHex = process.env.GHOST_DEFENDER_LICENSE_PRIVATE_KEY_HEX || process.env.GHOST_LICENSE_PRIVATE_KEY_HEX || "",
}) {
  const seedHex = String(privateKeyHex || "").trim();
  if (!/^[0-9a-fA-F]{64}$/.test(seedHex)) {
    return { ok: false, error: "GHOST_DEFENDER_LICENSE_PRIVATE_KEY_HEX ortam degiskeni tanimli degil." };
  }
  const cleanTier = String(tier || "PRO").toUpperCase();
  const expiryYmd =
    cleanTier === "LFT" || Number(durationDays) >= 36000
      ? "20991231"
      : formatYmdUtc(new Date(Date.now() + Number(durationDays || 31) * 86400 * 1000));
  const licId = crypto.randomBytes(3).toString("hex").toUpperCase();
  const bind = String(hwid || "").replace(/\s+/g, "").toUpperCase() || "*";
  const devs = String(Number(maxDevices || 1)).padStart(2, "0");
  const payload = Buffer.from(`GD2|${cleanTier}|${expiryYmd}|${devs}|${licId}|${bind}`, "utf8");

  const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seedHex, "hex")]);
  const keyObj = crypto.createPrivateKey({ key: pkcs8Der, format: "der", type: "pkcs8" });
  const sig = crypto.sign(null, payload, keyObj);
  const sigB32 = base32EncodeNoPad(sig);
  const key = `GD2-${cleanTier}-${expiryYmd}-${devs}D-${licId}-${sigB32}`;

  return {
    ok: true,
    license_key: key,
    tier: cleanTier,
    expires_ymd: expiryYmd,
    max_devices: Number(maxDevices || 1),
    license_id: licId,
  };
}

module.exports = { issueSignedLicense };
