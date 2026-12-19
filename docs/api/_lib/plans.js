/**
 * Ghost Defender — Billing Plans & Pricing Catalog
 * Automatically applies %50 OFF whenever the buyer's email owns Ghost Detection Pro
 * (same-email Firebase/API entitlement check) or provides a valid GDEF50-/GP2- code.
 */

const PLANS = {
  STD: {
    tier: "STD",
    name: "Ghost Defender Bireysel / KOBİ",
    tagline: "Tek bilgisayar için Ring-0 + Ring-3 7/24 siber güvenlik kalkanı",
    max_devices: 1,
    popular: false,
    features: [
      "1 cihaz (Windows / Linux / Android)",
      "7/24 5 birimli Otonom Polis Devriyesi",
      "Ransomware Canary & Otomatik Rollback",
      "3.806+ çevrimdışı tehdit istihbaratı IOC",
    ],
    cycles: {
      monthly: { label: "Aylık", duration_days: 31, price_try: 490, price_usd: 15, recurring: true },
      yearly: { label: "Yıllık (%20 İndirim)", duration_days: 365, price_try: 4700, price_usd: 144, recurring: true },
    },
  },
  PRO: {
    tier: "PRO",
    name: "Ghost Defender Pro",
    tagline: "Mağaza ve işletmeler için tam EDR + çekirdek koruması",
    max_devices: 5,
    popular: true,
    features: [
      "5 cihaza kadar kurumsal EDR kalkanı",
      "InfoStealer & Kimlik Bilgisi + LSASS Koruması",
      "WFP / eBPF Canlı Ağ DGA & JA3 Engelleme",
      "Ghost Detection Pro ile Zero-Touch tam uyum",
    ],
    cycles: {
      monthly: { label: "Aylık", duration_days: 31, price_try: 990, price_usd: 29, recurring: true },
      yearly: { label: "Yıllık (%20 İndirim)", duration_days: 365, price_try: 9500, price_usd: 279, recurring: true },
    },
  },
  ENT: {
    tier: "ENT",
    name: "Ghost Defender Kurumsal",
    tagline: "Çoklu şube ve yüksek güvenlikli bilgisayar filoları",
    max_devices: 25,
    popular: false,
    features: [
      "25 cihaza kadar merkezi lisans",
      "BYOVD zafiyetli sürücü engelleme (1.918 imza)",
      "Öncelikli Ed25519 tehdit güncellemesi & SLA",
      "KVKK 6698 yerel sıfır-telemetri uyumluluğu",
    ],
    cycles: {
      monthly: { label: "Aylık", duration_days: 31, price_try: 2990, price_usd: 89, recurring: true },
      yearly: { label: "Yıllık (%20 İndirim)", duration_days: 365, price_try: 28700, price_usd: 850, recurring: true },
    },
  },
  LFT: {
    tier: "LFT",
    name: "Ghost Defender Ömür Boyu",
    tagline: "Abonelik olmadan tek seferlik kalıcı Pro lisans",
    max_devices: 10,
    popular: false,
    features: [
      "10 cihaza kadar ömür boyu geçerli lisans",
      "Tek seferlik ödeme — yenileme ücreti yok",
      "Tüm Ring-0 / Ring-3 EDR & Anti-Ransomware özellikleri",
      "Ücretsiz 1.x / 2.x güvenlik güncellemeleri",
    ],
    cycles: {
      lifetime: { label: "Tek Seferlik (Ömür Boyu)", duration_days: 36500, price_try: 19900, price_usd: 590, recurring: false },
    },
  },
};

function resolvePlan(tierRaw, cycleRaw, opts = {}) {
  const tier = String(tierRaw || "PRO").trim().toUpperCase();
  const plan = PLANS[tier];
  if (!plan) return null;
  const fallbackCycle = tier === "LFT" ? "lifetime" : "monthly";
  const cycle = String(cycleRaw || fallbackCycle).trim().toLowerCase();
  const spec = plan.cycles[cycle];
  if (!spec) return null;
  const half = Boolean(opts && opts.halfOff);
  return {
    tier: plan.tier,
    name: half ? `${plan.name} (%50 Ghost Detection İndirimi)` : plan.name,
    max_devices: plan.max_devices,
    cycle,
    cycle_label: spec.label,
    duration_days: spec.duration_days,
    original_price_try: spec.price_try,
    original_price_usd: spec.price_usd,
    price_try: half ? Math.round(spec.price_try * 0.5) : spec.price_try,
    price_usd: half ? Math.round(spec.price_usd * 0.5) : spec.price_usd,
    discount_pct: half ? 50 : 0,
    recurring: spec.recurring,
  };
}

module.exports = { PLANS, resolvePlan };
