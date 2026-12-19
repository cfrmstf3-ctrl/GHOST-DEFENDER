const { checkSameEmailEntitlement } = require("../_lib/entitlements");

module.exports = async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.status(204).end();

  let email = "";
  let coupon = "";
  if (req.method === "POST") {
    const body = typeof req.body === "string" ? JSON.parse(req.body || "{}") : req.body || {};
    email = String(body.email || "");
    coupon = String(body.coupon_code || "");
  } else {
    email = String((req.query && req.query.email) || "");
    coupon = String((req.query && req.query.coupon) || "");
  }

  const out = await checkSameEmailEntitlement(email, coupon);
  return res.status(200).json(out);
};
