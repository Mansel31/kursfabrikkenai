"use strict";

const path = require("path");
const crypto = require("crypto");
const express = require("express");
const cookieParser = require("cookie-parser");
const jwt = require("jsonwebtoken");
const Stripe = require("stripe");
const sqlite3 = require("sqlite3").verbose();

const app = express();

/**
 * Webhook må ha RAW body. Defineres før urlencoded.
 */
app.post("/webhook", express.raw({ type: "application/json" }), async (req, res) => {
  try {
    const STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY;
    const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET;

    if (!STRIPE_SECRET_KEY || !STRIPE_SECRET_KEY.startsWith("sk_")) {
      return res.status(500).send("Server misconfigured: STRIPE_SECRET_KEY missing");
    }
    if (!STRIPE_WEBHOOK_SECRET || !STRIPE_WEBHOOK_SECRET.startsWith("whsec_")) {
      // Lokalt kan du kjøre uten webhook-secret; i live bør den settes.
      return res.status(200).send("ok (no webhook secret set)");
    }

    const stripe = Stripe(STRIPE_SECRET_KEY);
    const sig = req.headers["stripe-signature"];
    const event = stripe.webhooks.constructEvent(req.body, sig, STRIPE_WEBHOOK_SECRET);

    if (process.env.NODE_ENV !== "production") {
      console.log("✅ Webhook mottatt:", event.type);
    }

    if (event.type === "checkout.session.completed") {
      const session = event.data.object;
      const paid = session.payment_status === "paid";
      const email =
        normalizeEmail(session.customer_details?.email) ||
        normalizeEmail(session.customer_email);

      if (paid && email) {
        await upsertPurchase({ email, courseId: "course1" });
      }
    }

    return res.status(200).send("ok");
  } catch (err) {
    console.error("Webhook error:", err.message);
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }
});

app.use(cookieParser());
app.use(express.static(__dirname));
app.use(express.urlencoded({ extended: true }));

// Bra å ha i prod bak proxy (Cloudflare/Nginx). Skader ikke lokalt.
app.set("trust proxy", 1);

// ===========================
// KONFIG
// ===========================
const BRAND = "Kursfabrikken AI";

const COURSE1 = {
  id: "course1",
  name: "Kurs 1: Lag og selg nettkurs",
  priceNok: 249,
};

const PORT = Number(process.env.PORT || 3000);
const PUBLIC_BASE_URL = process.env.PUBLIC_BASE_URL || `http://localhost:${PORT}`;

const STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY; // sk_test_... / sk_live_...
const JWT_SECRET = process.env.JWT_SECRET;

if (!STRIPE_SECRET_KEY || !STRIPE_SECRET_KEY.startsWith("sk_")) {
  console.log("❌ Mangler STRIPE_SECRET_KEY (miljøvariabel).");
  process.exit(1);
}
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.log("❌ Mangler JWT_SECRET (miljøvariabel). Må være lang (minst 32 tegn).");
  process.exit(1);
}

const stripe = Stripe(STRIPE_SECRET_KEY);

// ===========================
// DB (SQLite)
// ===========================
const db = new sqlite3.Database(path.join(__dirname, "kursfabrikken.db"));

db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS purchases (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL,
      course_id TEXT NOT NULL,
      access_code TEXT NOT NULL,
      created_at TEXT NOT NULL
    )
  `);
  db.run(`CREATE INDEX IF NOT EXISTS idx_purchases_email_course ON purchases(email, course_id)`);
});

function nowIso() {
  return new Date().toISOString();
}

function normalizeEmail(email) {
  return String(email || "").trim().toLowerCase();
}

function generateAccessCode() {
  const raw = crypto.randomBytes(6).toString("hex").toUpperCase();
  return `KFAI-${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
}

function upsertPurchase({ email, courseId }) {
  return new Promise((resolve, reject) => {
    const e = normalizeEmail(email);
    if (!e) return reject(new Error("Missing email"));

    db.get(
      `SELECT id, access_code FROM purchases WHERE email=? AND course_id=? ORDER BY id DESC LIMIT 1`,
      [e, courseId],
      (err, row) => {
        if (err) return reject(err);

        if (row?.access_code) {
          return resolve({ email: e, courseId, accessCode: row.access_code, existed: true });
        }

        const accessCode = generateAccessCode();
        db.run(
          `INSERT INTO purchases (email, course_id, access_code, created_at) VALUES (?,?,?,?)`,
          [e, courseId, accessCode, nowIso()],
          (err2) => {
            if (err2) return reject(err2);
            resolve({ email: e, courseId, accessCode, existed: false });
          }
        );
      }
    );
  });
}

// ===========================
// AUTH (cookie/JWT)
// ===========================
function signAccessToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: "365d" });
}

function readAccessToken(req) {
  const token = req.cookies?.access;
  if (!token) return null;
  try {
    return jwt.verify(token, JWT_SECRET);
  } catch {
    return null;
  }
}

function hasCourseAccess(req, courseId) {
  const a = readAccessToken(req);
  return Boolean(a?.paid && a?.course === courseId && a?.email);
}

function setAccessCookie(res, { email, courseId }) {
  const isProd = process.env.NODE_ENV === "production";
  res.cookie("access", signAccessToken({ paid: true, course: courseId, email }), {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    maxAge: 365 * 24 * 60 * 60 * 1000,
    secure: isProd // prod krever https
  });
}

// ===========================
// ROUTES: HTML-filer
// ===========================
app.get("/", (req, res) => res.sendFile(path.join(__dirname, "index.html")));
app.get("/les-mer", (req, res) => res.sendFile(path.join(__dirname, "les-mer.html")));
app.get("/kjop", (req, res) => res.sendFile(path.join(__dirname, "kjop.html")));

app.get("/kurs", (req, res) => {
  if (!hasCourseAccess(req, "course1")) return res.redirect("/login");
  res.sendFile(path.join(__dirname, "kurs.html"));
});

app.get("/loggut", (req, res) => {
  res.clearCookie("access", { path: "/" });
  res.redirect("/");
});

// ===========================
// LOGIN (e-post + tilgangskode)
// ===========================
app.get("/login", (req, res) => {
  const err = req.query?.e ? String(req.query.e) : "";
  res.setHeader("content-type", "text/html; charset=utf-8");
  res.send(`<!doctype html>
<html lang="no"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>${BRAND} – Logg inn</title><link rel="icon" href="data:,">
<style>
body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto;background:#0b0b0b;color:#fff}
.wrap{max-width:720px;margin:0 auto;padding:28px 18px}
.card{border:1px solid rgba(255,255,255,.14);border-radius:18px;padding:18px;background:rgba(255,255,255,.04)}
label{display:block;font-weight:900;margin:14px 0 6px}
input{width:100%;padding:12px;border-radius:12px;border:1px solid rgba(255,255,255,.18);background:rgba(0,0,0,.25);color:#fff}
.row{display:flex;gap:10px;flex-wrap:wrap;margin-top:14px}
.btn{display:inline-flex;align-items:center;justify-content:center;padding:12px 16px;border-radius:12px;font-weight:900;
border:1px solid rgba(255,255,255,.25);text-decoration:none;color:#fff;background:transparent;cursor:pointer}
.primary{background:#f59e0b;color:#000;border-color:transparent}
.muted{opacity:.85;line-height:1.6}
.err{margin-top:12px;color:#ffb4b4;font-weight:900}
</style></head>
<body><div class="wrap"><div class="card">
<h1 style="margin:0 0 10px;">Logg inn for å fortsette kurset</h1>
<p class="muted" style="margin:0 0 14px;">Skriv inn e-post + tilgangskoden du fikk etter betaling.</p>
<form method="POST" action="/login">
<label>E-post</label><input name="email" type="email" required placeholder="din@epost.no"/>
<label>Tilgangskode</label><input name="code" type="text" required placeholder="KFAI-XXXX-XXXX-XXXX"/>
<div class="row">
<button class="btn primary" type="submit">Logg inn</button>
<a class="btn" href="/kjop">Kjøp tilgang</a>
<a class="btn" href="/">Til forsiden</a>
</div></form>
${err ? `<div class="err">Feil: ${err.replaceAll("<","&lt;")}</div>` : ``}
</div></div></body></html>`);
});

app.post("/login", (req, res) => {
  const email = normalizeEmail(req.body.email);
  const code = String(req.body.code || "").trim();

  if (!email || !code) return res.redirect("/login?e=Mangler%20e-post%20eller%20kode");

  db.get(
    `SELECT access_code FROM purchases WHERE email=? AND course_id=? ORDER BY id DESC LIMIT 1`,
    [email, "course1"],
    (err, row) => {
      if (err) return res.redirect("/login?e=DB-feil");
      if (!row) return res.redirect("/login?e=Fant%20ingen%20kj%C3%B8p%20p%C3%A5%20denne%20e-posten");
      if (row.access_code !== code) return res.redirect("/login?e=Feil%20tilgangskode");

      setAccessCookie(res, { email, courseId: "course1" });
      res.redirect("/kurs");
    }
  );
});

// ===========================
// STRIPE CHECKOUT
// ===========================
app.post("/checkout-course-1", async (req, res) => {
  try {
    const session = await stripe.checkout.sessions.create({
      mode: "payment",

      // Start med card. Vipps kan legges til senere når aktivert i Stripe.
      payment_method_types: ["card"],

      line_items: [
        {
          price_data: {
            currency: "nok",
            product_data: { name: COURSE1.name },
            unit_amount: COURSE1.priceNok * 100
          },
          quantity: 1
        }
      ],

      success_url: `${PUBLIC_BASE_URL}/velkommen?session_id={CHECKOUT_SESSION_ID}`,
      cancel_url: `${PUBLIC_BASE_URL}/kjop`
    });

    res.redirect(303, session.url);
  } catch (err) {
    console.error("Stripe error:", err);
    res.status(500).send("Noe gikk galt ved opprettelse av betaling.");
  }
});

// ===========================
// VELKOMMEN: verifiser + lagre tilgangskode
// ===========================
app.get("/velkommen", async (req, res) => {
  const sessionId = req.query.session_id;
  if (!sessionId) return res.redirect("/");

  try {
    const session = await stripe.checkout.sessions.retrieve(sessionId);
    const paid = session.payment_status === "paid";

    const email =
      normalizeEmail(session.customer_details?.email) ||
      normalizeEmail(session.customer_email);

    if (!paid) return res.redirect("/kjop");
    if (!email) {
      res.setHeader("content-type", "text/html; charset=utf-8");
      return res.send(`<h1>Mangler e-post</h1><p>Stripe returnerte ikke e-post.</p><p><a href="/kjop">Tilbake</a></p>`);
    }

    const p = await upsertPurchase({ email, courseId: "course1" });
    setAccessCookie(res, { email: p.email, courseId: "course1" });

    res.setHeader("content-type", "text/html; charset=utf-8");
    res.send(`<!doctype html>
<html lang="no"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${BRAND} – Velkommen</title><link rel="icon" href="data:,">
<style>
body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto;background:#0b0b0b;color:#fff}
.wrap{max-width:900px;margin:0 auto;padding:28px 18px}
.card{border:1px solid rgba(255,255,255,.14);border-radius:18px;padding:18px;background:rgba(255,255,255,.04)}
.btn{display:inline-flex;align-items:center;justify-content:center;padding:12px 16px;border-radius:12px;
font-weight:900;border:1px solid rgba(255,255,255,.25);text-decoration:none;color:#fff;margin-right:10px}
.primary{background:#f59e0b;color:#000;border-color:transparent}
.muted{opacity:.85;line-height:1.6}
code{display:inline-block;padding:6px 10px;border-radius:10px;background:rgba(0,0,0,.35);border:1px solid rgba(255,255,255,.14)}
</style></head>
<body><div class="wrap"><div class="card">
<h1 style="margin:0 0 10px;">Betaling fullført ✅</h1>
<p class="muted" style="margin:0 0 14px;">Tilgangen er aktivert for <strong>${p.email}</strong>.</p>
<p class="muted" style="margin:0 0 10px;"><strong>Viktig:</strong> Lagre denne tilgangskoden for innlogging senere:</p>
<p style="margin:0 0 14px;"><code>${p.accessCode}</code></p>
<div>
<a class="btn primary" href="/kurs">Gå til kurset</a>
<a class="btn" href="/login">Logg inn senere</a>
<a class="btn" href="/">Til forsiden</a>
</div>
</div></div></body></html>`);
  } catch (err) {
    console.error("Stripe retrieve error:", err);
    res.status(500).send("Kunne ikke hente betalingsstatus fra Stripe.");
  }
});

// ===========================
// START
// ===========================
app.listen(PORT, () => {
  console.log(`✅ Klar: http://localhost:${PORT}`);
  console.log(`✅ PUBLIC_BASE_URL: ${PUBLIC_BASE_URL}`);
});
