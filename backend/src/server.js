// ===== Risk-Based MFA Server (Password + TOTP + Email OTP) =====

import express from "express";
import dotenv from "dotenv";
import cors from "cors";
import pkg from "pg";
import bcrypt from "bcryptjs";
import speakeasy from "speakeasy";
import QRCode from "qrcode";
import jwt from "jsonwebtoken";
import crypto from "crypto";
import sss from "shamirs-secret-sharing";
import nodemailer from "nodemailer";

dotenv.config();
const { Pool } = pkg;
const app = express();
app.use(express.json());
app.use(cors());
app.use(express.static("public"));

// PostgreSQL config
const pool = new Pool({
  user: process.env.PGUSER,
  host: process.env.PGHOST,
  database: process.env.PGDATABASE,
  password: process.env.PGPASSWORD,
  port: process.env.PGPORT,
});

const JWT_SECRET = process.env.JWT_SECRET;
const AES_SECRET_KEY = process.env.AES_SECRET_KEY;
if (!AES_SECRET_KEY || AES_SECRET_KEY.length !== 32)
  console.warn("⚠️ AES_SECRET_KEY must be 32 chars long (256-bit)");

// AES helpers
function encryptAes(text) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv("aes-256-cbc", Buffer.from(AES_SECRET_KEY), iv);
  let enc = cipher.update(text, "utf8", "hex");
  enc += cipher.final("hex");
  return iv.toString("hex") + ":" + enc;
}
function decryptAes(enc) {
  const [ivHex, content] = enc.split(":");
  const iv = Buffer.from(ivHex, "hex");
  const decipher = crypto.createDecipheriv("aes-256-cbc", Buffer.from(AES_SECRET_KEY), iv);
  let dec = decipher.update(content, "hex", "utf8");
  dec += decipher.final("utf8");
  return dec;
}

// Email transporter
const mailer = nodemailer.createTransport({
  service: "gmail",
  auth: { user: process.env.EMAIL_USER, pass: process.env.EMAIL_PASS },
});
async function sendEmailOTP(email, otp) {
  await mailer.sendMail({
    from: `"SecureAuth" <${process.env.EMAIL_USER}>`,
    to: email,
    subject: "High-Risk Login Verification Code",
    html: `<h2>High-Risk Login Attempt</h2>
           <p>We detected a login from an unusual location.</p>
           <p><b>Your OTP: ${otp}</b></p>
           <p>This code expires in 5 minutes.</p>`,
  });
}

// Initialize DB
async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users(
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      totp_secret_encrypted TEXT,
      last_latitude DOUBLE PRECISION,
      last_longitude DOUBLE PRECISION,
      created_at TIMESTAMP DEFAULT now()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS secret_shares(
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      share_index INT,
      share_text TEXT,
      created_at TIMESTAMP DEFAULT now()
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS email_otps(
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      otp VARCHAR(10),
      expires_at TIMESTAMP,
      used BOOLEAN DEFAULT false
    );
  `);
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS last_risk VARCHAR(20)`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS login_attempts(
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      risk_level VARCHAR(20),
      latitude DOUBLE PRECISION,
      longitude DOUBLE PRECISION,
      distance_km DOUBLE PRECISION,
      success BOOLEAN,
      login_time TIMESTAMP DEFAULT now()
    );
  `);
  console.log("✅ Database ready");
}
initDB().catch(console.error);

// Register
app.post("/api/register", async (req, res) => {
  try {
    const { email, password, latitude, longitude } = req.body;
    if (!email || !password) return res.status(400).json({ error: "Missing fields" });
    const hash = await bcrypt.hash(password, 10);

    const secret = speakeasy.generateSecret({ length: 20 });
    const encrypted = encryptAes(secret.base32);
    const userRes = await pool.query(
      `INSERT INTO users(email,password_hash,totp_secret_encrypted,last_latitude,last_longitude)
       VALUES($1,$2,$3,$4,$5) RETURNING id`,
      [email, hash, encrypted, latitude, longitude]
    );
    const userId = userRes.rows[0].id;

    const shares = sss.split(Buffer.from(encrypted), { shares: 3, threshold: 2 });
    for (let i = 0; i < shares.length; i++)
      await pool.query(`INSERT INTO secret_shares(user_id,share_index,share_text) VALUES($1,$2,$3)`,
        [userId, i + 1, shares[i].toString("hex")]);

    const qr = await QRCode.toDataURL(secret.otpauth_url);
    res.json({ qrImage: qr, message: "Account created" });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Registration failed" });
  }
});

// Login password
app.post("/api/login-password", async (req, res) => {
  try {
    const { email, password } = req.body;
    const r = await pool.query("SELECT * FROM users WHERE email=$1", [email]);
    if (r.rowCount === 0) return res.status(400).json({ error: "Invalid user" });
    const u = r.rows[0];
    const ok = await bcrypt.compare(password, u.password_hash);
    if (!ok) return res.status(401).json({ error: "Invalid password" });
    res.json({ success: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Server error" });
  }
});

// Distance helper
function haversine(lat1, lon1, lat2, lon2) {
  if (!lat1 || !lon1 || !lat2 || !lon2) return 0;
  const R = 6371;
  const dLat = ((lat2 - lat1) * Math.PI) / 180;
  const dLon = ((lon2 - lon1) * Math.PI) / 180;
  const a = Math.sin(dLat / 2) ** 2 +
    Math.cos(lat1 * Math.PI / 180) *
    Math.cos(lat2 * Math.PI / 180) *
    Math.sin(dLon / 2) ** 2;
  return R * (2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a)));
}

// Helper to record login attempt
async function recordLoginAttempt(userId, risk, lat, lon, dist, success) {
  await pool.query(
    `INSERT INTO login_attempts(user_id,risk_level,latitude,longitude,distance_km,success) VALUES($1,$2,$3,$4,$5,$6)`,
    [userId, risk, lat || null, lon || null, dist || null, success]
  );
}

// Login TOTP + Risk check
app.post("/api/login-totp", async (req, res) => {
  try {
    const { email, token, latitude, longitude } = req.body;
    const userRes = await pool.query("SELECT * FROM users WHERE email=$1", [email]);
    if (!userRes.rowCount) return res.status(404).json({ error: "User not found" });
    const u = userRes.rows[0];

    // reconstruct encrypted secret
    const sharesRes = await pool.query("SELECT share_text FROM secret_shares WHERE user_id=$1 LIMIT 2", [u.id]);
    if (sharesRes.rowCount < 2) return res.status(400).json({ error: "Not enough secret shares" });
    const recovered = sss.combine(sharesRes.rows.map(s => Buffer.from(s.share_text, "hex")));
    const decryptedSecret = decryptAes(recovered.toString());

    const verified = speakeasy.totp.verify({
      secret: decryptedSecret, encoding: "base32", token, window: 1,
    });

    const dist = haversine(u.last_latitude, u.last_longitude, latitude, longitude);
    let risk = "LOW";
    if (dist > 50) risk = dist > 500 ? "HIGH" : "MEDIUM";
    const distVal = dist ? parseFloat(dist.toFixed(2)) : null;

    if (!verified) {
      await recordLoginAttempt(u.id, risk, latitude, longitude, distVal, false);
      return res.json({ verified: false, message: "Invalid TOTP", risk_level: risk, distance_km: dist.toFixed(2) });
    }

    if (risk === "HIGH") {
      await recordLoginAttempt(u.id, risk, latitude, longitude, distVal, false);
      const otp = Math.floor(100000 + Math.random() * 900000).toString();
      const expires = new Date(Date.now() + 5 * 60000);
      await pool.query(`INSERT INTO email_otps(user_id,otp,expires_at) VALUES($1,$2,$3)`, [u.id, otp, expires]);
      await sendEmailOTP(u.email, otp);
      return res.json({ verified: false, require_email_otp: true, message: "High-risk login — email OTP sent" });
    }

    await pool.query("UPDATE users SET last_latitude=$1,last_longitude=$2,last_risk=$3 WHERE id=$4",
      [latitude, longitude, risk, u.id]);
    await recordLoginAttempt(u.id, risk, latitude, longitude, distVal, true);
    const jwtToken = jwt.sign({ userId: u.id, email: u.email }, JWT_SECRET, { expiresIn: "1h" });
    res.json({ verified: true, jwt_token: jwtToken, risk_level: risk, distance_km: dist.toFixed(2) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Server error" });
  }
});

// Verify email OTP
app.post("/api/verify-email-otp", async (req, res) => {
  try {
    const { email, otp } = req.body;
    const u = await pool.query("SELECT id FROM users WHERE email=$1", [email]);
    if (!u.rowCount) return res.status(404).json({ error: "User not found" });
    const userId = u.rows[0].id;
    const r = await pool.query(
      `SELECT * FROM email_otps WHERE user_id=$1 AND otp=$2 AND used=false AND expires_at>now()`,
      [userId, otp]
    );
    if (!r.rowCount) return res.status(400).json({ error: "Invalid or expired OTP" });
    await pool.query("UPDATE email_otps SET used=true WHERE id=$1", [r.rows[0].id]);
    await pool.query("UPDATE users SET last_risk=$1 WHERE id=$2", ["HIGH", userId]);
    await recordLoginAttempt(userId, "HIGH", null, null, null, true);
    const token = jwt.sign({ userId, email }, JWT_SECRET, { expiresIn: "1h" });
    res.json({ success: true, jwt_token: token });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Server error" });
  }
});

// Login attempts (for dashboard)
app.get("/api/login-attempts", async (req, res) => {
  try {
    const auth = req.headers.authorization;
    if (!auth) return res.status(401).json({ error: "Missing token" });
    const token = auth.split(" ")[1];
    const decoded = jwt.verify(token, JWT_SECRET);
    const limit = Math.min(parseInt(req.query.limit) || 5, 20);
    const r = await pool.query(
      `SELECT risk_level, latitude, longitude, distance_km, success, login_time
       FROM login_attempts WHERE user_id=$1 ORDER BY login_time DESC LIMIT $2`,
      [decoded.userId, limit]
    );
    res.json({ attempts: r.rows });
  } catch {
    res.status(401).json({ error: "Invalid token" });
  }
});

// Profile
app.get("/api/profile", async (req, res) => {
  try {
    const auth = req.headers.authorization;
    if (!auth) return res.status(401).json({ error: "Missing token" });
    const token = auth.split(" ")[1];
    const decoded = jwt.verify(token, JWT_SECRET);
    const r = await pool.query("SELECT * FROM users WHERE id=$1", [decoded.userId]);
    if (!r.rowCount) return res.status(404).json({ error: "User not found" });
    res.json({ user: r.rows[0] });
  } catch {
    res.status(401).json({ error: "Invalid token" });
  }
});

app.get("/api/health", (_, res) => res.json({ status: "ok" }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`✅ Server running on port ${PORT}`));
