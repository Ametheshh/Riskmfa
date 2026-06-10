import express from "express";
import cors from "cors";
import bodyParser from "body-parser";
import pkg from "pg";
import bcrypt from 'bcryptjs';
import speakeasy from "speakeasy";
import QRCode from "qrcode";
import dotenv from "dotenv";
import path from "path";
import { fileURLToPath } from "url";

dotenv.config();
const { Pool } = pkg;
const app = express();
app.use(cors());
app.use(bodyParser.json());

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
app.use(express.static(path.join(__dirname, "../public")));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

// ✅ Initialize database
async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      secret TEXT NOT NULL,
      latitude DOUBLE PRECISION,
      longitude DOUBLE PRECISION,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);
  console.log("✅ Database ready");
}
initDB();

// ✅ Register user
app.post("/api/register", async (req, res) => {
  try {
    const { email, password } = req.body;
    const hashed = await bcrypt.hash(password, 10);
    const secret = speakeasy.generateSecret({ name: `AdaptiveMFA(${email})` });
    await pool.query(
      "INSERT INTO users(email,password_hash,secret,latitude,longitude) VALUES($1,$2,$3,$4,$5)",
      [email, hashed, secret.base32, 0, 0]
    );
    res.json({ qr: secret.otpauth_url });
  } catch (err) {
    console.error("Register error:", err);
    res.status(400).json({ message: "Registration failed" });
  }
});

// ✅ Step 1 - Password Verification
app.post("/api/login-password", async (req, res) => {
  try {
    const { email, password } = req.body;
    const result = await pool.query("SELECT * FROM users WHERE email=$1", [email]);
    if (!result.rows.length)
      return res.status(400).json({ message: "User not found" });
    const user = result.rows[0];
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(400).json({ message: "Invalid credentials" });
    res.json({ success: true });
  } catch (err) {
    console.error("Login error:", err);
    res.status(500).json({ message: "Server error" });
  }
});

// ✅ Step 2 - Verify TOTP
app.post("/api/login-totp", async (req, res) => {
  try {
    const { email, token } = req.body;
    const result = await pool.query("SELECT * FROM users WHERE email=$1", [email]);
    if (!result.rows.length)
      return res.status(400).json({ message: "User not found" });
    const user = result.rows[0];
    const verified = speakeasy.totp.verify({
      secret: user.secret,
      encoding: "base32",
      token,
      window: 1,
    });
    if (!verified)
      return res.status(400).json({ message: "Invalid authentication code" });
    res.json({ success: true });
  } catch (err) {
    console.error("TOTP error:", err);
    res.status(500).json({ message: "Server error" });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`✅ Server running on port ${PORT}`));
