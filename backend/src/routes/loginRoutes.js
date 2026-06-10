import express from 'express';
import bcrypt from 'bcryptjs';
import speakeasy from 'speakeasy';
import jwt from 'jsonwebtoken';
import sss from 'shamirs-secret-sharing';
import { getPool } from '../database/database.js';
import { encryptAes, decryptAes } from '../utils/encryption.js';
import { calculateDistance, calculateRiskLevel } from '../utils/geolocation.js';
import { isValidOTP, isValidTOTPToken, isValidCoordinates } from '../utils/validators.js';
import config from '../config/config.js';
import logger from '../utils/logger.js';
import { sendEmailOTP } from '../services/emailService.js';

const router = express.Router();
const pool = getPool();

router.post('/login-password', async (req, res, next) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    const userResult = await pool.query('SELECT * FROM users WHERE email = $1', [email]);

    if (userResult.rowCount === 0) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const user = userResult.rows[0];
    const isPasswordValid = await bcrypt.compare(password, user.password_hash);

    if (!isPasswordValid) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    logger.info('Password verification successful', { email });
    res.json({ success: true, message: 'Password verified' });
  } catch (error) {
    logger.error('Login password error', { error: error.message });
    next(error);
  }
});

router.post('/login-totp', async (req, res, next) => {
  try {
    const { email, token, latitude, longitude } = req.body;

    if (!email || !token) {
      return res.status(400).json({ error: 'Email and TOTP token are required' });
    }

    if (!isValidTOTPToken(token)) {
      return res.status(400).json({ error: 'Invalid TOTP format' });
    }

    const userResult = await pool.query('SELECT * FROM users WHERE email = $1', [email]);

    if (userResult.rowCount === 0) {
      return res.status(404).json({ error: 'User not found' });
    }

    const user = userResult.rows[0];

    // Reconstruct TOTP secret from Shamir's shares
    const sharesResult = await pool.query(
      'SELECT share_text FROM secret_shares WHERE user_id = $1 LIMIT 2',
      [user.id]
    );

    if (sharesResult.rowCount < 2) {
      return res.status(400).json({ error: 'Secret recovery failed' });
    }

    const recovered = sss.combine(
      sharesResult.rows.map((row) => Buffer.from(row.share_text, 'hex'))
    );

    const decryptedSecret = decryptAes(recovered.toString());

    // Verify TOTP token
    const isTokenValid = speakeasy.totp.verify({
      secret: decryptedSecret,
      encoding: 'base32',
      token,
      window: 1,
    });

    // Calculate risk based on geolocation
    let distance = 0;
    let riskLevel = 'LOW';

    if (
      latitude &&
      longitude &&
      isValidCoordinates(latitude, longitude) &&
      user.last_latitude &&
      user.last_longitude
    ) {
      distance = calculateDistance(
        user.last_latitude,
        user.last_longitude,
        latitude,
        longitude
      );
      riskLevel = calculateRiskLevel(distance, config.risk);
    }

    const distanceKm = distance ? parseFloat(distance.toFixed(2)) : null;

    // Log failed attempt
    if (!isTokenValid) {
      await pool.query(
        `INSERT INTO login_attempts(user_id, risk_level, latitude, longitude, distance_km, success)
         VALUES($1, $2, $3, $4, $5, false)`,
        [user.id, riskLevel, latitude || null, longitude || null, distanceKm]
      );

      logger.warn('Failed TOTP verification', { email, riskLevel });
      return res.json({
        verified: false,
        message: 'Invalid TOTP token',
        riskLevel,
        distanceKm,
      });
    }

    // If high-risk login, require email OTP
    if (riskLevel === 'HIGH') {
      const otp = Math.floor(100000 + Math.random() * 900000).toString();
      const expiresAt = new Date(Date.now() + config.risk.otpExpiryMinutes * 60000);

      await pool.query(
        `INSERT INTO email_otps(user_id, otp, expires_at) VALUES($1, $2, $3)`,
        [user.id, otp, expiresAt]
      );

      await sendEmailOTP(user.email, otp);

      await pool.query(
        `INSERT INTO login_attempts(user_id, risk_level, latitude, longitude, distance_km, success)
         VALUES($1, $2, $3, $4, $5, false)`,
        [user.id, riskLevel, latitude || null, longitude || null, distanceKm]
      );

      logger.warn('High-risk login detected, email OTP sent', {
        email,
        riskLevel,
        distanceKm,
      });

      return res.json({
        verified: false,
        requireEmailOtp: true,
        message: 'High-risk login detected. Email OTP sent for verification.',
        riskLevel,
        distanceKm,
      });
    }

    // Update user location and risk level
    await pool.query(
      `UPDATE users SET last_latitude = $1, last_longitude = $2, last_risk = $3, updated_at = CURRENT_TIMESTAMP
       WHERE id = $4`,
      [latitude || null, longitude || null, riskLevel, user.id]
    );

    // Log successful attempt
    await pool.query(
      `INSERT INTO login_attempts(user_id, risk_level, latitude, longitude, distance_km, success)
       VALUES($1, $2, $3, $4, $5, true)`,
      [user.id, riskLevel, latitude || null, longitude || null, distanceKm]
    );

    // Generate JWT token
    const jwtToken = jwt.sign(
      { userId: user.id, email: user.email },
      config.jwt.secret,
      { expiresIn: config.jwt.expiresIn }
    );

    logger.info('User logged in successfully', { email, riskLevel });

    res.json({
      verified: true,
      jwtToken,
      message: 'Login successful',
      riskLevel,
      distanceKm,
    });
  } catch (error) {
    logger.error('Login TOTP error', { error: error.message });
    next(error);
  }
});

router.post('/verify-email-otp', async (req, res, next) => {
  try {
    const { email, otp } = req.body;

    if (!email || !otp) {
      return res.status(400).json({ error: 'Email and OTP are required' });
    }

    if (!isValidOTP(otp)) {
      return res.status(400).json({ error: 'Invalid OTP format' });
    }

    const userResult = await pool.query('SELECT id FROM users WHERE email = $1', [email]);

    if (userResult.rowCount === 0) {
      return res.status(404).json({ error: 'User not found' });
    }

    const userId = userResult.rows[0].id;

    // Check OTP validity
    const otpResult = await pool.query(
      `SELECT * FROM email_otps 
       WHERE user_id = $1 AND otp = $2 AND used = false AND expires_at > CURRENT_TIMESTAMP
       ORDER BY created_at DESC LIMIT 1`,
      [userId, otp]
    );

    if (otpResult.rowCount === 0) {
      logger.warn('Invalid or expired OTP attempt', { email });
      return res.status(400).json({ error: 'Invalid or expired OTP' });
    }

    // Mark OTP as used
    await pool.query('UPDATE email_otps SET used = true WHERE id = $1', [
      otpResult.rows[0].id,
    ]);

    // Update user
    await pool.query(
      `UPDATE users SET last_risk = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2`,
      ['HIGH', userId]
    );

    // Log successful high-risk login
    await pool.query(
      `INSERT INTO login_attempts(user_id, risk_level, success)
       VALUES($1, 'HIGH', true)`,
      [userId]
    );

    // Generate JWT token
    const jwtToken = jwt.sign(
      { userId, email },
      config.jwt.secret,
      { expiresIn: config.jwt.expiresIn }
    );

    logger.info('High-risk login completed with email OTP', { email });

    res.json({
      success: true,
      message: 'Email OTP verified successfully',
      jwtToken,
    });
  } catch (error) {
    logger.error('Email OTP verification error', { error: error.message });
    next(error);
  }
});

export default router;
