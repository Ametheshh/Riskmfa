import express from 'express';
import bcrypt from 'bcryptjs';
import speakeasy from 'speakeasy';
import QRCode from 'qrcode';
import sss from 'shamirs-secret-sharing';
import { getPool } from '../database/database.js';
import { encryptAes } from '../utils/encryption.js';
import { isValidEmail, isStrongPassword } from '../utils/validators.js';
import logger from '../utils/logger.js';

const router = express.Router();
const pool = getPool();

router.post('/register', async (req, res, next) => {
  try {
    const { email, password, latitude, longitude } = req.body;

    // Validation
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    if (!isValidEmail(email)) {
      return res.status(400).json({ error: 'Invalid email format' });
    }

    if (!isStrongPassword(password)) {
      return res.status(400).json({
        error:
          'Password must be at least 8 characters with uppercase, lowercase, number, and special character',
      });
    }

    // Check if user already exists
    const existingUser = await pool.query('SELECT id FROM users WHERE email = $1', [
      email,
    ]);

    if (existingUser.rowCount > 0) {
      return res.status(409).json({ error: 'Email already registered' });
    }

    // Hash password
    const passwordHash = await bcrypt.hash(password, 10);

    // Generate TOTP secret
    const secret = speakeasy.generateSecret({ length: 20 });
    const encryptedSecret = encryptAes(secret.base32);

    // Create user
    const userResult = await pool.query(
      `INSERT INTO users(email, password_hash, totp_secret_encrypted, last_latitude, last_longitude)
       VALUES($1, $2, $3, $4, $5)
       RETURNING id`,
      [email, passwordHash, encryptedSecret, latitude || null, longitude || null]
    );

    const userId = userResult.rows[0].id;

    // Split secret into Shamir's shares (3 shares, threshold 2)
    const shares = sss.split(Buffer.from(encryptedSecret), {
      shares: 3,
      threshold: 2,
    });

    for (let i = 0; i < shares.length; i++) {
      await pool.query(
        `INSERT INTO secret_shares(user_id, share_index, share_text)
         VALUES($1, $2, $3)`,
        [userId, i + 1, shares[i].toString('hex')]
      );
    }

    // Generate QR code
    const qrImage = await QRCode.toDataURL(secret.otpauth_url);

    logger.info('User registered successfully', { email, userId });

    res.status(201).json({
      success: true,
      message: 'Account created. Scan the QR code with your authenticator app.',
      qrImage,
      userId,
    });
  } catch (error) {
    logger.error('Registration error', { error: error.message });
    next(error);
  }
});

export default router;
