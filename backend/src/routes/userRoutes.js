import express from 'express';
import { getPool } from '../database/database.js';
import { verifyJWT } from '../middleware/authMiddleware.js';
import logger from '../utils/logger.js';

const router = express.Router();
const pool = getPool();

router.get('/profile', verifyJWT, async (req, res, next) => {
  try {
    const { userId } = req.user;

    const userResult = await pool.query(
      'SELECT id, email, last_latitude, last_longitude, last_risk, created_at, updated_at FROM users WHERE id = $1',
      [userId]
    );

    if (userResult.rowCount === 0) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.json({
      success: true,
      user: userResult.rows[0],
    });
  } catch (error) {
    logger.error('Profile fetch error', { error: error.message });
    next(error);
  }
});

router.get('/login-attempts', verifyJWT, async (req, res, next) => {
  try {
    const { userId } = req.user;
    const limit = Math.min(parseInt(req.query.limit) || 10, 100);
    const offset = Math.min(parseInt(req.query.offset) || 0, 10000);

    const attemptsResult = await pool.query(
      `SELECT risk_level, latitude, longitude, distance_km, success, login_time
       FROM login_attempts
       WHERE user_id = $1
       ORDER BY login_time DESC
       LIMIT $2 OFFSET $3`,
      [userId, limit, offset]
    );

    // Get total count
    const countResult = await pool.query(
      'SELECT COUNT(*) FROM login_attempts WHERE user_id = $1',
      [userId]
    );

    res.json({
      success: true,
      attempts: attemptsResult.rows,
      total: parseInt(countResult.rows[0].count),
      limit,
      offset,
    });
  } catch (error) {
    logger.error('Login attempts fetch error', { error: error.message });
    next(error);
  }
});

router.get('/health', (req, res) => {
  res.json({
    status: 'ok',
    timestamp: new Date().toISOString(),
  });
});

export default router;
