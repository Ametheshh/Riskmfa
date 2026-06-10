import pkg from 'pg';
import config from '../config/config.js';
import logger from '../utils/logger.js';

const { Pool } = pkg;

const pool = new Pool(config.database);

pool.on('error', (err) => {
  logger.error('Unexpected error on idle client', { error: err.message });
});

export const initDatabase = async () => {
  try {
    // Create users table
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users(
        id SERIAL PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        totp_secret_encrypted TEXT,
        last_latitude DOUBLE PRECISION,
        last_longitude DOUBLE PRECISION,
        last_risk VARCHAR(20) DEFAULT 'LOW',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );
    `);

    // Create indexes for better performance
    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
    `);

    // Create secret_shares table
    await pool.query(`
      CREATE TABLE IF NOT EXISTS secret_shares(
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        share_index INT NOT NULL,
        share_text TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_secret_shares_user_id ON secret_shares(user_id);
    `);

    // Create email_otps table
    await pool.query(`
      CREATE TABLE IF NOT EXISTS email_otps(
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        otp VARCHAR(10) NOT NULL,
        expires_at TIMESTAMP NOT NULL,
        used BOOLEAN DEFAULT false,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_email_otps_user_id ON email_otps(user_id);
    `);

    // Create login_attempts table
    await pool.query(`
      CREATE TABLE IF NOT EXISTS login_attempts(
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        risk_level VARCHAR(20) NOT NULL,
        latitude DOUBLE PRECISION,
        longitude DOUBLE PRECISION,
        distance_km DOUBLE PRECISION,
        success BOOLEAN DEFAULT false,
        login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      );
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_login_attempts_user_id ON login_attempts(user_id);
      CREATE INDEX IF NOT EXISTS idx_login_attempts_login_time ON login_attempts(login_time);
    `);

    logger.info('✅ Database initialized successfully');
  } catch (error) {
    logger.error('❌ Database initialization failed', { error: error.message });
    throw error;
  }
};

export const getPool = () => pool;

export default pool;
