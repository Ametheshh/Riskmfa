import dotenv from 'dotenv';
import 'dotenv-expand/config.js';

dotenv.config();

// Validate required environment variables
const requiredEnvVars = [
  'PGHOST',
  'PGUSER',
  'PGDATABASE',
  'PGPASSWORD',
  'PGPORT',
  'JWT_SECRET',
  'EMAIL_USER',
  'EMAIL_PASS',
  'AES_SECRET_KEY',
];

requiredEnvVars.forEach((envVar) => {
  if (!process.env[envVar]) {
    throw new Error(`Missing required environment variable: ${envVar}`);
  }
});

// Validate AES key length
if (process.env.AES_SECRET_KEY.length !== 32) {
  throw new Error('AES_SECRET_KEY must be exactly 32 characters (256-bit)');
}

export const config = {
  port: parseInt(process.env.PORT, 10) || 3000,
  nodeEnv: process.env.NODE_ENV || 'development',
  
  // Database config
  database: {
    user: process.env.PGUSER,
    host: process.env.PGHOST,
    database: process.env.PGDATABASE,
    password: process.env.PGPASSWORD,
    port: parseInt(process.env.PGPORT, 10),
    max: 20,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 2000,
  },
  
  // Security config
  jwt: {
    secret: process.env.JWT_SECRET,
    expiresIn: '1h',
  },
  
  email: {
    service: 'gmail',
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
  
  encryption: {
    aesSecretKey: process.env.AES_SECRET_KEY,
    algorithm: 'aes-256-cbc',
  },
  
  // Risk-based MFA thresholds
  risk: {
    lowThreshold: 50, // km
    highThreshold: 500, // km
    otpExpiryMinutes: 5,
  },
  
  // Rate limiting
  rateLimit: {
    windowMs: 15 * 60 * 1000, // 15 minutes
    maxAttempts: 5, // max attempts per window
  },
};

export default config;
