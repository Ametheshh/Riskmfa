/**
 * Risk-Based MFA Server
 * Multi-factor authentication system with risk-based verification
 */

import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import config from './config/config.js';
import { initDatabase } from './database/database.js';
import logger from './utils/logger.js';
import { errorHandler, notFoundHandler } from './middleware/errorHandler.js';

// Route imports
import authRoutes from './routes/authRoutes.js';
import loginRoutes from './routes/loginRoutes.js';
import userRoutes from './routes/userRoutes.js';

const app = express();

// ===== Security Middleware =====
app.use(helmet());
app.use(cors({
  origin: process.env.CORS_ORIGIN || '*',
  credentials: true,
}));

// ===== Body Parser Middleware =====
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ limit: '10mb', extended: true }));

// ===== Static Files =====
app.use(express.static('public'));

// ===== API Routes =====
app.use('/api/auth', authRoutes);
app.use('/api/login', loginRoutes);
app.use('/api/user', userRoutes);

// ===== Error Handling =====
app.use(notFoundHandler);
app.use(errorHandler);

// ===== Server Initialization =====
async function startServer() {
  try {
    // Initialize database
    await initDatabase();

    // Start server
    const PORT = config.port;
    app.listen(PORT, () => {
      logger.info(`✅ Server running on port ${PORT}`, {
        environment: config.nodeEnv,
        timestamp: new Date().toISOString(),
      });
    });
  } catch (error) {
    logger.error('❌ Failed to start server', {
      error: error.message,
      stack: error.stack,
    });
    process.exit(1);
  }
}

// Handle unhandled promise rejections
process.on('unhandledRejection', (reason, promise) => {
  logger.error('Unhandled Rejection', {
    reason: reason?.message || String(reason),
    promise,
  });
});

// Handle uncaught exceptions
process.on('uncaughtException', (error) => {
  logger.error('Uncaught Exception', {
    error: error.message,
    stack: error.stack,
  });
  process.exit(1);
});

// Start the server
startServer();

export default app;
