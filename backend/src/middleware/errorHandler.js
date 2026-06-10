import logger from '../utils/logger.js';

export const errorHandler = (err, req, res, next) => {
  logger.error('Request error', {
    message: err.message,
    path: req.path,
    method: req.method,
    stack: err.stack,
  });

  // Default error
  const status = err.status || 500;
  const message = err.message || 'Internal Server Error';

  res.status(status).json({
    error: message,
    status,
    ...(process.env.NODE_ENV === 'development' && { stack: err.stack }),
  });
};

export const notFoundHandler = (req, res) => {
  res.status(404).json({
    error: 'Route not found',
    path: req.path,
  });
};

export default { errorHandler, notFoundHandler };
