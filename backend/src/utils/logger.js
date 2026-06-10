import fs from 'fs';
import path from 'path';

const LOG_DIR = 'logs';

// Ensure logs directory exists
if (!fs.existsSync(LOG_DIR)) {
  fs.mkdirSync(LOG_DIR);
}

const getTimestamp = () => new Date().toISOString();

const log = (level, message, data = {}) => {
  const logEntry = {
    timestamp: getTimestamp(),
    level,
    message,
    ...data,
  };
  
  const logString = JSON.stringify(logEntry);
  
  // Console output
  console[level === 'error' ? 'error' : 'log'](logString);
  
  // File output
  const logFile = path.join(LOG_DIR, `${level}.log`);
  fs.appendFileSync(logFile, logString + '\n');
};

export const logger = {
  info: (message, data) => log('info', message, data),
  warn: (message, data) => log('warn', message, data),
  error: (message, data) => log('error', message, data),
  debug: (message, data) => log('debug', message, data),
};

export default logger;
