require('dotenv').config();
const crypto = require('crypto');

// Generate default secrets if not provided
const generateSecret = (length = 32) => {
  return crypto.randomBytes(length).toString('hex');
};

module.exports = {
  // Trial settings
  TRIAL_DAYS: parseInt(process.env.TRIAL_DAYS) || 7,
  
  // Security settings
  JWT_SECRET: process.env.JWT_SECRET || generateSecret(64),
  SECRET_SALT: process.env.SECRET_SALT || generateSecret(32),
  ADMIN_KEY: process.env.ADMIN_KEY || 'admin123',
  
  // Server settings
  PORT: process.env.PORT || 3001,
  NODE_ENV: process.env.NODE_ENV || 'development',
  
  // CORS settings
  ALLOWED_ORIGINS: process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(',') : [
    'http://localhost:3000',
    'https://localhost:3000',
    'app://localhost'  // For Electron apps
  ],
  
  // Rate limiting
  RATE_LIMIT_WINDOW_MS: parseInt(process.env.RATE_LIMIT_WINDOW_MS) || 60000, // 1 minute
  RATE_LIMIT_MAX_REQUESTS: parseInt(process.env.RATE_LIMIT_MAX_REQUESTS) || 10,
  
  // Database settings
  MONGODB_URL: process.env.MONGODB_URL || 'mongodb://localhost:27017/options-analyzer-licenses',
  DATABASE_TYPE: process.env.DATABASE_TYPE || 'mongodb', // mongodb or sqlite
  
  // Logging
  LOG_LEVEL: process.env.LOG_LEVEL || 'info',
  
  // Feature flags
  ENABLE_HARDWARE_BINDING: process.env.ENABLE_HARDWARE_BINDING !== 'false',
  ENABLE_VALIDATION_LOGGING: process.env.ENABLE_VALIDATION_LOGGING !== 'false',
  ENABLE_AUTO_CLEANUP: process.env.ENABLE_AUTO_CLEANUP !== 'false',
  
  // License validation settings
  MAX_VALIDATION_FAILURES: parseInt(process.env.MAX_VALIDATION_FAILURES) || 5,
  VALIDATION_COOLDOWN_MINUTES: parseInt(process.env.VALIDATION_COOLDOWN_MINUTES) || 5,
  
  // Application info
  APP_NAME: process.env.APP_NAME || 'Options Analyzer',
  APP_VERSION: process.env.APP_VERSION || '1.0.0',
  SERVER_VERSION: '1.0.0'
};
