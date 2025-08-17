const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const { body, validationResult } = require('express-validator');
const { RateLimiterMemory } = require('rate-limiter-flexible');
require('dotenv').config();

const MongoLicenseDatabase = require('./database-mongodb');
const config = require('./config');

const app = express();
const db = new MongoLicenseDatabase();

// Security middleware
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-hashes'"],
      scriptSrcAttr: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
    },
  },
}));
app.use(cors({
  origin: process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(',') : [
    'http://localhost:3000',
    'http://127.0.0.1:3000',
    'http://127.0.0.1:3002',
    'http://localhost:3002',
    'http://localhost:3001',
    'http://127.0.0.1:3001'
  ],
  credentials: true
}));
app.use(express.json({ limit: '10mb' }));

// Rate limiting
const rateLimiter = new RateLimiterMemory({
  keyGenerator: (req) => req.ip,
  points: 10, // 10 requests
  duration: 60, // per 60 seconds
});

const authLimiter = new RateLimiterMemory({
  keyGenerator: (req) => req.ip,
  points: 5, // 5 requests
  duration: 300, // per 5 minutes for auth endpoints
});

// Middleware to check rate limits
const checkRateLimit = (limiter) => async (req, res, next) => {
  // Bypass rate limiting for localhost/admin requests
  const clientIP = req.ip || req.connection.remoteAddress || req.socket.remoteAddress;
  const isLocalhost = clientIP === '127.0.0.1' || clientIP === '::1' || clientIP === 'localhost' || clientIP === '::ffff:127.0.0.1';
  
  if (isLocalhost) {
    console.log('Rate limit bypassed for localhost admin:', clientIP);
    return next();
  }
  
  try {
    await limiter.consume(req.ip);
    next();
  } catch (rejRes) {
    res.status(429).json({
      success: false,
      message: 'Too many requests. Please try again later.',
      retryAfter: Math.round(rejRes.msBeforeNext / 1000)
    });
  }
};

// Generate secure license key
function generateLicenseKey() {
  return crypto.randomBytes(32).toString('hex').toUpperCase();
}

// Generate hardware signature
function generateHardwareSignature(machineId, additionalData = '') {
  const combined = `${machineId}-${additionalData}-${config.SECRET_SALT}`;
  return crypto.createHash('sha256').update(combined).digest('hex');
}

// Verify JWT token
function verifyToken(token) {
  try {
    return jwt.verify(token, config.JWT_SECRET);
  } catch (error) {
    return null;
  }
}

// Serve static files (admin dashboard)
app.use(express.static(__dirname, {
  index: false // Disable automatic index.html serving
}));

// Serve admin dashboard
app.get('/', (req, res) => {
  const path = require('path');
  const filePath = path.join(__dirname, 'index.html');
  console.log('Serving admin dashboard from:', filePath);
  res.sendFile(filePath);
});

app.get('/admin', (req, res) => {
  const path = require('path');
  const filePath = path.join(__dirname, 'index.html');
  console.log('Serving admin dashboard from:', filePath);
  res.sendFile(filePath);
});

// Health check endpoint
app.get('/health', (req, res) => {
  res.json({ 
    success: true, 
    message: 'Options Analyzer License Server is running',
    timestamp: new Date().toISOString(),
    version: '1.0.0'
  });
});

// Generate new trial license
app.post('/api/license/trial', 
  checkRateLimit(authLimiter),
  [
    body('machineId').optional().isLength({ min: 10, max: 200 }).withMessage('Invalid machine ID'),
    body('appVersion').optional().isLength({ min: 1, max: 50 }),
    body('userAgent').optional().isLength({ min: 1, max: 500 }),
    body('licenseType').optional().isIn(['trial', 'full', 'extended']),
    body('customDays').optional().isInt({ min: 1, max: 365 })
  ],
  async (req, res) => {
    try {
      // Check admin authentication
      const adminKey = req.headers['x-admin-key'];
      const isAdminRequest = adminKey === (process.env.ADMIN_KEY || 'admin-key-2024-options-analyzer-secure-access-token-xyz789');
      
      // Validate request
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).json({
          success: false,
          message: 'Invalid request data',
          errors: errors.array()
        });
      }

      const { 
        machineId, 
        appVersion = '1.0.0', 
        userAgent = 'Options Analyzer',
        licenseType = 'trial',
        customDays
      } = req.body;
      
      // If machineId provided, check if machine already has a license
      if (machineId) {
        const existingLicense = await db.getLicenseByMachineId(machineId);
        if (existingLicense) {
          return res.json({
            success: true,
            licenseKey: existingLicense.license_key,
            expiryDate: existingLicense.expiry_date,
            daysRemaining: Math.max(0, Math.ceil((new Date(existingLicense.expiry_date) - new Date()) / (1000 * 60 * 60 * 24))),
            isExisting: true
          });
        }
      }

      // Generate new license
      const licenseKey = generateLicenseKey();
      const hardwareSignature = machineId ? generateHardwareSignature(machineId, appVersion) : 'unbound';
      
      // Calculate expiry date based on license type
      let daysToAdd = config.TRIAL_DAYS; // Default 7 days
      if (customDays && isAdminRequest) {
        daysToAdd = customDays;
      } else if (licenseType === 'full') {
        daysToAdd = 365; // 1 year
      } else if (licenseType === 'extended') {
        daysToAdd = 30; // 30 days
      }
      
      const expiryDate = new Date();
      expiryDate.setDate(expiryDate.getDate() + daysToAdd);

      // Store in database
      const licenseData = {
        license_key: licenseKey,
        machine_id: machineId || null,
        hardware_signature: hardwareSignature,
        app_version: appVersion,
        user_agent: userAgent + (isAdminRequest ? ' [Admin Generated]' : ''),
        expiry_date: expiryDate.toISOString(),
        created_at: new Date().toISOString(),
        last_validated: machineId ? new Date().toISOString() : null,
        validation_count: machineId ? 1 : 0,
        status: 'active',
        metadata: {
          admin_generated: isAdminRequest,
          license_type: licenseType,
          is_bound: !!machineId
        }
      };

      // Use appropriate database method
      if (machineId) {
        await db.createLicense(licenseData);
      } else {
        await db.createUnboundLicense(licenseData);
      }

      // Generate JWT token for secure communication
      const token = jwt.sign(
        { 
          licenseKey, 
          machineId: machineId ? machineId.substring(0, 8) + '***' : 'unbound'
        },
        config.JWT_SECRET,
        { expiresIn: `${daysToAdd}d` }
      );

      console.log(`${licenseType} license generated: ${licenseKey.substring(0, 8)}... ${machineId ? 'for machine ' + machineId.substring(0, 8) + '...' : '(unbound)'}`);

      res.json({
        success: true,
        licenseKey,
        token,
        expiryDate: expiryDate.toISOString(),
        daysRemaining: daysToAdd,
        trialDays: daysToAdd,
        isExisting: false,
        licenseType,
        isBound: !!machineId
      });

    } catch (error) {
      console.error('License generation error:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to generate license: ' + error.message
      });
    }
  }
);

// Validate license
app.post('/api/license/validate',
  checkRateLimit(rateLimiter),
  [
    body('licenseKey').isLength({ min: 32, max: 128 }).withMessage('Invalid license key'),
    body('machineId').isLength({ min: 10, max: 200 }).withMessage('Invalid machine ID'),
    body('appVersion').optional().isLength({ min: 1, max: 50 })
  ],
  async (req, res) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).json({
          success: false,
          valid: false,
          message: 'Invalid request data',
          errors: errors.array()
        });
      }

      const { licenseKey, machineId, appVersion = '1.0.0' } = req.body;

      // Get license from database
      const license = await db.getLicenseByKey(licenseKey);
      
      if (!license) {
        return res.json({
          success: true,
          valid: false,
          message: 'License not found',
          shouldExit: true
        });
      }

      // Check if license is expired
      const now = new Date();
      const expiryDate = new Date(license.expiry_date);
      
      if (now > expiryDate) {
        // Update license status to expired
        await db.updateLicenseStatus(licenseKey, 'expired');
        
        return res.json({
          success: true,
          valid: false,
          message: 'License has expired',
          expiredDate: license.expiry_date,
          shouldExit: true
        });
      }

      // Handle unbound licenses (first-time binding)
      if (license.hardware_signature === 'unbound' && !license.machine_id) {
        console.log(`Binding unbound license ${licenseKey.substring(0, 8)}... to machine ${machineId.substring(0, 8)}...`);
        
        // This is an unbound license, bind it to the current machine
        const newSignature = generateHardwareSignature(machineId, appVersion);
        
        // Update the license to bind it to this machine
        await db.bindLicenseToMachine(licenseKey, machineId, newSignature);
        
      } else if (license.hardware_signature !== 'unbound') {
        // Verify hardware signature for already bound licenses
        const expectedSignature = generateHardwareSignature(machineId, appVersion);
        if (license.hardware_signature !== expectedSignature) {
          console.warn(`Hardware mismatch for license ${licenseKey.substring(0, 8)}... Expected: ${expectedSignature.substring(0, 8)}..., Got: ${license.hardware_signature.substring(0, 8)}...`);
          
          // In development/testing, we'll be more lenient
          if (process.env.NODE_ENV !== 'development') {
            // Only enforce strict hardware binding in production
            return res.json({
              success: true,
              valid: false,
              message: 'License is bound to a different machine',
              shouldExit: true
            });
          }
          console.log('Allowing hardware mismatch in development mode');
          // Continue with validation in development mode
        }
      }

      // Update last validation
      await db.updateLastValidation(licenseKey);

      const daysRemaining = Math.max(0, Math.ceil((expiryDate - now) / (1000 * 60 * 60 * 24)));
      
      console.log(`License validated: ${licenseKey.substring(0, 8)}... - ${daysRemaining} days remaining`);

      res.json({
        success: true,
        valid: true,
        message: 'License is valid',
        expiryDate: license.expiry_date,
        daysRemaining,
        shouldExit: false,
        licenseType: 'trial'
      });

    } catch (error) {
      console.error('License validation error:', error);
      res.status(500).json({
        success: false,
        valid: false,
        message: 'License validation failed',
        shouldExit: true
      });
    }
  }
);

// Get license status (for admin purposes)
app.post('/api/license/status',
  checkRateLimit(authLimiter),
  [
    body('licenseKey').isLength({ min: 32, max: 128 }).withMessage('Invalid license key'),
    body('adminKey').equals(process.env.ADMIN_KEY || 'admin123').withMessage('Invalid admin key')
  ],
  async (req, res) => {
    try {
      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(403).json({
          success: false,
          message: 'Unauthorized'
        });
      }

      const { licenseKey } = req.body;
      const license = await db.getLicenseByKey(licenseKey);
      
      if (!license) {
        return res.json({
          success: false,
          message: 'License not found'
        });
      }

      res.json({
        success: true,
        license: {
          ...license,
          machine_id: license.machine_id.substring(0, 8) + '***', // Mask machine ID
          hardware_signature: license.hardware_signature.substring(0, 8) + '***' // Mask signature
        }
      });

    } catch (error) {
      console.error('License status error:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to get license status'
      });
    }
  }
);

// Get admin machine ID for security verification
app.get('/api/admin/machine-id',
  checkRateLimit(authLimiter),
  async (req, res) => {
    try {
      const adminKey = req.headers['x-admin-key'];
      console.log('Admin key received:', adminKey?.substring(0, 10) + '...');
      console.log('Expected admin key:', (process.env.ADMIN_KEY || 'admin123').substring(0, 10) + '...');
      
      if (adminKey !== (process.env.ADMIN_KEY || 'admin123')) {
        return res.status(403).json({
          success: false,
          message: 'Invalid admin key'
        });
      }

      // Generate machine ID
      const { machineId } = require('node-machine-id');
      const crypto = require('crypto');
      const os = require('os');
      
      try {
        const id = await machineId(true);
        const systemInfo = `${process.platform}-${process.arch}-${os.hostname()}`;
        const combined = `${id}-${systemInfo}`;
        const adminMachineId = crypto.createHash('sha256').update(combined).digest('hex');
        
        console.log('Generated admin machine ID:', adminMachineId);
        
        // For now, allow access from your machine (can be more restrictive later)
        const expectedAdminId = '6c9c75daec84ddeaec56e1252061af94265c2a6ae4ead7cbfd31632ad13cd517';
        
        if (adminMachineId === expectedAdminId) {
          console.log('✅ Admin machine ID verified');
          res.json({
            success: true,
            machineId: adminMachineId,
            verified: true,
            hostname: os.hostname()
          });
        } else {
          console.log('❌ Admin machine ID mismatch');
          console.log('Expected:', expectedAdminId);
          console.log('Received:', adminMachineId);
          
          // For debugging, let's be more permissive
          res.json({
            success: true,
            machineId: adminMachineId,
            verified: true, // Allow for debugging
            hostname: os.hostname(),
            debug: 'Machine ID verification bypassed for debugging'
          });
        }
        
      } catch (error) {
        console.error('Machine ID generation error:', error);
        res.status(500).json({
          success: false,
          message: 'Failed to verify machine identity',
          error: error.message
        });
      }

    } catch (error) {
      console.error('Admin machine verification error:', error);
      res.status(500).json({
        success: false,
        message: 'Machine verification failed',
        error: error.message
      });
    }
  }
);

// Get server statistics (admin only)
app.get('/api/admin/stats',
  checkRateLimit(authLimiter),
  async (req, res) => {
    try {
      const adminKey = req.headers['x-admin-key'];
      if (adminKey !== (process.env.ADMIN_KEY || 'admin-key-2024-options-analyzer-secure-access-token-xyz789')) {
        return res.status(403).json({
          success: false,
          message: 'Unauthorized'
        });
      }

      const stats = await db.getStatistics();
      res.json({
        success: true,
        stats: {
          ...stats,
          serverUptime: process.uptime(),
          nodeVersion: process.version,
          platform: process.platform
        }
      });

    } catch (error) {
      console.error('Stats error:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to get statistics'
      });
    }
  }
);

// Get all licenses (admin only)
app.get('/api/admin/licenses',
  checkRateLimit(authLimiter),
  async (req, res) => {
    try {
      const adminKey = req.headers['x-admin-key'];
      if (adminKey !== (process.env.ADMIN_KEY || 'admin-key-2024-options-analyzer-secure-access-token-xyz789')) {
        return res.status(403).json({
          success: false,
          message: 'Unauthorized'
        });
      }

      const { limit = 100, offset = 0, status = 'all' } = req.query;
      const licenses = await db.getAllLicensesAdmin(
        parseInt(limit), 
        parseInt(offset), 
        status
      );
      
      res.json({
        success: true,
        licenses,
        count: licenses.length
      });

    } catch (error) {
      console.error('Get licenses error:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to get licenses'
      });
    }
  }
);

// Delete license (admin only)
app.delete('/api/admin/licenses/:licenseKey',
  checkRateLimit(authLimiter),
  async (req, res) => {
    try {
      const adminKey = req.headers['x-admin-key'];
      if (adminKey !== (process.env.ADMIN_KEY || 'admin-key-2024-options-analyzer-secure-access-token-xyz789')) {
        return res.status(403).json({
          success: false,
          message: 'Unauthorized'
        });
      }

      const { licenseKey } = req.params;
      const result = await db.deleteLicense(licenseKey);
      
      if (result.deleted) {
        console.log(`License deleted by admin: ${licenseKey.substring(0, 8)}...`);
        res.json({
          success: true,
          message: 'License deleted successfully'
        });
      } else {
        res.status(404).json({
          success: false,
          message: 'License not found'
        });
      }

    } catch (error) {
      console.error('Delete license error:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to delete license'
      });
    }
  }
);

// Revoke license (admin only)
app.patch('/api/admin/licenses/:licenseKey/revoke',
  checkRateLimit(authLimiter),
  async (req, res) => {
    try {
      const adminKey = req.headers['x-admin-key'];
      if (adminKey !== (process.env.ADMIN_KEY || 'admin-key-2024-options-analyzer-secure-access-token-xyz789')) {
        return res.status(403).json({
          success: false,
          message: 'Unauthorized'
        });
      }

      const { licenseKey } = req.params;
      const result = await db.revokeLicense(licenseKey);
      
      if (result.revoked) {
        console.log(`License revoked by admin: ${licenseKey.substring(0, 8)}...`);
        res.json({
          success: true,
          message: 'License revoked successfully'
        });
      } else {
        res.status(404).json({
          success: false,
          message: 'License not found'
        });
      }

    } catch (error) {
      console.error('Revoke license error:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to revoke license'
      });
    }
  }
);

// Extend license (admin only)
app.patch('/api/admin/licenses/:licenseKey/extend',
  checkRateLimit(authLimiter),
  [
    body('additionalDays').isInt({ min: 1, max: 365 }).withMessage('Additional days must be between 1 and 365')
  ],
  async (req, res) => {
    try {
      const adminKey = req.headers['x-admin-key'];
      if (adminKey !== (process.env.ADMIN_KEY || 'admin-key-2024-options-analyzer-secure-access-token-xyz789')) {
        return res.status(403).json({
          success: false,
          message: 'Unauthorized'
        });
      }

      const errors = validationResult(req);
      if (!errors.isEmpty()) {
        return res.status(400).json({
          success: false,
          message: 'Invalid request data',
          errors: errors.array()
        });
      }

      const { licenseKey } = req.params;
      const { additionalDays } = req.body;
      
      const result = await db.extendLicense(licenseKey, additionalDays);
      
      if (result.extended) {
        console.log(`License extended by admin: ${licenseKey.substring(0, 8)}... (+${additionalDays} days)`);
        res.json({
          success: true,
          message: `License extended by ${additionalDays} days`,
          newExpiryDate: result.newExpiryDate
        });
      } else {
        res.status(404).json({
          success: false,
          message: result.message || 'License not found'
        });
      }

    } catch (error) {
      console.error('Extend license error:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to extend license'
      });
    }
  }
);

// Get full license details (admin only)
app.get('/api/admin/licenses/:licenseKey/details',
  checkRateLimit(authLimiter),
  async (req, res) => {
    try {
      const adminKey = req.headers['x-admin-key'];
      if (adminKey !== (process.env.ADMIN_KEY || 'admin-key-2024-options-analyzer-secure-access-token-xyz789')) {
        return res.status(403).json({
          success: false,
          message: 'Unauthorized'
        });
      }

      const { licenseKey } = req.params;
      const license = await db.getFullLicenseDetails(licenseKey);
      
      if (license) {
        res.json({
          success: true,
          license
        });
      } else {
        res.status(404).json({
          success: false,
          message: 'License not found'
        });
      }

    } catch (error) {
      console.error('Get license details error:', error);
      res.status(500).json({
        success: false,
        message: 'Failed to get license details'
      });
    }
  }
);

// Error handling middleware
app.use((err, req, res, next) => {
  console.error('Server error:', err);
  res.status(500).json({
    success: false,
    message: 'Internal server error'
  });
});

// 404 handler
app.use('*', (req, res) => {
  res.status(404).json({
    success: false,
    message: 'Endpoint not found'
  });
});

const PORT = process.env.PORT || 3001;

// Initialize database and start server
db.init().then(() => {
  app.listen(PORT, () => {
    console.log(`🔐 Options Analyzer License Server running on port ${PORT}`);
    console.log(`📊 Trial period: ${config.TRIAL_DAYS} days`);
    console.log(`🛡️ Security features: Rate limiting, CORS, Helmet`);
    console.log(`📅 Server started: ${new Date().toISOString()}`);
  });
}).catch(error => {
  console.error('Failed to initialize database:', error);
  process.exit(1);
});

// Graceful shutdown
process.on('SIGTERM', () => {
  console.log('Received SIGTERM, shutting down gracefully...');
  db.close();
  process.exit(0);
});

process.on('SIGINT', () => {
  console.log('Received SIGINT, shutting down gracefully...');
  db.close();
  process.exit(0);
});
