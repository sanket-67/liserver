const mongoose = require('mongoose');
const crypto = require('crypto');

// License Schema
const licenseSchema = new mongoose.Schema({
  licenseKey: {
    type: String,
    required: true,
    unique: true,
    index: true
  },
  machineId: {
    type: String,
    required: false, // Allow null for unbound licenses
    sparse: true, // Only enforce uniqueness for non-null values
    index: true
  },
  hardwareSignature: {
    type: String,
    required: true,
    index: true
  },
  appVersion: {
    type: String,
    default: '1.0.0'
  },
  userAgent: {
    type: String
  },
  expiryDate: {
    type: Date,
    required: true,
    index: true
  },
  createdAt: {
    type: Date,
    default: Date.now,
    index: true
  },
  lastValidated: {
    type: Date,
    default: Date.now
  },
  validationCount: {
    type: Number,
    default: 0
  },
  status: {
    type: String,
    enum: ['active', 'expired', 'revoked'],
    default: 'active',
    index: true
  },
  ipAddress: {
    type: String
  },
  country: {
    type: String
  },
  metadata: {
    type: mongoose.Schema.Types.Mixed,
    default: {}
  }
}, {
  timestamps: true, // Adds createdAt and updatedAt automatically
  collection: 'licenses'
});

// Validation Log Schema
const validationLogSchema = new mongoose.Schema({
  licenseKey: {
    type: String,
    required: true,
    index: true
  },
  machineId: {
    type: String,
    required: true
  },
  validationTime: {
    type: Date,
    default: Date.now,
    index: true
  },
  ipAddress: {
    type: String
  },
  userAgent: {
    type: String
  },
  result: {
    type: String,
    enum: ['valid', 'invalid', 'expired', 'hardware_mismatch', 'not_found'],
    required: true
  },
  message: {
    type: String
  },
  appVersion: {
    type: String
  },
  responseTime: {
    type: Number // milliseconds
  }
}, {
  timestamps: true,
  collection: 'validation_logs'
});

// Indexes for performance
licenseSchema.index({ expiryDate: 1, status: 1 });
licenseSchema.index({ createdAt: -1 });
licenseSchema.index({ lastValidated: -1 });

validationLogSchema.index({ validationTime: -1 });
validationLogSchema.index({ licenseKey: 1, validationTime: -1 });

// Models
const License = mongoose.model('License', licenseSchema);
const ValidationLog = mongoose.model('ValidationLog', validationLogSchema);

class MongoLicenseDatabase {
  constructor() {
    this.isConnected = false;
    this.connection = null;
  }

  async init(connectionString) {
    try {
      const mongoUrl = connectionString || process.env.MONGODB_URL || 'mongodb://localhost:27017/options-analyzer-licenses';
      
      console.log('📦 Connecting to MongoDB...');
      
      // Connection options for modern MongoDB/Mongoose
      const options = {
        maxPoolSize: 10,
        serverSelectionTimeoutMS: 5000,
        socketTimeoutMS: 45000,
        retryWrites: true,
        w: 'majority'
      };

      this.connection = await mongoose.connect(mongoUrl, options);
      this.isConnected = true;
      
      console.log('✅ Connected to MongoDB successfully');
      console.log(`📍 Database: ${this.connection.connection.name}`);
      
      // Create indexes
      await this.createIndexes();
      
      return true;
    } catch (error) {
      console.error('❌ MongoDB connection failed:', error.message);
      this.isConnected = false;
      throw error;
    }
  }

  async createIndexes() {
    try {
      // Ensure indexes exist
      await License.createIndexes();
      await ValidationLog.createIndexes();
      
      // Create TTL index for validation logs (auto-delete after 90 days)
      await ValidationLog.collection.createIndex(
        { createdAt: 1 }, 
        { expireAfterSeconds: 90 * 24 * 60 * 60 }
      );
      
      console.log('📋 Database indexes created successfully');
    } catch (error) {
      console.warn('⚠️  Index creation warning:', error.message);
    }
  }

  async createLicense(licenseData) {
    try {
      const license = new License({
        licenseKey: licenseData.license_key,
        machineId: licenseData.machine_id,
        hardwareSignature: licenseData.hardware_signature,
        appVersion: licenseData.app_version,
        userAgent: licenseData.user_agent,
        expiryDate: new Date(licenseData.expiry_date),
        createdAt: new Date(licenseData.created_at),
        lastValidated: new Date(licenseData.last_validated),
        validationCount: licenseData.validation_count,
        status: licenseData.status,
        ipAddress: licenseData.ip_address,
        metadata: licenseData.metadata || {}
      });

      const savedLicense = await license.save();
      console.log(`📝 License created: ${savedLicense.licenseKey.substring(0, 8)}...`);
      
      return {
        id: savedLicense._id.toString(),
        ...licenseData
      };
    } catch (error) {
      if (error.code === 11000) {
        // Duplicate key error
        const field = Object.keys(error.keyPattern)[0];
        throw new Error(`License already exists for this ${field}`);
      }
      throw error;
    }
  }

  async getLicenseByKey(licenseKey) {
    try {
      const license = await License.findOne({ licenseKey }).lean();
      
      if (!license) {
        return null;
      }

      // Convert to the expected format
      return {
        id: license._id.toString(),
        license_key: license.licenseKey,
        machine_id: license.machineId,
        hardware_signature: license.hardwareSignature,
        app_version: license.appVersion,
        user_agent: license.userAgent,
        expiry_date: license.expiryDate.toISOString(),
        created_at: license.createdAt.toISOString(),
        last_validated: license.lastValidated ? license.lastValidated.toISOString() : null,
        validation_count: license.validationCount,
        status: license.status,
        ip_address: license.ipAddress,
        metadata: license.metadata
      };
    } catch (error) {
      console.error('Error getting license by key:', error);
      throw error;
    }
  }

  async getLicenseByMachineId(machineId) {
    try {
      const license = await License.findOne({ machineId }).lean();
      
      if (!license) {
        return null;
      }

      return {
        id: license._id.toString(),
        license_key: license.licenseKey,
        machine_id: license.machineId,
        hardware_signature: license.hardwareSignature,
        app_version: license.appVersion,
        user_agent: license.userAgent,
        expiry_date: license.expiryDate.toISOString(),
        created_at: license.createdAt.toISOString(),
        last_validated: license.lastValidated ? license.lastValidated.toISOString() : null,
        validation_count: license.validationCount,
        status: license.status,
        ip_address: license.ipAddress,
        metadata: license.metadata
      };
    } catch (error) {
      console.error('Error getting license by machine ID:', error);
      throw error;
    }
  }

  async updateLastValidation(licenseKey) {
    try {
      const result = await License.updateOne(
        { licenseKey },
        { 
          lastValidated: new Date(),
          $inc: { validationCount: 1 }
        }
      );

      return { changes: result.modifiedCount };
    } catch (error) {
      console.error('Error updating last validation:', error);
      throw error;
    }
  }

  async updateLicenseStatus(licenseKey, status) {
    try {
      const result = await License.updateOne(
        { licenseKey },
        { status }
      );

      return { changes: result.modifiedCount };
    } catch (error) {
      console.error('Error updating license status:', error);
      throw error;
    }
  }

  async logValidation(logData) {
    try {
      const validationLog = new ValidationLog({
        licenseKey: logData.license_key,
        machineId: logData.machine_id,
        validationTime: new Date(logData.validation_time),
        ipAddress: logData.ip_address,
        userAgent: logData.user_agent,
        result: logData.result,
        message: logData.message,
        appVersion: logData.app_version,
        responseTime: logData.response_time
      });

      const savedLog = await validationLog.save();
      return { id: savedLog._id.toString() };
    } catch (error) {
      // Don't fail the main request if logging fails
      console.warn('Failed to log validation:', error.message);
      return { id: null };
    }
  }

  async getStatistics() {
    try {
      const stats = {};
      
      // Use aggregation for better performance
      const [
        totalLicenses,
        activeLicenses,
        expiredLicenses,
        validationStats,
        recentValidations,
        todayRegistrations
      ] = await Promise.all([
        License.countDocuments(),
        License.countDocuments({ status: 'active' }),
        License.countDocuments({ status: 'expired' }),
        License.aggregate([
          { $group: { _id: null, total: { $sum: '$validationCount' } } }
        ]),
        ValidationLog.countDocuments({
          validationTime: { $gte: new Date(Date.now() - 24 * 60 * 60 * 1000) }
        }),
        License.countDocuments({
          createdAt: { 
            $gte: new Date(new Date().setHours(0, 0, 0, 0)) 
          }
        })
      ]);

      return {
        totalLicenses,
        activeLicenses,
        expiredLicenses,
        totalValidations: validationStats[0]?.total || 0,
        recentValidations,
        todayRegistrations,
        
        // Additional MongoDB-specific stats
        collections: {
          licenses: await License.collection.countDocuments(),
          validationLogs: await ValidationLog.collection.countDocuments()
        }
      };
    } catch (error) {
      console.error('Error getting statistics:', error);
      return {
        totalLicenses: 0,
        activeLicenses: 0,
        expiredLicenses: 0,
        totalValidations: 0,
        recentValidations: 0,
        todayRegistrations: 0
      };
    }
  }

  async getAllLicenses(limit = 100, offset = 0) {
    try {
      const licenses = await License.find()
        .select('licenseKey machineId appVersion expiryDate createdAt lastValidated validationCount status')
        .sort({ createdAt: -1 })
        .limit(limit)
        .skip(offset)
        .lean();

      // Mask sensitive data
      return licenses.map(license => ({
        license_key: license.licenseKey.substring(0, 8) + '***',
        machine_id: license.machineId.substring(0, 8) + '***',
        app_version: license.appVersion,
        expiry_date: license.expiryDate.toISOString(),
        created_at: license.createdAt.toISOString(),
        last_validated: license.lastValidated.toISOString(),
        validation_count: license.validationCount,
        status: license.status
      }));
    } catch (error) {
      console.error('Error getting all licenses:', error);
      throw error;
    }
  }

  async cleanupExpiredLicenses() {
    try {
      const result = await License.updateMany(
        { 
          expiryDate: { $lt: new Date() },
          status: 'active' 
        },
        { status: 'expired' }
      );

      console.log(`🧹 Cleaned up ${result.modifiedCount} expired licenses`);
      return { cleaned: result.modifiedCount };
    } catch (error) {
      console.error('Error cleaning up expired licenses:', error);
      throw error;
    }
  }

  // Additional MongoDB-specific methods

  async getLicensesByDateRange(startDate, endDate) {
    try {
      return await License.find({
        createdAt: {
          $gte: new Date(startDate),
          $lte: new Date(endDate)
        }
      }).lean();
    } catch (error) {
      console.error('Error getting licenses by date range:', error);
      throw error;
    }
  }

  async getValidationLogs(licenseKey, limit = 50) {
    try {
      return await ValidationLog.find({ licenseKey })
        .sort({ validationTime: -1 })
        .limit(limit)
        .lean();
    } catch (error) {
      console.error('Error getting validation logs:', error);
      throw error;
    }
  }

  async getRecentActivity(hours = 24) {
    try {
      const since = new Date(Date.now() - hours * 60 * 60 * 1000);
      
      const [recentLicenses, recentValidations] = await Promise.all([
        License.find({ createdAt: { $gte: since } }).lean(),
        ValidationLog.find({ validationTime: { $gte: since } }).lean()
      ]);

      return {
        newLicenses: recentLicenses.length,
        validationAttempts: recentValidations.length,
        licenses: recentLicenses,
        validations: recentValidations
      };
    } catch (error) {
      console.error('Error getting recent activity:', error);
      throw error;
    }
  }

  async searchLicenses(query) {
    try {
      const searchCriteria = {};
      
      if (query.status) {
        searchCriteria.status = query.status;
      }
      
      if (query.machineId) {
        searchCriteria.machineId = new RegExp(query.machineId, 'i');
      }
      
      if (query.licenseKey) {
        searchCriteria.licenseKey = new RegExp(query.licenseKey, 'i');
      }
      
      if (query.dateFrom || query.dateTo) {
        searchCriteria.createdAt = {};
        if (query.dateFrom) {
          searchCriteria.createdAt.$gte = new Date(query.dateFrom);
        }
        if (query.dateTo) {
          searchCriteria.createdAt.$lte = new Date(query.dateTo);
        }
      }

      return await License.find(searchCriteria)
        .sort({ createdAt: -1 })
        .limit(query.limit || 100)
        .lean();
    } catch (error) {
      console.error('Error searching licenses:', error);
      throw error;
    }
  }

  // Health check
  async healthCheck() {
    try {
      if (!this.isConnected) {
        throw new Error('Not connected to MongoDB');
      }

      // Try a simple operation
      await License.findOne().limit(1);
      
      return {
        status: 'healthy',
        connected: true,
        database: this.connection.connection.name,
        host: this.connection.connection.host,
        readyState: this.connection.connection.readyState
      };
    } catch (error) {
      return {
        status: 'unhealthy',
        connected: false,
        error: error.message
      };
    }
  }

  // Delete/Revoke license
  async deleteLicense(licenseKey) {
    try {
      const result = await License.deleteOne({ licenseKey });
      return { deleted: result.deletedCount > 0 };
    } catch (error) {
      console.error('Error deleting license:', error);
      throw error;
    }
  }

  async revokeLicense(licenseKey) {
    try {
      const result = await License.updateOne(
        { licenseKey },
        { status: 'revoked' }
      );
      return { revoked: result.modifiedCount > 0 };
    } catch (error) {
      console.error('Error revoking license:', error);
      throw error;
    }
  }

  // Extend license
  async extendLicense(licenseKey, additionalDays) {
    try {
      const license = await License.findOne({ licenseKey });
      if (!license) {
        return { extended: false, message: 'License not found' };
      }

      const newExpiryDate = new Date(license.expiryDate);
      newExpiryDate.setDate(newExpiryDate.getDate() + additionalDays);

      const result = await License.updateOne(
        { licenseKey },
        { 
          expiryDate: newExpiryDate,
          status: 'active' // Reactivate if it was expired
        }
      );

      return { 
        extended: result.modifiedCount > 0, 
        newExpiryDate: newExpiryDate.toISOString() 
      };
    } catch (error) {
      console.error('Error extending license:', error);
      throw error;
    }
  }

  // Get full license details for admin
  async getFullLicenseDetails(licenseKey) {
    try {
      const license = await License.findOne({ licenseKey }).lean();
      
      if (!license) {
        return null;
      }

      // Return full details (no masking for admin)
      return {
        id: license._id.toString(),
        license_key: license.licenseKey,
        machine_id: license.machineId,
        hardware_signature: license.hardwareSignature,
        app_version: license.appVersion,
        user_agent: license.userAgent,
        expiry_date: license.expiryDate.toISOString(),
        created_at: license.createdAt.toISOString(),
        last_validated: license.lastValidated.toISOString(),
        validation_count: license.validationCount,
        status: license.status,
        ip_address: license.ipAddress,
        metadata: license.metadata,
        days_remaining: Math.max(0, Math.ceil((license.expiryDate - new Date()) / (1000 * 60 * 60 * 24))),
        is_expired: new Date() > license.expiryDate
      };
    } catch (error) {
      console.error('Error getting full license details:', error);
      throw error;
    }
  }

  // Get all licenses with full details for admin
  async getAllLicensesAdmin(limit = 100, offset = 0, status = null) {
    try {
      const query = {};
      if (status && status !== 'all') {
        query.status = status;
      }

      const licenses = await License.find(query)
        .sort({ createdAt: -1 })
        .limit(limit)
        .skip(offset)
        .lean();

      // Return full details for admin
      return licenses.map(license => ({
        id: license._id.toString(),
        license_key: license.licenseKey,
        machine_id: license.machineId || 'Not bound yet',
        app_version: license.appVersion,
        user_agent: license.userAgent,
        expiry_date: license.expiryDate.toISOString(),
        created_at: license.createdAt.toISOString(),
        last_validated: license.lastValidated ? license.lastValidated.toISOString() : null,
        validation_count: license.validationCount,
        status: license.status,
        days_remaining: Math.max(0, Math.ceil((license.expiryDate - new Date()) / (1000 * 60 * 60 * 24))),
        is_expired: new Date() > license.expiryDate,
        is_bound: license.machineId ? true : false
      }));
    } catch (error) {
      console.error('Error getting all admin licenses:', error);
      throw error;
    }
  }

  // Create unbound license (for admin generation)
  async createUnboundLicense(licenseData) {
    try {
      const license = new License({
        licenseKey: licenseData.license_key,
        machineId: licenseData.machine_id || null, // Allow null for unbound licenses
        hardwareSignature: licenseData.hardware_signature || 'unbound',
        appVersion: licenseData.app_version,
        userAgent: licenseData.user_agent,
        expiryDate: new Date(licenseData.expiry_date),
        createdAt: new Date(),
        lastValidated: null, // Not validated yet
        validationCount: 0,
        status: licenseData.status || 'active',
        ipAddress: licenseData.ip_address,
        metadata: licenseData.metadata || { admin_generated: true }
      });

      const savedLicense = await license.save();
      console.log(`📝 Unbound license created: ${savedLicense.licenseKey.substring(0, 8)}...`);
      
      return {
        id: savedLicense._id.toString(),
        license_key: savedLicense.licenseKey,
        expiry_date: savedLicense.expiryDate.toISOString(),
        status: savedLicense.status
      };
    } catch (error) {
      if (error.code === 11000) {
        // Handle unique constraint differently for unbound licenses
        if (error.keyPattern && error.keyPattern.licenseKey) {
          throw new Error('License key already exists');
        }
        // Allow multiple unbound licenses initially (will be updated when bound)
      }
      throw error;
    }
  }

  // Bind license to machine ID
  async bindLicenseToMachine(licenseKey, machineId, hardwareSignature) {
    try {
      // Check if machine already has a license
      const existingMachineLicense = await License.findOne({ machineId });
      if (existingMachineLicense && existingMachineLicense.licenseKey !== licenseKey) {
        return { 
          bound: false, 
          message: 'Machine already has a different license',
          existingLicense: existingMachineLicense.licenseKey
        };
      }

      const result = await License.updateOne(
        { licenseKey },
        { 
          machineId,
          hardwareSignature,
          lastValidated: new Date(),
          $inc: { validationCount: 1 }
        }
      );

      return { 
        bound: result.modifiedCount > 0,
        message: result.modifiedCount > 0 ? 'License bound successfully' : 'License not found'
      };
    } catch (error) {
      console.error('Error binding license to machine:', error);
      throw error;
    }
  }

  async close() {
    try {
      if (this.connection) {
        await mongoose.connection.close();
        this.isConnected = false;
        console.log('📁 MongoDB connection closed');
      }
    } catch (error) {
      console.error('Error closing MongoDB connection:', error);
    }
  }
}

module.exports = MongoLicenseDatabase;
