const LicenseManager = require('./license-manager');

async function debugLicense() {
    try {
        console.log('🔍 Debugging license flow...');
        
        // Initialize license manager with same config as main app
        const licenseManager = new LicenseManager({
            serverUrl: 'http://localhost:3001',
            appName: 'Options Analyzer',
            appVersion: '1.0.0'
        });
        
        console.log('📋 Getting machine ID...');
        const machineId = await licenseManager.getMachineId();
        console.log('Machine ID:', machineId);
        
        console.log('\n📋 Checking for stored license...');
        const storedLicense = await licenseManager.loadStoredLicense();
        if (storedLicense) {
            console.log('Found stored license:', {
                licenseKey: storedLicense.licenseKey?.substring(0, 8) + '***',
                expiryDate: storedLicense.expiryDate,
                daysRemaining: storedLicense.daysRemaining
            });
        } else {
            console.log('No stored license found');
        }
        
        console.log('\n🌐 Testing server connection...');
        try {
            const response = await licenseManager.makeRequest('/health', null, 'GET');
            console.log('✅ Server is responding:', response.message);
        } catch (error) {
            console.log('❌ Server connection failed:', error.message);
            return;
        }
        
        console.log('\n📝 Attempting to get trial license...');
        try {
            const trialLicense = await licenseManager.getTrialLicense();
            console.log('✅ Trial license obtained:', {
                licenseKey: trialLicense.licenseKey?.substring(0, 8) + '***',
                machineId: trialLicense.machineId?.substring(0, 8) + '***',
                expiryDate: trialLicense.expiryDate,
                daysRemaining: trialLicense.daysRemaining,
                isExisting: trialLicense.isExisting
            });
            
            console.log('\n🔍 Validating the license...');
            const validation = await licenseManager.validateLicense(trialLicense.licenseKey, trialLicense.machineId);
            console.log('Validation result:', {
                success: validation.success,
                valid: validation.valid,
                message: validation.message,
                daysRemaining: validation.daysRemaining
            });
            
        } catch (error) {
            console.log('❌ Failed to get trial license:', error.message);
        }
        
    } catch (error) {
        console.error('❌ Debug failed:', error);
    }
}

debugLicense();
