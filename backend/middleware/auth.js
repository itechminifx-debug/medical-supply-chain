const jwt = require('jsonwebtoken');

// Authentication middleware - verify JWT token
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) {
        return res.status(401).json({ 
            success: false, 
            message: 'Access denied. No token provided.' 
        });
    }
    
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET || 'medical_supply_secret_key_2024');
        req.user = decoded;
        next();
    } catch (error) {
        if (error.name === 'TokenExpiredError') {
            return res.status(401).json({ 
                success: false, 
                message: 'Token expired. Please login again.' 
            });
        }
        return res.status(403).json({ 
            success: false, 
            message: 'Invalid token.' 
        });
    }
};

// Role-based authorization middleware
const authorizeRoles = (...allowedRoles) => {
    return (req, res, next) => {
        if (!req.user) {
            return res.status(401).json({ 
                success: false, 
                message: 'Unauthorized' 
            });
        }
        
        if (!allowedRoles.includes(req.user.role)) {
            return res.status(403).json({ 
                success: false, 
                message: 'Access denied. You do not have permission for this action.' 
            });
        }
        
        next();
    };
};

// Store-level authorization (users can only access their own store and below)
const authorizeStore = (req, res, next) => {
    if (!req.user) {
        return res.status(401).json({ 
            success: false, 
            message: 'Unauthorized' 
        });
    }
    
    // Super admin can access everything
    if (req.user.role === 'super_admin') {
        return next();
    }
    
    const requestedStoreId = parseInt(req.params.storeId) || parseInt(req.body.store_id);
    
    if (requestedStoreId && requestedStoreId !== req.user.store_id) {
        return res.status(403).json({ 
            success: false, 
            message: 'Access denied. You can only access your assigned store.' 
        });
    }
    
    next();
};

// Check if user can transfer to destination store
const canTransfer = (req, res, next) => {
    const userStoreLevel = req.user.store_level;
    const fromStoreLevel = req.body.from_store_level;
    const toStoreLevel = req.body.to_store_level;
    
    // Valid transfers: Main→Regional, Regional→District, District→Dispensary
    const isValidTransfer = (
        (userStoreLevel === 1 && fromStoreLevel === 1 && toStoreLevel === 2) ||
        (userStoreLevel === 2 && fromStoreLevel === 2 && toStoreLevel === 3) ||
        (userStoreLevel === 3 && fromStoreLevel === 3 && toStoreLevel === 4)
    );
    
    if (!isValidTransfer && req.user.role !== 'super_admin') {
        return res.status(403).json({ 
            success: false, 
            message: 'Invalid transfer. You can only transfer to the next level in the chain.' 
        });
    }
    
    next();
};

// Log user activity middleware
const logActivity = (req, res, next) => {
    const startTime = Date.now();
    
    // Store original send function
    const originalSend = res.send;
    
    res.send = function(data) {
        const duration = Date.now() - startTime;
        console.log(`[${new Date().toISOString()}] ${req.method} ${req.url} - ${res.statusCode} - ${duration}ms - User: ${req.user?.username || 'anonymous'}`);
        
        // Log to database (optional)
        if (req.user && process.env.NODE_ENV === 'production') {
            // You can implement database logging here
        }
        
        originalSend.call(this, data);
    };
    
    next();
};

// Rate limiting for API endpoints (simple version)
const rateLimit = {
    requests: {},
    limit: 100, // requests per minute
    windowMs: 60 * 1000, // 1 minute
    
    check: (ip) => {
        const now = Date.now();
        const windowStart = now - rateLimit.windowMs;
        
        if (!rateLimit.requests[ip]) {
            rateLimit.requests[ip] = [];
        }
        
        // Clean old requests
        rateLimit.requests[ip] = rateLimit.requests[ip].filter(timestamp => timestamp > windowStart);
        
        if (rateLimit.requests[ip].length >= rateLimit.limit) {
            return false;
        }
        
        rateLimit.requests[ip].push(now);
        return true;
    }
};

const rateLimiter = (req, res, next) => {
    const ip = req.ip || req.connection.remoteAddress;
    
    if (!rateLimit.check(ip)) {
        return res.status(429).json({ 
            success: false, 
            message: 'Too many requests. Please try again later.' 
        });
    }
    
    next();
};

// Validate drug quantity (ensure enough stock)
const validateStock = async (pool) => {
    return async (req, res, next) => {
        const { drug_id, store_id, quantity, batch_number } = req.body;
        
        try {
            const result = await pool.query(
                `SELECT quantity FROM stock 
                 WHERE store_id = $1 AND drug_id = $2 AND batch_number = $3`,
                [store_id, drug_id, batch_number]
            );
            
            const currentStock = result.rows[0]?.quantity || 0;
            
            if (currentStock < quantity) {
                return res.status(400).json({ 
                    success: false, 
                    message: `Insufficient stock. Available: ${currentStock}, Requested: ${quantity}` 
                });
            }
            
            next();
        } catch (error) {
            res.status(500).json({ 
                success: false, 
                message: error.message 
            });
        }
    };
};

// Validate expiry date (prevent dispensing expired drugs)
const validateExpiry = (req, res, next) => {
    const { expiry_date } = req.body;
    
    if (expiry_date) {
        const today = new Date();
        const expiry = new Date(expiry_date);
        
        if (expiry < today) {
            return res.status(400).json({ 
                success: false, 
                message: 'Cannot process expired drugs.' 
            });
        }
        
        // Warn if expiring within 30 days
        const daysUntilExpiry = Math.ceil((expiry - today) / (1000 * 60 * 60 * 24));
        if (daysUntilExpiry <= 30 && daysUntilExpiry > 0) {
            req.expiryWarning = `This drug expires in ${daysUntilExpiry} days.`;
        }
    }
    
    next();
};

module.exports = {
    authenticateToken,
    authorizeRoles,
    authorizeStore,
    canTransfer,
    logActivity,
    rateLimiter,
    validateStock,
    validateExpiry
};