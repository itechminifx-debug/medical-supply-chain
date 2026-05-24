const express = require('express');
const { Pool } = require('pg');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, '../frontend')));

// Add this after your middleware
app.use((err, req, res, next) => {
    console.error('Server Error:', err);
    res.status(500).json({ error: err.message });
});

// Database connection
const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false }
});

// Test database connection
pool.connect((err) => {
    if (err) {
        console.error('❌ Database connection error:', err.message);
    } else {
        console.log('✅ PostgreSQL connected successfully');
    }
});

// ==================== AUTH MIDDLEWARE ====================
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) {
        return res.status(401).json({ success: false, message: 'Access denied' });
    }
    
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET || 'mySecretKey123');
        req.user = decoded;
        next();
    } catch (error) {
        return res.status(403).json({ success: false, message: 'Invalid token' });
    }
};

// ==================== LOGIN ====================
app.post('/api/auth/login', async (req, res) => {
    const { username, password } = req.body;
    
    console.log('Login attempt:', username);
    
    try {
        if (username === 'admin' && password === 'admin123') {
            const token = jwt.sign(
                { id: 1, username: 'admin', role: 'admin' },
                process.env.JWT_SECRET || 'mySecretKey123',
                { expiresIn: '24h' }
            );
            return res.json({
                success: true,
                token,
                user: { id: 1, username: 'admin', role: 'admin' }
            });
        }
        
        const result = await pool.query(
            'SELECT * FROM users WHERE username = $1 OR email = $1',
            [username]
        );
        
        const user = result.rows[0];
        
        if (!user) {
            return res.status(401).json({ success: false, message: 'Invalid credentials' });
        }
        
        const isValid = await bcrypt.compare(password, user.password_hash);
        if (!isValid) {
            return res.status(401).json({ success: false, message: 'Invalid credentials' });
        }
        
        const token = jwt.sign(
            { id: user.id, username: user.username, role: user.role },
            process.env.JWT_SECRET || 'mySecretKey123',
            { expiresIn: '24h' }
        );
        
        res.json({
            success: true,
            token,
            user: { id: user.id, username: user.username, role: user.role }
        });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ==================== STORES API ====================
app.get('/api/stores', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM stores ORDER BY level, store_name');
        res.json(result.rows);
    } catch (error) {
        console.error('Error fetching stores:', error);
        res.status(500).json({ error: error.message });
    }
});

app.get('/api/stores/:id', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM stores WHERE id = $1', [req.params.id]);
        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Store not found' });
        }
        res.json(result.rows[0]);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post('/api/stores', authenticateToken, async (req, res) => {
    const { store_code, store_name, level, region, district, location, contact_person, phone, email } = req.body;
    
    console.log('Creating store:', { store_code, store_name, level });
    
    if (!store_code || !store_name || level === undefined) {
        return res.status(400).json({ error: 'Store code, name and level are required' });
    }
    
    try {
        const result = await pool.query(
            `INSERT INTO stores (store_code, store_name, level, region, district, location, contact_person, phone, email)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             RETURNING *`,
            [store_code, store_name, level, region, district, location, contact_person, phone, email]
        );
        res.json({ success: true, store: result.rows[0] });
    } catch (error) {
        console.error('Error creating store:', error);
        res.status(500).json({ error: error.message });
    }
});

app.put('/api/stores/:id', authenticateToken, async (req, res) => {
    const { store_code, store_name, level, region, district, location, contact_person, phone, email } = req.body;
    
    try {
        const result = await pool.query(
            `UPDATE stores SET 
                store_code = $1, store_name = $2, level = $3, region = $4, 
                district = $5, location = $6, contact_person = $7, phone = $8, email = $9,
                updated_at = CURRENT_TIMESTAMP
             WHERE id = $10 RETURNING *`,
            [store_code, store_name, level, region, district, location, contact_person, phone, email, req.params.id]
        );
        
        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Store not found' });
        }
        
        res.json({ success: true, store: result.rows[0] });
    } catch (error) {
        console.error('Error updating store:', error);
        res.status(500).json({ error: error.message });
    }
});

app.delete('/api/stores/:id', authenticateToken, async (req, res) => {
    try {
        // First delete associated stock
        await pool.query('DELETE FROM stock WHERE store_id = $1', [req.params.id]);
        // Then delete the store
        const result = await pool.query('DELETE FROM stores WHERE id = $1 RETURNING id', [req.params.id]);
        
        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Store not found' });
        }
        
        res.json({ success: true });
    } catch (error) {
        console.error('Error deleting store:', error);
        res.status(500).json({ error: error.message });
    }
});

// ==================== DRUGS API ====================
app.get('/api/drugs', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM drugs ORDER BY drug_code');
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post('/api/drugs', authenticateToken, async (req, res) => {
    const { drug_code, name, category, dosage_form, strength, unit, min_stock } = req.body;
    
    if (!drug_code || !name) {
        return res.status(400).json({ error: 'Drug code and name are required' });
    }
    
    try {
        const result = await pool.query(
            `INSERT INTO drugs (drug_code, name, category, dosage_form, strength, unit, min_stock)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             RETURNING *`,
            [drug_code, name, category, dosage_form, strength, unit, min_stock || 10]
        );
        res.json({ success: true, drug: result.rows[0] });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put('/api/drugs/:id', authenticateToken, async (req, res) => {
    const { drug_code, name, category, dosage_form, strength, unit, min_stock } = req.body;
    
    try {
        const result = await pool.query(
            `UPDATE drugs SET 
                drug_code = $1, name = $2, category = $3, dosage_form = $4, 
                strength = $5, unit = $6, min_stock = $7
             WHERE id = $8 RETURNING *`,
            [drug_code, name, category, dosage_form, strength, unit, min_stock, req.params.id]
        );
        
        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Drug not found' });
        }
        
        res.json({ success: true, drug: result.rows[0] });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.delete('/api/drugs/:id', authenticateToken, async (req, res) => {
    try {
        await pool.query('DELETE FROM stock WHERE drug_id = $1', [req.params.id]);
        const result = await pool.query('DELETE FROM drugs WHERE id = $1 RETURNING id', [req.params.id]);
        
        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Drug not found' });
        }
        
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== STOCK API ====================
app.get('/api/stock', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM stock ORDER BY id DESC');
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.post('/api/stock', authenticateToken, async (req, res) => {
    const { store_id, drug_id, batch_number, expiry_date, quantity } = req.body;
    
    try {
        const result = await pool.query(
            `INSERT INTO stock (store_id, drug_id, batch_number, expiry_date, quantity, last_updated)
             VALUES ($1, $2, $3, $4, $5, CURRENT_TIMESTAMP)
             RETURNING *`,
            [store_id, drug_id, batch_number, expiry_date, quantity]
        );
        res.json({ success: true, stock: result.rows[0] });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.put('/api/stock/:id', authenticateToken, async (req, res) => {
    const { quantity, batch_number, expiry_date } = req.body;
    
    try {
        const result = await pool.query(
            `UPDATE stock SET quantity = $1, batch_number = COALESCE($2, batch_number), expiry_date = COALESCE($3, expiry_date), last_updated = CURRENT_TIMESTAMP
             WHERE id = $4 RETURNING *`,
            [quantity, batch_number, expiry_date, req.params.id]
        );
        res.json({ success: true, stock: result.rows[0] });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

app.delete('/api/stock/:id', authenticateToken, async (req, res) => {
    try {
        await pool.query('DELETE FROM stock WHERE id = $1', [req.params.id]);
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== TRANSACTIONS API ====================
app.get('/api/transactions', authenticateToken, async (req, res) => {
    try {
        const result = await pool.query(`
            SELECT t.*, 
                   fs.store_name as from_store_name,
                   ts.store_name as to_store_name
            FROM transactions t
            LEFT JOIN stores fs ON t.from_store_id = fs.id
            LEFT JOIN stores ts ON t.to_store_id = ts.id
            ORDER BY t.created_at DESC
            LIMIT 100
        `);
        res.json(result.rows);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== DASHBOARD STATS ====================
app.get('/api/dashboard/stats', authenticateToken, async (req, res) => {
    try {
        const stores = await pool.query('SELECT * FROM stores');
        const stock = await pool.query('SELECT * FROM stock');
        const transactions = await pool.query('SELECT COUNT(*) FROM transactions');
        
        const supplierStock = stock.rows.filter(s => {
            const store = stores.rows.find(st => st.id === s.store_id);
            return store && store.level === 0;
        }).reduce((sum, s) => sum + (s.quantity || 0), 0);
        
        const mainStock = stock.rows.filter(s => {
            const store = stores.rows.find(st => st.id === s.store_id);
            return store && store.level === 1;
        }).reduce((sum, s) => sum + (s.quantity || 0), 0);
        
        const dispensaryStock = stock.rows.filter(s => {
            const store = stores.rows.find(st => st.id === s.store_id);
            return store && store.level === 2;
        }).reduce((sum, s) => sum + (s.quantity || 0), 0);
        
        res.json({
            stores: stores.rows,
            total_transactions: parseInt(transactions.rows[0].count),
            supplier_stock: supplierStock,
            main_stock: mainStock,
            dispensary_stock: dispensaryStock
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ==================== HEALTH CHECK ====================
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', message: 'Server is running!' });
});

// ==================== SERVE FRONTEND ====================
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, '../frontend', 'index.html'));
});

app.get('/:page.html', (req, res) => {
    res.sendFile(path.join(__dirname, '../frontend', `${req.params.page}.html`));
});

// ==================== START SERVER ====================
app.listen(PORT, () => {
    console.log(`
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║     🏥 MEDICAL SUPPLY CHAIN SYSTEM                       ║
║     Server running on http://localhost:${PORT}             ║
║                                                           ║
║     ✅ PostgreSQL Connected!                             ║
║                                                           ║
║     🔐 Login: admin / admin123                           ║
║                                                           ║
║     Store Levels:                                        ║
║     0 = Supplier (Regional/District)                     ║
║     1 = Main Store                                       ║
║     2 = Dispensary                                       ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
    `);
});