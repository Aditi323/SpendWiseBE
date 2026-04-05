require('dotenv').config();
const express  = require('express');
const mysql    = require('mysql2/promise');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const cors     = require('cors');

const app  = express();
const PORT = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET || 'SpendWise_dev_secret_change_in_production';
app.use(cors({ origin: '*' }));   
app.use(express.json());
app.use(express.static('.')); 
const pool = mysql.createPool({
  host:     process.env.DB_HOST || 'localhost',
  port:     parseInt(process.env.DB_PORT) || 3306,
  user:     process.env.DB_USER || 'root',
  password: process.env.DB_PASS || '',
  database: process.env.DB_NAME || 'SpendWise',
  waitForConnections: true,
  connectionLimit: 10,
});
pool.getConnection()
  .then(conn => { console.log('✅  MySQL connected'); conn.release(); })
  .catch(err  => { console.error('❌  MySQL connection failed:', err.message); process.exit(1); });
function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Unauthorized — no token provided' });
  }
  try {
    const decoded = jwt.verify(header.slice(7), JWT_SECRET);
    req.userId    = decoded.userId;
    req.userEmail = decoded.email;
    next();
  } catch {
    return res.status(401).json({ error: 'Unauthorized — invalid or expired token' });
  }
}
app.post('/api/auth/check-email', async (req, res) => {
  const { email } = req.body;
  if (!email) return res.status(400).json({ error: 'Email required' });
  const [rows] = await pool.query('SELECT id FROM users WHERE email = ?', [email.toLowerCase()]);
  res.json({ exists: rows.length > 0 });
});
app.post('/api/auth/register', async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password)
    return res.status(400).json({ error: 'Name, email and password are required' });

  const normalEmail = email.toLowerCase();
  const [existing] = await pool.query('SELECT id FROM users WHERE email = ?', [normalEmail]);
  if (existing.length > 0)
    return res.status(409).json({ error: 'An account with this email already exists' });

  const hash = await bcrypt.hash(password, 12);
  const [result] = await pool.query(
    'INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)',
    [name, normalEmail, hash]
  );

  const userId = result.insertId;
  const token  = jwt.sign({ userId, email: normalEmail }, JWT_SECRET, { expiresIn: '7d' });
  res.status(201).json({ token, user: { id: userId, name, email: normalEmail } });
});
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)
    return res.status(400).json({ error: 'Email and password are required' });

  const [rows] = await pool.query('SELECT * FROM users WHERE email = ?', [email.toLowerCase()]);
  if (rows.length === 0)
    return res.status(401).json({ error: `No account found for ${email}` });

  const user  = rows[0];
  const valid = await bcrypt.compare(password, user.password_hash);
  if (!valid)
    return res.status(401).json({ error: 'Incorrect password. Please try again.' });

  const token = jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: user.id, name: user.name, email: user.email } });
});
app.get('/api/expenses', authMiddleware, async (req, res) => {
  const [rows] = await pool.query(
    'SELECT * FROM expenses WHERE user_id = ? ORDER BY date DESC, created_at DESC',
    [req.userId]
  );
  res.json(rows);
});
app.post('/api/expenses', authMiddleware, async (req, res) => {
  const { description, amount, date, category, notes } = req.body;
  if (!description || !amount || !date)
    return res.status(400).json({ error: 'description, amount and date are required' });

  const [result] = await pool.query(
    'INSERT INTO expenses (user_id, description, amount, date, category, notes) VALUES (?, ?, ?, ?, ?, ?)',
    [req.userId, description, amount, date, category || 'Other', notes || null]
  );
  const [rows] = await pool.query('SELECT * FROM expenses WHERE id = ?', [result.insertId]);
  res.status(201).json(rows[0]);
});
app.delete('/api/expenses/:id', authMiddleware, async (req, res) => {
  const [result] = await pool.query(
    'DELETE FROM expenses WHERE id = ? AND user_id = ?',
    [req.params.id, req.userId]
  );
  if (result.affectedRows === 0)
    return res.status(404).json({ error: 'Expense not found or not yours' });
  res.json({ success: true });
});
app.get('/api/income', authMiddleware, async (req, res) => {
  const [rows] = await pool.query(
    'SELECT * FROM income WHERE user_id = ? ORDER BY date DESC, created_at DESC',
    [req.userId]
  );
  res.json(rows);
});
app.post('/api/income', authMiddleware, async (req, res) => {
  const { description, amount, date, category, frequency } = req.body;
  if (!description || !amount || !date)
    return res.status(400).json({ error: 'description, amount and date are required' });

  const [result] = await pool.query(
    'INSERT INTO income (user_id, description, amount, date, category, frequency) VALUES (?, ?, ?, ?, ?, ?)',
    [req.userId, description, amount, date, category || 'Other', frequency || 'One-time']
  );
  const [rows] = await pool.query('SELECT * FROM income WHERE id = ?', [result.insertId]);
  res.status(201).json(rows[0]);
});
app.delete('/api/income/:id', authMiddleware, async (req, res) => {
  const [result] = await pool.query(
    'DELETE FROM income WHERE id = ? AND user_id = ?',
    [req.params.id, req.userId]
  );
  if (result.affectedRows === 0)
    return res.status(404).json({ error: 'Income record not found or not yours' });
  res.json({ success: true });
});
app.get('/api/budgets', authMiddleware, async (req, res) => {
  const [rows] = await pool.query(
    'SELECT * FROM budgets WHERE user_id = ? ORDER BY category',
    [req.userId]
  );
  res.json(rows);
});
app.post('/api/budgets', authMiddleware, async (req, res) => {
  const { category, amount } = req.body;
  if (!category || !amount)
    return res.status(400).json({ error: 'category and amount are required' });
  await pool.query(
    `INSERT INTO budgets (user_id, category, amount)
     VALUES (?, ?, ?)
     ON DUPLICATE KEY UPDATE amount = VALUES(amount)`,
    [req.userId, category, amount]
  );
  const [rows] = await pool.query(
    'SELECT * FROM budgets WHERE user_id = ? AND category = ?',
    [req.userId, category]
  );
  res.status(201).json(rows[0]);
});
app.delete('/api/budgets/:id', authMiddleware, async (req, res) => {
  const [result] = await pool.query(
    'DELETE FROM budgets WHERE id = ? AND user_id = ?',
    [req.params.id, req.userId]
  );
  if (result.affectedRows === 0)
    return res.status(404).json({ error: 'Budget not found or not yours' });
  res.json({ success: true });
});
app.listen(PORT, () => {
  console.log(`🚀  FinFlow Pro server running on http://localhost:${PORT}`);
  console.log(`    Open http://localhost:${PORT} in your browser`);
});
