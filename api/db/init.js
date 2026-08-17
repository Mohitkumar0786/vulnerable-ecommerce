const Database = require('better-sqlite3');
const path = require('path');

const db = new Database(path.join(__dirname, 'shop.db'));

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,       -- VULN: plaintext passwords (no hashing)
  email TEXT,
  role TEXT DEFAULT 'user',
  api_key TEXT,                 -- VULN: static API key, exposed in profile responses
  ssn TEXT                      -- VULN: sensitive data stored & returned unnecessarily
);

CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT,
  price REAL NOT NULL,
  image TEXT,
  internal_cost REAL            -- VULN: internal-only field, leaked over API
);

CREATE TABLE IF NOT EXISTS reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  product_id INTEGER,
  username TEXT,
  comment TEXT                  -- VULN: stored XSS, rendered unescaped by frontend
);

CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  product_id INTEGER,
  quantity INTEGER,
  status TEXT DEFAULT 'pending',
  shipping_address TEXT
);

CREATE TABLE IF NOT EXISTS coupons (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT UNIQUE,
  discount_percent INTEGER,
  active INTEGER DEFAULT 1
);
`);

const userCount = db.prepare('SELECT COUNT(*) AS c FROM users').get().c;
if (userCount === 0) {
  const insertUser = db.prepare(
    `INSERT INTO users (username, password, email, role, api_key, ssn) VALUES (?, ?, ?, ?, ?, ?)`
  );
  insertUser.run('admin', 'Admin@123', 'admin@vulnshop.local', 'admin', 'sk-live-ADMIN-KEY-000111222', '000-00-0001');
  insertUser.run('alice', 'Password1', 'alice@vulnshop.local', 'user', 'sk-live-ALICE-KEY-333444555', '000-00-0002');
  insertUser.run('bob', 'Password1', 'bob@vulnshop.local', 'user', 'sk-live-BOB-KEY-666777888', '000-00-0003');

  const insertProduct = db.prepare(
    `INSERT INTO products (name, description, price, image, internal_cost) VALUES (?, ?, ?, ?, ?)`
  );
  insertProduct.run('Wireless Headphones', 'Noise-cancelling over-ear headphones.', 89.99, '/img/headphones.jpg', 41.00);
  insertProduct.run('Mechanical Keyboard', 'RGB hot-swappable mechanical keyboard.', 129.99, '/img/keyboard.jpg', 58.50);
  insertProduct.run('Smart Watch', 'Fitness tracking smart watch.', 199.99, '/img/watch.jpg', 90.00);
  insertProduct.run('USB-C Hub', '7-in-1 USB-C hub with HDMI.', 34.99, '/img/hub.jpg', 12.00);
  insertProduct.run('4K Webcam', 'Autofocus 4K webcam with mic.', 59.99, '/img/webcam.jpg', 22.00);

  const insertCoupon = db.prepare(
    `INSERT INTO coupons (code, discount_percent, active) VALUES (?, ?, ?)`
  );
  insertCoupon.run('WELCOME10', 10, 1);
  insertCoupon.run('INTERNAL_STAFF_90', 90, 1); // VULN: over-privileged coupon discoverable via IDOR/enum
}

module.exports = db;
