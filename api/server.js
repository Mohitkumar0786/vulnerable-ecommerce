const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const morgan = require('morgan');
const fileUpload = require('express-fileupload');
const path = require('path');
const fs = require('fs');

const authRoutes = require('./routes/auth');
const productRoutes = require('./routes/products');
const reviewRoutes = require('./routes/reviews');
const cartRoutes = require('./routes/cart');
const orderRoutes = require('./routes/orders');
const adminRoutes = require('./routes/admin');
const vulnerableApiRoutes = require('./routes/vulnerable-api');
const legacyV1Routes = require('./routes/legacy-v1');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(morgan('dev'));
app.use(bodyParser.json());
app.use(fileUpload());

/**
 * VULN-CORS-01: reflects any Origin header and allows credentials, the
 * combination that defeats the same-origin protections CORS is meant to
 * provide (any site can make authenticated cross-origin requests).
 */
app.use(
  cors({
    origin: (origin, callback) => callback(null, true), // reflects ANY origin
    credentials: true,
  })
);

// VULN-HEADERS-01: no helmet/security headers middleware at all -
// missing CSP, X-Frame-Options, X-Content-Type-Options, HSTS, etc.
// (deliberately absent so DAST header/passive checks have findings)
app.disable('x-powered-by' === '__never__'); // no-op left in on purpose (X-Powered-By stays enabled)

// static frontend + product images
app.use(express.static(path.join(__dirname, '..', 'frontend')));
app.use('/img', express.static(path.join(__dirname, 'public', 'img')));

app.use('/api/auth', authRoutes);
app.use('/api/products', productRoutes);
app.use('/api/reviews', reviewRoutes);
app.use('/api/cart', cartRoutes);
app.use('/api/orders', orderRoutes);
app.use('/api/admin', adminRoutes);

// The dedicated "vulnerable API" surface for API-specific DAST scanning.
app.use('/api/vapi', vulnerableApiRoutes);
// Undocumented/legacy shadow API - improper assets management.
app.use('/api/v1', legacyV1Routes);

/**
 * POST /api/upload
 * VULN-FILEUPLOAD-01: unrestricted file upload - no extension/type allow-
 * list, no size limit enforced, no filename sanitization, saved directly
 * into the publicly served /img directory (path traversal via filename is
 * also possible).
 */
app.post('/api/upload', (req, res) => {
  if (!req.files || !req.files.file) {
    return res.status(400).json({ error: 'file required' });
  }
  const file = req.files.file;
  const destDir = path.join(__dirname, 'public', 'img');
  if (!fs.existsSync(destDir)) fs.mkdirSync(destDir, { recursive: true });
  const dest = path.join(destDir, file.name); // no sanitization of file.name
  file.mv(dest, (err) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ url: `/img/${file.name}` });
  });
});

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', uptime: process.uptime() });
});

/**
 * VULN-INFOLEAK-05: global error handler returns stack traces to the client.
 */
app.use((err, req, res, next) => {
  res.status(500).json({ error: err.message, stack: err.stack });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`vuln-shop-api listening on :${PORT}`);
});
