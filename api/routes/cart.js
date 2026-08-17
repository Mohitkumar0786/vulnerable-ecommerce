const express = require('express');
const router = express.Router();
const db = require('../db/init');
const { requireAuth } = require('../middleware/auth');

/**
 * POST /api/cart/checkout
 * VULN-BIZLOGIC-01: the client sends the line-item price and the server
 * trusts it instead of re-pricing from the products table -> price/quantity
 * tampering lets a user "buy" anything for $0.01.
 * VULN-BIZLOGIC-02: coupon code discount is applied purely client-declared
 * (percent sent by client, not looked up), enabling arbitrary discounts.
 */
router.post('/checkout', requireAuth, (req, res) => {
  const { items, coupon_discount_percent } = req.body || {};
  if (!Array.isArray(items)) return res.status(400).json({ error: 'items required' });

  let total = 0;
  for (const item of items) {
    // price and quantity both taken as-is from the request body
    total += (Number(item.price) || 0) * (Number(item.quantity) || 1);
  }
  const discount = Number(coupon_discount_percent) || 0;
  total = total - (total * discount) / 100;

  res.json({ total: Math.max(total, 0), items, discount_applied: discount });
});

module.exports = router;
