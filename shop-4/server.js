'use strict';

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const { z } = require('zod');

// ---------- config ----------
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-secret-change-me';
const JWT_EXPIRES_IN = '7d';
const START_WALLET = 100;
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || '')
  .split(',')
  .map((s) => s.trim().toLowerCase())
  .filter(Boolean);

const COUPONS = {
  WELCOME10: { percent: 10, oncePerCustomer: true },
};

// ---------- in-memory data ----------
const products = [
  { id: 1, name: 'Wireless Mouse', price: 25, stock: 50 },
  { id: 2, name: 'Mechanical Keyboard', price: 80, stock: 20 },
  { id: 3, name: 'USB-C Cable', price: 9.99, stock: 200 },
  { id: 4, name: 'Laptop Stand', price: 40, stock: 15 },
  { id: 5, name: 'Noise-Cancelling Headphones', price: 120, stock: 10 },
];

const users = new Map(); // id -> user record
const usersByEmail = new Map(); // email -> user record
const orders = new Map(); // id -> order

const newId = () => crypto.randomUUID();
const round2 = (n) => Math.round(n * 100) / 100;
const now = () => new Date().toISOString();

// Strip secrets before sending a user to the client.
function publicUser(u) {
  return {
    id: u.id,
    email: u.email,
    name: u.name,
    role: u.role,
    wallet: u.wallet,
    address: u.address,
    phone: u.phone,
    createdAt: u.createdAt,
  };
}

function issueToken(u) {
  return jwt.sign({ sub: u.id, role: u.role }, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
}

// ---------- validation schemas ----------
const registerSchema = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().min(6).max(200),
  name: z.string().trim().min(1).max(100),
});

const loginSchema = z.object({
  email: z.string().trim().toLowerCase().min(1).max(254),
  password: z.string().min(1).max(200),
});

const profileSchema = z.object({
  name: z.string().trim().min(1).max(100).optional(),
  address: z.string().trim().max(300).nullable().optional(),
  phone: z.string().trim().max(40).nullable().optional(),
});

const orderSchema = z.object({
  items: z
    .array(
      z.object({
        productId: z.coerce.number().int().positive(),
        quantity: z.coerce.number().int().min(1).max(1000),
        price: z.coerce.number().nonnegative().optional(), // ignored: server price is used
      })
    )
    .min(1)
    .max(100),
  coupon: z.string().nullable().optional(),
});

function sendValidationError(res, error) {
  return res.status(400).json({
    error: 'Validation failed',
    details: error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
  });
}

// ---------- middleware ----------
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const match = /^Bearer\s+(.+)$/i.exec(header);
  if (!match) return res.status(401).json({ error: 'Missing bearer token' });
  try {
    const payload = jwt.verify(match[1], JWT_SECRET);
    const user = users.get(payload.sub);
    if (!user) return res.status(401).json({ error: 'Invalid token' });
    req.user = user;
    return next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin only' });
  }
  return next();
}

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 50,
  standardHeaders: true,
  legacyHeaders: false,
});

// ---------- app ----------
const app = express();
app.disable('x-powered-by');
app.use(cors());
app.use(helmet());
app.use(express.json({ limit: '100kb' }));

// Auth
app.post(
  '/register',
  authLimiter,
  wrap(async (req, res) => {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) return sendValidationError(res, parsed.error);
    const { email, password, name } = parsed.data;

    if (usersByEmail.has(email)) {
      return res.status(409).json({ error: 'Email already registered' });
    }

    const user = {
      id: newId(),
      email,
      name,
      passwordHash: await bcrypt.hash(password, 10),
      role: ADMIN_EMAILS.includes(email) ? 'admin' : 'customer',
      wallet: START_WALLET,
      address: '',
      phone: '',
      usedCoupons: new Set(),
      createdAt: now(),
    };
    users.set(user.id, user);
    usersByEmail.set(email, user);

    return res.status(201).json({ token: issueToken(user), user: publicUser(user) });
  })
);

app.post(
  '/login',
  authLimiter,
  wrap(async (req, res) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) return sendValidationError(res, parsed.error);
    const { email, password } = parsed.data;

    const user = usersByEmail.get(email);
    const ok = user && (await bcrypt.compare(password, user.passwordHash));
    if (!ok) return res.status(401).json({ error: 'Invalid email or password' });

    return res.json({ token: issueToken(user), user: publicUser(user) });
  })
);

// Products
app.get('/products', (req, res) => {
  res.json(products);
});

// Profile
app.get('/me', auth, (req, res) => {
  res.json(publicUser(req.user));
});

app.patch('/me', auth, (req, res) => {
  // Only name, address and phone can be changed; any other fields in the
  // sent user object (email, role, wallet, id, ...) are ignored.
  const parsed = profileSchema.safeParse(req.body);
  if (!parsed.success) return sendValidationError(res, parsed.error);
  const { name, address, phone } = parsed.data;

  if (name !== undefined) req.user.name = name;
  if (address !== undefined) req.user.address = address ?? '';
  if (phone !== undefined) req.user.phone = phone ?? '';

  res.json(publicUser(req.user));
});

// Orders
app.post('/orders', auth, (req, res) => {
  const parsed = orderSchema.safeParse(req.body);
  if (!parsed.success) return sendValidationError(res, parsed.error);
  const { items, coupon } = parsed.data;
  const user = req.user;

  // Merge repeated product lines and validate everything before changing state.
  const qtyByProduct = new Map();
  for (const it of items) {
    qtyByProduct.set(it.productId, (qtyByProduct.get(it.productId) || 0) + it.quantity);
  }

  const lines = [];
  let subtotal = 0;
  for (const [productId, quantity] of qtyByProduct) {
    const product = products.find((p) => p.id === productId);
    if (!product) return res.status(400).json({ error: `Unknown product ${productId}` });
    if (product.stock < quantity) {
      return res.status(409).json({ error: `Not enough stock for ${product.name}` });
    }
    const lineTotal = round2(product.price * quantity);
    subtotal += lineTotal;
    lines.push({
      productId: product.id,
      name: product.name,
      quantity,
      price: product.price,
      lineTotal,
    });
  }
  subtotal = round2(subtotal);

  let discount = 0;
  let couponCode = null;
  if (coupon) {
    const code = String(coupon).trim().toUpperCase();
    const rule = COUPONS[code];
    if (!rule) return res.status(400).json({ error: 'Invalid coupon' });
    if (rule.oncePerCustomer && user.usedCoupons.has(code)) {
      return res.status(400).json({ error: 'Coupon already used' });
    }
    discount = round2((subtotal * rule.percent) / 100);
    couponCode = code;
  }

  const total = round2(subtotal - discount);
  if (user.wallet < total) {
    return res.status(402).json({ error: 'Insufficient wallet balance' });
  }

  // Commit: stock, wallet, coupon usage, order.
  for (const [productId, quantity] of qtyByProduct) {
    products.find((p) => p.id === productId).stock -= quantity;
  }
  user.wallet = round2(user.wallet - total);
  if (couponCode) user.usedCoupons.add(couponCode);

  const order = {
    id: newId(),
    userId: user.id,
    items: lines,
    subtotal,
    discount,
    coupon: couponCode,
    total,
    status: 'paid',
    createdAt: now(),
    updatedAt: now(),
  };
  orders.set(order.id, order);

  return res.status(201).json(order);
});

function canSeeOrder(user, order) {
  return user.role === 'admin' || order.userId === user.id;
}

app.get('/orders/:id', auth, (req, res) => {
  const order = orders.get(req.params.id);
  if (!order || !canSeeOrder(req.user, order)) {
    return res.status(404).json({ error: 'Order not found' });
  }
  return res.json(order);
});

app.post('/orders/:id/cancel', auth, (req, res) => {
  const order = orders.get(req.params.id);
  if (!order || !canSeeOrder(req.user, order)) {
    return res.status(404).json({ error: 'Order not found' });
  }
  if (order.status === 'cancelled') {
    return res.status(400).json({ error: 'Order already cancelled' });
  }

  // Restore stock and refund the wallet.
  for (const line of order.items) {
    const product = products.find((p) => p.id === line.productId);
    if (product) product.stock += line.quantity;
  }
  const owner = users.get(order.userId);
  if (owner) owner.wallet = round2(owner.wallet + order.total);

  order.status = 'cancelled';
  order.updatedAt = now();
  return res.json(order);
});

// Admin
app.get('/admin/orders', auth, requireAdmin, (req, res) => {
  res.json(Array.from(orders.values()));
});

// ---------- fallbacks ----------
app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Invalid JSON body' });
  }
  if (err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Body too large' });
  }
  console.error(err);
  return res.status(500).json({ error: 'Internal server error' });
});

app.listen(PORT, () => {
  console.log(`Shop API listening on port ${PORT}`);
});

module.exports = app;
