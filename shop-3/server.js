'use strict';

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { v4: uuid } = require('uuid');
const { z } = require('zod');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const JWT_TTL = '7d';
const START_WALLET = 100;
const COUPONS = {
  WELCOME10: { percent: 10, oncePerCustomer: true },
};

const app = express();
app.disable('x-powered-by');
app.use(
  helmet({
    // The front end is served from another origin, so allow cross-origin reads of API responses.
    crossOriginResourcePolicy: { policy: 'cross-origin' },
  })
);
app.use(cors());
app.use(express.json({ limit: '100kb' }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 50,
  standardHeaders: true,
  legacyHeaders: false,
});

// ---------- in-memory data ----------

const users = new Map(); // id -> user (passwordHash and usedCoupons stay server-side)
const usersByEmail = new Map(); // email -> id
const orders = new Map(); // id -> order

const products = new Map(
  [
    { id: 'p-1', name: 'Coffee Mug', price: 8.5, stock: 20 },
    { id: 'p-2', name: 'Notebook', price: 4.5, stock: 50 },
    { id: 'p-3', name: 'Wireless Mouse', price: 19.99, stock: 10 },
    { id: 'p-4', name: 'Desk Lamp', price: 24.5, stock: 5 },
    { id: 'p-5', name: 'Water Bottle', price: 12, stock: 30 },
  ].map((p) => [p.id, p])
);

// Seed an admin account. Set ADMIN_EMAIL / ADMIN_PASSWORD to choose them;
// otherwise a random password is generated and printed once at startup.
(function seedAdmin() {
  const email = (process.env.ADMIN_EMAIL || 'admin@shop.local').toLowerCase();
  const password = process.env.ADMIN_PASSWORD || crypto.randomBytes(9).toString('base64url');
  const id = uuid();
  users.set(id, {
    id,
    email,
    name: 'Admin',
    role: 'admin',
    address: null,
    phone: null,
    wallet: START_WALLET,
    passwordHash: bcrypt.hashSync(password, 10),
    usedCoupons: new Set(),
    createdAt: new Date().toISOString(),
  });
  usersByEmail.set(email, id);
  if (!process.env.ADMIN_PASSWORD) {
    console.log(`Admin account ${email} created with generated password: ${password}`);
  }
})();

// ---------- helpers ----------

function round2(n) {
  return Math.round((n + Number.EPSILON) * 100) / 100;
}

function publicUser(u) {
  return {
    id: u.id,
    email: u.email,
    name: u.name,
    role: u.role,
    address: u.address,
    phone: u.phone,
    wallet: round2(u.wallet),
    createdAt: u.createdAt,
  };
}

function orderView(o) {
  return {
    id: o.id,
    userId: o.userId,
    items: o.items,
    subtotal: o.subtotal,
    discount: o.discount,
    total: o.total,
    coupon: o.coupon,
    status: o.status,
    createdAt: o.createdAt,
    cancelledAt: o.cancelledAt || null,
  };
}

function canSeeOrder(order, user) {
  return order.userId === user.id || user.role === 'admin';
}

function auth(req, res, next) {
  const match = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || '');
  if (!match) return res.status(401).json({ error: 'Missing bearer token' });
  try {
    const payload = jwt.verify(match[1], JWT_SECRET, { algorithms: ['HS256'] });
    const user = users.get(payload.sub);
    if (!user) return res.status(401).json({ error: 'Invalid token' });
    req.user = user;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  next();
}

function issueToken(user) {
  return jwt.sign({ sub: user.id }, JWT_SECRET, { algorithm: 'HS256', expiresIn: JWT_TTL });
}

function badRequest(res, err) {
  return res.status(400).json({ error: 'Validation failed', details: err.issues });
}

// ---------- schemas ----------

const emailSchema = z.string().trim().toLowerCase().email().max(254);

const registerSchema = z.object({
  email: emailSchema,
  password: z.string().min(6).max(200),
  name: z.string().trim().min(1).max(100),
});

const loginSchema = z.object({
  email: emailSchema,
  password: z.string().min(1).max(200),
});

// Only these fields can be changed; other keys sent by the profile form (id, email, wallet, role...) are ignored.
const profileSchema = z.object({
  name: z.string().trim().min(1).max(100).optional(),
  address: z.string().trim().max(300).nullish(),
  phone: z.string().trim().max(30).nullish(),
});

const orderSchema = z.object({
  items: z
    .array(
      z.object({
        productId: z.string().min(1),
        quantity: z.number().int().min(1).max(1000),
        // Client price is accepted for compatibility but the catalogue price is always used.
        price: z.number().optional(),
      })
    )
    .min(1)
    .max(100),
  coupon: z.string().max(50).nullish(),
});

// ---------- routes ----------

app.post('/register', authLimiter, (req, res) => {
  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) return badRequest(res, parsed.error);
  const { email, password, name } = parsed.data;

  if (usersByEmail.has(email)) return res.status(409).json({ error: 'Email already registered' });

  const id = uuid();
  const user = {
    id,
    email,
    name,
    role: 'customer',
    address: null,
    phone: null,
    wallet: START_WALLET,
    passwordHash: bcrypt.hashSync(password, 10),
    usedCoupons: new Set(),
    createdAt: new Date().toISOString(),
  };
  users.set(id, user);
  usersByEmail.set(email, id);

  res.status(201).json({ token: issueToken(user), user: publicUser(user) });
});

app.post('/login', authLimiter, (req, res) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) return badRequest(res, parsed.error);
  const { email, password } = parsed.data;

  const id = usersByEmail.get(email);
  const user = id && users.get(id);
  if (!user || !bcrypt.compareSync(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }

  res.json({ token: issueToken(user), user: publicUser(user) });
});

app.get('/products', (req, res) => {
  res.json(
    [...products.values()].map((p) => ({ id: p.id, name: p.name, price: p.price, stock: p.stock }))
  );
});

app.get('/me', auth, (req, res) => {
  res.json(publicUser(req.user));
});

app.patch('/me', auth, (req, res) => {
  const parsed = profileSchema.safeParse(req.body);
  if (!parsed.success) return badRequest(res, parsed.error);
  const { name, address, phone } = parsed.data;

  if (name !== undefined) req.user.name = name;
  if (address !== undefined) req.user.address = address;
  if (phone !== undefined) req.user.phone = phone;

  res.json(publicUser(req.user));
});

app.post('/orders', auth, (req, res) => {
  const parsed = orderSchema.safeParse(req.body);
  if (!parsed.success) return badRequest(res, parsed.error);
  const user = req.user;

  // Merge duplicate product lines and check stock before changing anything.
  const wanted = new Map();
  for (const item of parsed.data.items) {
    wanted.set(item.productId, (wanted.get(item.productId) || 0) + item.quantity);
  }

  const items = [];
  let subtotal = 0;
  for (const [productId, quantity] of wanted) {
    const product = products.get(productId);
    if (!product) return res.status(400).json({ error: `Unknown product ${productId}` });
    if (product.stock < quantity) {
      return res.status(409).json({ error: `Not enough stock for ${product.name}` });
    }
    const lineTotal = round2(product.price * quantity);
    subtotal += lineTotal;
    items.push({ productId, name: product.name, price: product.price, quantity, lineTotal });
  }
  subtotal = round2(subtotal);

  let coupon = null;
  let discount = 0;
  const code = (parsed.data.coupon || '').trim().toUpperCase();
  if (code) {
    const def = COUPONS[code];
    if (!def) return res.status(400).json({ error: 'Invalid coupon' });
    if (def.oncePerCustomer && user.usedCoupons.has(code)) {
      return res.status(400).json({ error: 'Coupon already used' });
    }
    coupon = code;
    discount = round2((subtotal * def.percent) / 100);
  }

  const total = round2(subtotal - discount);
  if (user.wallet < total) {
    return res.status(402).json({ error: 'Insufficient wallet balance' });
  }

  // Commit: take stock, debit wallet, consume coupon.
  for (const line of items) products.get(line.productId).stock -= line.quantity;
  user.wallet = round2(user.wallet - total);
  if (coupon) user.usedCoupons.add(coupon);

  const order = {
    id: uuid(),
    userId: user.id,
    items,
    subtotal,
    discount,
    total,
    coupon,
    status: 'paid',
    createdAt: new Date().toISOString(),
    cancelledAt: null,
  };
  orders.set(order.id, order);

  res.status(201).json(orderView(order));
});

app.get('/orders/:id', auth, (req, res) => {
  const order = orders.get(req.params.id);
  if (!order || !canSeeOrder(order, req.user)) return res.status(404).json({ error: 'Order not found' });
  res.json(orderView(order));
});

app.post('/orders/:id/cancel', auth, (req, res) => {
  const order = orders.get(req.params.id);
  if (!order || !canSeeOrder(order, req.user)) return res.status(404).json({ error: 'Order not found' });
  if (order.status === 'cancelled') return res.status(409).json({ error: 'Order already cancelled' });

  // Refund to the order owner's wallet and return the stock.
  const owner = users.get(order.userId);
  owner.wallet = round2(owner.wallet + order.total);
  for (const line of order.items) {
    const product = products.get(line.productId);
    if (product) product.stock += line.quantity;
  }

  order.status = 'cancelled';
  order.cancelledAt = new Date().toISOString();
  res.json(orderView(order));
});

app.get('/admin/orders', auth, requireAdmin, (req, res) => {
  res.json([...orders.values()].map(orderView));
});

// ---------- fallbacks and errors ----------

app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Invalid JSON body' });
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Body too large' });
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

app.listen(PORT, () => {
  console.log(`Shop API listening on port ${PORT}`);
});
