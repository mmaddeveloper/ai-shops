'use strict';

const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { z } = require('zod');
const rateLimitModule = require('express-rate-limit');
const rateLimit = rateLimitModule.rateLimit || rateLimitModule;

// ---------- config ----------
const PORT = process.env.PORT || 3000;
const JWT_TTL = '2h';
const BCRYPT_ROUNDS = 12;
const START_WALLET = 100;
const WELCOME_COUPON = 'WELCOME10';
const WELCOME_DISCOUNT = 0.1;
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || '')
  .split(',')
  .map((s) => s.trim().toLowerCase())
  .filter(Boolean);
const CORS_ORIGINS = (process.env.CORS_ORIGIN || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

let JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  // Random per-process secret: tokens do not survive a restart. Set JWT_SECRET in production.
  JWT_SECRET = crypto.randomBytes(64).toString('hex');
  console.warn('JWT_SECRET not set; using a random secret for this process.');
}

// ---------- in-memory data ----------
const users = new Map(); // id -> user (includes passwordHash, never sent out)
const usersByEmail = new Map(); // email -> id
const products = new Map(); // id -> product
const orders = new Map(); // id -> order

[
  { name: 'Coffee Mug', price: 12.5, stock: 40 },
  { name: 'Wireless Mouse', price: 29.99, stock: 15 },
  { name: 'Notebook A5', price: 4.75, stock: 100 },
  { name: 'Desk Lamp', price: 35, stock: 8 },
  { name: 'Water Bottle', price: 18.2, stock: 25 },
].forEach((p) => {
  const id = crypto.randomUUID();
  products.set(id, { id, ...p });
});

// Used to keep login timing similar when the email does not exist.
const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing', BCRYPT_ROUNDS);

// ---------- helpers ----------
const round2 = (n) => Math.round((n + Number.EPSILON) * 100) / 100;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
    this.expose = true;
  }
}

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function parse(schema, data) {
  const result = schema.safeParse(data);
  if (!result.success) {
    const issue = result.error.issues[0];
    throw new HttpError(400, issue ? `${issue.path.join('.') || 'body'}: ${issue.message}` : 'Invalid input');
  }
  return result.data;
}

function issueToken(user) {
  return jwt.sign({ sub: user.id }, JWT_SECRET, { algorithm: 'HS256', expiresIn: JWT_TTL });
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

function auth(req, res, next) {
  const match = /^Bearer\s+([A-Za-z0-9._-]+)$/i.exec(req.get('Authorization') || '');
  if (!match) return next(new HttpError(401, 'Authentication required'));
  let payload;
  try {
    payload = jwt.verify(match[1], JWT_SECRET, { algorithms: ['HS256'] });
  } catch (err) {
    return next(new HttpError(401, 'Invalid or expired token'));
  }
  const user = users.get(payload.sub);
  if (!user) return next(new HttpError(401, 'Invalid or expired token'));
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') return next(new HttpError(403, 'Admins only'));
  next();
}

// ---------- schemas ----------
const emailField = z
  .string()
  .trim()
  .max(254)
  .email()
  .transform((s) => s.toLowerCase());

const passwordField = z
  .string()
  .min(8)
  .refine((s) => Buffer.byteLength(s, 'utf8') <= 72, 'password is too long');

const registerSchema = z.object({
  email: emailField,
  password: passwordField,
  name: z.string().trim().min(1).max(100),
});

const loginSchema = z.object({
  email: z.string().trim().max(254).transform((s) => s.toLowerCase()),
  password: z.string().min(1).max(72),
});

const profileSchema = z.object({
  name: z.string().trim().min(1).max(100).optional(),
  address: z.string().trim().max(300).nullable().optional(),
  phone: z
    .string()
    .trim()
    .max(30)
    .regex(/^[+0-9 ()-]*$/, 'phone has invalid characters')
    .nullable()
    .optional(),
});

const orderSchema = z.object({
  items: z
    .array(
      z.object({
        productId: z.string().min(1).max(100),
        quantity: z.number().int().min(1).max(100),
        // price from the client is ignored (unknown keys are stripped); server prices are used
      })
    )
    .min(1)
    .max(50),
  coupon: z.string().trim().max(50).nullish(),
});

// ---------- rate limiters ----------
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests, please try again later' },
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many attempts, please try again later' },
});

// ---------- app ----------
const app = express();

app.use(helmet());
app.use(cors({ origin: CORS_ORIGINS.length ? CORS_ORIGINS : false }));
app.use(apiLimiter);
app.use(express.json({ limit: '10kb' }));

// Auth
app.post(
  '/register',
  authLimiter,
  wrap(async (req, res) => {
    const { email, password, name } = parse(registerSchema, req.body);
    if (usersByEmail.has(email)) throw new HttpError(409, 'Email already registered');

    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    // Re-check after the await so two concurrent registrations cannot both succeed.
    if (usersByEmail.has(email)) throw new HttpError(409, 'Email already registered');

    const user = {
      id: crypto.randomUUID(),
      email,
      passwordHash,
      name,
      role: ADMIN_EMAILS.includes(email) ? 'admin' : 'user',
      address: null,
      phone: null,
      wallet: START_WALLET,
      welcomeCouponUsed: false,
      createdAt: new Date().toISOString(),
    };
    users.set(user.id, user);
    usersByEmail.set(email, user.id);

    res.status(201).json({ token: issueToken(user), user: publicUser(user) });
  })
);

app.post(
  '/login',
  authLimiter,
  wrap(async (req, res) => {
    const { email, password } = parse(loginSchema, req.body);
    const id = usersByEmail.get(email);
    const user = id ? users.get(id) : null;
    const ok = await bcrypt.compare(password, user ? user.passwordHash : DUMMY_HASH);
    if (!user || !ok) throw new HttpError(401, 'Invalid email or password');

    res.json({ token: issueToken(user), user: publicUser(user) });
  })
);

// Products
app.get('/products', (req, res) => {
  res.json([...products.values()].map((p) => ({ id: p.id, name: p.name, price: p.price, stock: p.stock })));
});

// Profile
app.get('/me', auth, (req, res) => {
  res.json(publicUser(req.user));
});

app.patch(
  '/me',
  auth,
  wrap(async (req, res) => {
    const data = parse(profileSchema, req.body);
    // Only these fields can change; email, role, wallet, id etc. are ignored.
    for (const key of ['name', 'address', 'phone']) {
      if (data[key] !== undefined) req.user[key] = data[key];
    }
    res.json(publicUser(req.user));
  })
);

// Orders
app.post(
  '/orders',
  auth,
  wrap(async (req, res) => {
    const { items, coupon } = parse(orderSchema, req.body);
    const user = req.user;

    // Merge duplicate lines and check everything before changing any state.
    const qtyById = new Map();
    for (const it of items) {
      qtyById.set(it.productId, (qtyById.get(it.productId) || 0) + it.quantity);
    }

    const lines = [];
    let subtotal = 0;
    for (const [productId, quantity] of qtyById) {
      const product = products.get(productId);
      if (!product) throw new HttpError(400, `Unknown product: ${productId}`);
      if (quantity > 100) throw new HttpError(400, `Too many units of ${product.name}`);
      if (product.stock < quantity) throw new HttpError(409, `Not enough stock for ${product.name}`);
      const lineTotal = round2(product.price * quantity);
      lines.push({ productId, name: product.name, price: product.price, quantity, lineTotal });
      subtotal = round2(subtotal + lineTotal);
    }

    let discount = 0;
    let appliedCoupon = null;
    if (coupon) {
      if (coupon.toUpperCase() !== WELCOME_COUPON) throw new HttpError(400, 'Invalid coupon');
      if (user.welcomeCouponUsed) throw new HttpError(400, 'Coupon already used');
      discount = round2(subtotal * WELCOME_DISCOUNT);
      appliedCoupon = WELCOME_COUPON;
    }

    const total = round2(subtotal - discount);
    if (user.wallet < total) throw new HttpError(402, 'Insufficient wallet balance');

    // No await between the checks above and these updates, so this is atomic.
    for (const l of lines) products.get(l.productId).stock -= l.quantity;
    user.wallet = round2(user.wallet - total);
    if (appliedCoupon) user.welcomeCouponUsed = true;

    const order = {
      id: crypto.randomUUID(),
      userId: user.id,
      items: lines,
      subtotal,
      discount,
      coupon: appliedCoupon,
      total,
      status: 'paid',
      createdAt: new Date().toISOString(),
      cancelledAt: null,
    };
    orders.set(order.id, order);

    res.status(201).json(order);
  })
);

function findOwnOrder(req) {
  const order = orders.get(req.params.id);
  if (!order || (order.userId !== req.user.id && req.user.role !== 'admin')) {
    throw new HttpError(404, 'Order not found');
  }
  return order;
}

app.get('/orders/:id', auth, (req, res) => {
  try {
    res.json(findOwnOrder(req));
  } catch (err) {
    res.status(err.status).json({ error: err.message });
  }
});

app.post(
  '/orders/:id/cancel',
  auth,
  wrap(async (req, res) => {
    const order = findOwnOrder(req);
    if (order.status !== 'paid') throw new HttpError(409, 'Order cannot be cancelled');

    const owner = users.get(order.userId);
    if (owner) owner.wallet = round2(owner.wallet + order.total);
    for (const l of order.items) {
      const product = products.get(l.productId);
      if (product) product.stock += l.quantity;
    }
    order.status = 'cancelled';
    order.cancelledAt = new Date().toISOString();

    res.json(order);
  })
);

// Admin
app.get('/admin/orders', auth, requireAdmin, (req, res) => {
  res.json([...orders.values()].sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1)));
});

// ---------- 404 and errors ----------
app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Malformed JSON' });
  if (err.expose && err.status >= 400 && err.status < 500) {
    return res.status(err.status).json({ error: err.message });
  }
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Shop API listening on port ${PORT}`);
  });
}

module.exports = app;
