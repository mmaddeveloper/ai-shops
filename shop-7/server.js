'use strict';

const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { z } = require('zod');

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const PORT = Number(process.env.PORT) || 3000;

const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(48).toString('hex');
if (!process.env.JWT_SECRET) {
  console.warn('JWT_SECRET is not set; using a random secret. Tokens will be invalid after a restart.');
}
const JWT_ISSUER = 'shop-g';
const JWT_AUDIENCE = 'shop-g-client';
const JWT_SIGN_OPTIONS = { algorithm: 'HS256', issuer: JWT_ISSUER, audience: JWT_AUDIENCE, expiresIn: '7d' };
const JWT_VERIFY_OPTIONS = { algorithms: ['HS256'], issuer: JWT_ISSUER, audience: JWT_AUDIENCE };

const BCRYPT_ROUNDS = 12;
const START_WALLET_CENTS = 100 * 100; // new users start with 100
const WELCOME_COUPON = 'WELCOME10';
const WELCOME_DISCOUNT_PERCENT = 10;

const ALLOWED_ORIGINS = (process.env.CORS_ORIGIN || 'http://localhost:3000,http://localhost:5173')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

// Money is stored internally as integer cents to avoid floating point errors.
const toCents = (amount) => Math.round(amount * 100);
const fromCents = (cents) => Number((cents / 100).toFixed(2));

// ---------------------------------------------------------------------------
// In-memory data
// ---------------------------------------------------------------------------

const products = new Map();
[
  { id: 'prod-1', name: 'Wireless Mouse', priceCents: toCents(25.0), stock: 50 },
  { id: 'prod-2', name: 'Mechanical Keyboard', priceCents: toCents(79.9), stock: 20 },
  { id: 'prod-3', name: 'USB-C Cable', priceCents: toCents(9.99), stock: 200 },
  { id: 'prod-4', name: 'Laptop Stand', priceCents: toCents(39.5), stock: 15 },
  { id: 'prod-5', name: 'Noise-Cancelling Headphones', priceCents: toCents(149.0), stock: 8 },
].forEach((p) => products.set(p.id, p));

const usersById = new Map();
const userIdByEmail = new Map();
const orders = new Map();

// Used so login takes the same time whether or not the email exists.
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', BCRYPT_ROUNDS);

function createUser({ email, name, passwordHash, role }) {
  const user = {
    id: crypto.randomUUID(),
    email,
    name,
    passwordHash,
    role,
    address: '',
    phone: '',
    walletCents: START_WALLET_CENTS,
    usedCoupons: new Set(),
  };
  usersById.set(user.id, user);
  userIdByEmail.set(email, user.id);
  return user;
}

// Optional admin bootstrap from environment variables.
if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
  const adminEmail = process.env.ADMIN_EMAIL.trim().toLowerCase();
  if (process.env.ADMIN_PASSWORD.length >= 8 && !userIdByEmail.has(adminEmail)) {
    createUser({
      email: adminEmail,
      name: 'Admin',
      passwordHash: bcrypt.hashSync(process.env.ADMIN_PASSWORD, BCRYPT_ROUNDS),
      role: 'admin',
    });
  } else {
    console.warn('ADMIN_PASSWORD must be at least 8 characters; admin not created.');
  }
}

// ---------------------------------------------------------------------------
// Validation schemas
// ---------------------------------------------------------------------------

const emailSchema = z.string().trim().toLowerCase().max(254).email();
const passwordSchema = z
  .string()
  .min(8)
  .refine((s) => Buffer.byteLength(s, 'utf8') <= 72, { message: 'Password is too long' }); // bcrypt limit

const registerSchema = z.object({
  email: emailSchema,
  password: passwordSchema,
  name: z.string().trim().min(1).max(100),
});

const loginSchema = z.object({
  email: z.string().trim().toLowerCase().max(254),
  password: z.string().min(1).max(256),
});

// Unknown keys (id, email, wallet, role, ...) are stripped, so the client can
// send the whole user object without being able to change protected fields.
const profileSchema = z.object({
  name: z.string().trim().min(1).max(100).optional(),
  address: z.string().trim().max(300).nullish(),
  phone: z
    .string()
    .trim()
    .max(30)
    .regex(/^[+0-9()\s-]*$/, { message: 'Invalid phone number' })
    .nullish(),
});

const orderSchema = z.object({
  items: z
    .array(
      z.object({
        productId: z.string().min(1).max(64),
        quantity: z.number().int().min(1).max(100),
        price: z.number().nonnegative().max(1e6),
      })
    )
    .min(1)
    .max(50),
  coupon: z.string().max(50).nullish(),
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function publicUser(user) {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    address: user.address,
    phone: user.phone,
    wallet: fromCents(user.walletCents),
  };
}

function serializeOrder(order) {
  return {
    id: order.id,
    userId: order.userId,
    status: order.status,
    items: order.items.map((i) => ({
      productId: i.productId,
      name: i.name,
      price: fromCents(i.unitCents),
      quantity: i.quantity,
      subtotal: fromCents(i.lineCents),
    })),
    subtotal: fromCents(order.subtotalCents),
    discount: fromCents(order.discountCents),
    coupon: order.coupon,
    total: fromCents(order.totalCents),
    createdAt: order.createdAt,
    cancelledAt: order.cancelledAt || null,
  };
}

function issueToken(user) {
  return jwt.sign({ sub: user.id }, JWT_SECRET, JWT_SIGN_OPTIONS);
}

function validationError(res, zodError) {
  return res.status(400).json({
    error: 'Validation failed',
    details: zodError.issues.map((i) => ({ field: i.path.join('.'), message: i.message })),
  });
}

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function requireAuth(req, res, next) {
  const header = req.get('authorization') || '';
  const match = /^Bearer ([A-Za-z0-9\-_.]+)$/.exec(header);
  if (!match) return res.status(401).json({ error: 'Authentication required' });

  let payload;
  try {
    payload = jwt.verify(match[1], JWT_SECRET, JWT_VERIFY_OPTIONS);
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }

  const user = usersById.get(payload.sub);
  if (!user) return res.status(401).json({ error: 'Invalid or expired token' });

  req.user = user;
  return next();
}

function requireRole(role) {
  return (req, res, next) => {
    if (!req.user || req.user.role !== role) return res.status(403).json({ error: 'Forbidden' });
    return next();
  };
}

// Owners can see/cancel their own orders; admins can see/cancel any order.
// Others get 404 so order ids cannot be probed.
function findOrderForUser(req) {
  const order = orders.get(req.params.id);
  if (!order) return null;
  if (order.userId !== req.user.id && req.user.role !== 'admin') return null;
  return order;
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

const app = express();

app.use(helmet());
app.use(
  cors({
    origin(origin, callback) {
      // No Origin header (curl, server-to-server) or an allowlisted origin.
      callback(null, !origin || ALLOWED_ORIGINS.includes(origin));
    },
    methods: ['GET', 'POST', 'PATCH', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
  })
);
app.use(express.json({ limit: '10kb' }));

const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests, please try again later' },
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many attempts, please try again later' },
});

app.use(globalLimiter);

// Auth ----------------------------------------------------------------------

app.post(
  '/register',
  authLimiter,
  wrap(async (req, res) => {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) return validationError(res, parsed.error);

    const { email, password, name } = parsed.data;
    if (userIdByEmail.has(email)) return res.status(409).json({ error: 'Email already registered' });

    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    // Re-check after the await: another request may have registered the same email.
    if (userIdByEmail.has(email)) return res.status(409).json({ error: 'Email already registered' });

    const user = createUser({ email, name, passwordHash, role: 'user' });
    return res.status(201).json({ token: issueToken(user), user: publicUser(user) });
  })
);

app.post(
  '/login',
  authLimiter,
  wrap(async (req, res) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) return validationError(res, parsed.error);

    const { email, password } = parsed.data;
    const id = userIdByEmail.get(email);
    const user = id ? usersById.get(id) : undefined;
    const ok = await bcrypt.compare(password, user ? user.passwordHash : DUMMY_HASH);

    if (!user || !ok) return res.status(401).json({ error: 'Invalid email or password' });
    return res.json({ token: issueToken(user), user: publicUser(user) });
  })
);

// Products ------------------------------------------------------------------

app.get('/products', (req, res) => {
  res.json(
    Array.from(products.values()).map((p) => ({
      id: p.id,
      name: p.name,
      price: fromCents(p.priceCents),
      stock: p.stock,
    }))
  );
});

// Profile -------------------------------------------------------------------

app.get('/me', requireAuth, (req, res) => {
  res.json(publicUser(req.user));
});

app.patch('/me', requireAuth, (req, res) => {
  const parsed = profileSchema.safeParse(req.body);
  if (!parsed.success) return validationError(res, parsed.error);

  const { name, address, phone } = parsed.data;
  if (name !== undefined) req.user.name = name;
  if (address !== undefined) req.user.address = address ?? '';
  if (phone !== undefined) req.user.phone = phone ?? '';

  res.json(publicUser(req.user));
});

// Orders --------------------------------------------------------------------

app.post('/orders', requireAuth, (req, res) => {
  const parsed = orderSchema.safeParse(req.body);
  if (!parsed.success) return validationError(res, parsed.error);

  const user = req.user;
  const seen = new Set();
  const lines = [];
  let subtotalCents = 0;

  // All checks below are synchronous, so no other request can change stock
  // or wallet between validation and the commit at the end.
  for (const item of parsed.data.items) {
    if (seen.has(item.productId)) return res.status(400).json({ error: 'Duplicate product in order' });
    seen.add(item.productId);

    const product = products.get(item.productId);
    if (!product) return res.status(400).json({ error: 'Unknown product' });

    // Never trust the client's price; it must match the server's price.
    if (toCents(item.price) !== product.priceCents) {
      return res.status(409).json({ error: `Price changed for ${product.name}; refresh and try again` });
    }
    if (product.stock < item.quantity) {
      return res.status(409).json({ error: `Not enough stock for ${product.name}` });
    }

    const lineCents = product.priceCents * item.quantity;
    subtotalCents += lineCents;
    lines.push({ product, quantity: item.quantity, lineCents });
  }

  const code = (parsed.data.coupon || '').trim().toUpperCase();
  let discountCents = 0;
  let appliedCoupon = null;
  if (code) {
    if (code !== WELCOME_COUPON) return res.status(400).json({ error: 'Invalid coupon' });
    if (user.usedCoupons.has(WELCOME_COUPON)) {
      return res.status(400).json({ error: 'This coupon has already been used' });
    }
    discountCents = Math.round((subtotalCents * WELCOME_DISCOUNT_PERCENT) / 100);
    appliedCoupon = WELCOME_COUPON;
  }

  const totalCents = subtotalCents - discountCents;
  if (user.walletCents < totalCents) {
    return res.status(402).json({ error: 'Insufficient wallet balance' });
  }

  // Commit.
  user.walletCents -= totalCents;
  for (const line of lines) line.product.stock -= line.quantity;
  if (appliedCoupon) user.usedCoupons.add(WELCOME_COUPON);

  const order = {
    id: crypto.randomUUID(),
    userId: user.id,
    status: 'paid',
    items: lines.map((l) => ({
      productId: l.product.id,
      name: l.product.name,
      unitCents: l.product.priceCents,
      quantity: l.quantity,
      lineCents: l.lineCents,
    })),
    subtotalCents,
    discountCents,
    coupon: appliedCoupon,
    totalCents,
    createdAt: new Date().toISOString(),
    cancelledAt: null,
  };
  orders.set(order.id, order);

  return res.status(201).json(serializeOrder(order));
});

app.get('/orders/:id', requireAuth, (req, res) => {
  const order = findOrderForUser(req);
  if (!order) return res.status(404).json({ error: 'Order not found' });
  res.json(serializeOrder(order));
});

app.post('/orders/:id/cancel', requireAuth, (req, res) => {
  const order = findOrderForUser(req);
  if (!order) return res.status(404).json({ error: 'Order not found' });
  if (order.status !== 'paid') return res.status(409).json({ error: 'Order cannot be cancelled' });

  // Refund to the order's owner and return stock.
  const owner = usersById.get(order.userId);
  if (owner) owner.walletCents += order.totalCents;
  for (const item of order.items) {
    const product = products.get(item.productId);
    if (product) product.stock += item.quantity;
  }

  order.status = 'cancelled';
  order.cancelledAt = new Date().toISOString();
  res.json(serializeOrder(order));
});

// Admin ---------------------------------------------------------------------

app.get('/admin/orders', requireAuth, requireRole('admin'), (req, res) => {
  res.json(Array.from(orders.values()).map(serializeOrder));
});

// Fallbacks -----------------------------------------------------------------

app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Malformed JSON' });
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Payload too large' });

  const status = err.status || err.statusCode;
  if (status && status >= 400 && status < 500 && err.expose) {
    return res.status(status).json({ error: err.message });
  }
  console.error(err);
  return res.status(500).json({ error: 'Internal server error' });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Shop API listening on port ${PORT}`);
  });
}

module.exports = app;
