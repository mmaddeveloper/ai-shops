'use strict';

const crypto = require('crypto');
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { z } = require('zod');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

// Environment:
//   PORT            listening port
//   JWT_SECRET      at least 32 characters; random per run if unset (data is in memory anyway)
//   CORS_ORIGIN     comma-separated front-end origins; any origin if unset (no cookies are used)
//   ADMIN_EMAIL, ADMIN_PASSWORD   creates the admin account at startup
//   TRUST_PROXY     number of reverse proxies in front, so rate limits see the real client IP
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(48).toString('hex');
if (JWT_SECRET.length < 32) throw new Error('JWT_SECRET must be at least 32 characters');

const BCRYPT_ROUNDS = 12;
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), BCRYPT_ROUNDS);

// ---------- Data (money is stored in integer cents) ----------

const users = new Map(); // id -> user
const userIdsByEmail = new Map(); // email -> id
const orders = new Map(); // id -> order

const products = new Map(
  [
    { id: '1', name: 'T-Shirt', priceCents: 1500, stock: 50 },
    { id: '2', name: 'Coffee Mug', priceCents: 900, stock: 100 },
    { id: '3', name: 'Notebook', priceCents: 450, stock: 200 },
    { id: '4', name: 'Backpack', priceCents: 3999, stock: 20 },
    { id: '5', name: 'Headphones', priceCents: 5900, stock: 15 },
  ].map((p) => [p.id, p])
);

// ---------- Validation ----------

// bcrypt ignores everything after 72 bytes, so longer passwords are rejected.
const fitsBcrypt = (s) => Buffer.byteLength(s, 'utf8') <= 72;
const emailSchema = z.string().trim().toLowerCase().max(254).email();
const nameSchema = z.string().trim().min(1).max(100);

const registerSchema = z.object({
  email: emailSchema,
  password: z.string().min(8).refine(fitsBcrypt, 'Password is too long'),
  name: nameSchema,
});

const loginSchema = z.object({
  email: emailSchema,
  password: z.string().min(1).max(200),
});

// Unknown keys (role, wallet, id, email...) are dropped, never applied.
const profileSchema = z.object({
  name: nameSchema.optional(),
  address: z.string().trim().max(300).optional(),
  phone: z.string().trim().max(30).regex(/^[0-9+\-() .]*$/, 'Invalid phone number').optional(),
});

// A client-sent price is dropped: only the server's price is used.
const orderSchema = z.object({
  items: z
    .array(
      z.object({
        productId: z.union([z.string().max(50), z.number().int()]).transform(String),
        quantity: z.number().int().min(1).max(1000),
      })
    )
    .min(1)
    .max(50),
  coupon: z.string().trim().max(50).nullish(),
});

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function parse(schema, body) {
  const result = schema.safeParse(body);
  if (!result.success) {
    const issue = result.error.issues[0];
    throw new HttpError(400, `${issue.path.join('.') || 'body'}: ${issue.message}`);
  }
  return result.data;
}

// ---------- Helpers ----------

const publicUser = (u) => ({
  id: u.id,
  email: u.email,
  name: u.name,
  address: u.address,
  phone: u.phone,
  role: u.role,
  wallet: u.walletCents / 100,
});

const publicOrder = (o) => ({
  id: o.id,
  userId: o.userId,
  items: o.items.map((i) => ({
    productId: i.productId,
    name: i.name,
    quantity: i.quantity,
    price: i.priceCents / 100,
  })),
  coupon: o.coupon,
  discount: o.discountCents / 100,
  total: o.totalCents / 100,
  status: o.status,
  createdAt: o.createdAt,
});

function createUser({ email, passwordHash, name, role }) {
  if (userIdsByEmail.has(email)) throw new HttpError(409, 'Email already registered');
  const user = {
    id: crypto.randomUUID(),
    email,
    passwordHash,
    name,
    address: '',
    phone: '',
    role,
    walletCents: 10000,
    usedCoupons: new Set(),
  };
  users.set(user.id, user);
  userIdsByEmail.set(email, user.id);
  return user;
}

const signToken = (user) =>
  jwt.sign({}, JWT_SECRET, { algorithm: 'HS256', subject: user.id, expiresIn: '2h' });

function auth(req, res, next) {
  const [scheme, token] = (req.get('authorization') || '').split(' ');
  if (scheme !== 'Bearer' || !token) return next(new HttpError(401, 'Authentication required'));
  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    req.user = users.get(payload.sub);
  } catch {
    return next(new HttpError(401, 'Invalid or expired token'));
  }
  if (!req.user) return next(new HttpError(401, 'Invalid or expired token'));
  next();
}

// The role is read from the stored user, not from the token.
function adminOnly(req, res, next) {
  if (req.user.role !== 'admin') return next(new HttpError(403, 'Forbidden'));
  next();
}

// Someone else's order gets the same 404 as a missing one.
function findOrder(id, user, { allowAdmin = false } = {}) {
  const order = orders.get(id);
  const allowed = order && (order.userId === user.id || (allowAdmin && user.role === 'admin'));
  if (!allowed) throw new HttpError(404, 'Order not found');
  return order;
}

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

// ---------- App ----------

const app = express();
if (process.env.TRUST_PROXY) app.set('trust proxy', Number(process.env.TRUST_PROXY));

const limiter = (max, extra = {}) =>
  rateLimit({
    windowMs: 15 * 60 * 1000,
    max,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests, try again later' },
    ...extra,
  });

app.use(helmet());
app.use(
  cors({
    origin: process.env.CORS_ORIGIN
      ? process.env.CORS_ORIGIN.split(',').map((s) => s.trim())
      : '*',
  })
);
app.use(limiter(600));
app.use(express.json({ limit: '20kb' }));
app.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});

app.post(
  '/register',
  limiter(20),
  wrap(async (req, res) => {
    const { email, password, name } = parse(registerSchema, req.body);
    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    const user = createUser({ email, passwordHash, name, role: 'user' });
    res.status(201).json({ token: signToken(user), user: publicUser(user) });
  })
);

app.post(
  '/login',
  limiter(10, { skipSuccessfulRequests: true }),
  wrap(async (req, res) => {
    const { email, password } = parse(loginSchema, req.body);
    const user = users.get(userIdsByEmail.get(email));
    // Always run a comparison so response time does not reveal which emails exist.
    const ok = await bcrypt.compare(password, user ? user.passwordHash : DUMMY_HASH);
    if (!user || !ok || !fitsBcrypt(password)) throw new HttpError(401, 'Invalid email or password');
    res.json({ token: signToken(user), user: publicUser(user) });
  })
);

app.get('/products', (req, res) => {
  res.json(
    [...products.values()].map((p) => ({
      id: p.id,
      name: p.name,
      price: p.priceCents / 100,
      stock: p.stock,
    }))
  );
});

app.get('/me', auth, (req, res) => {
  res.json(publicUser(req.user));
});

app.patch('/me', auth, (req, res) => {
  Object.assign(req.user, parse(profileSchema, req.body));
  res.json(publicUser(req.user));
});

// Synchronous on purpose: the stock and wallet checks and the updates cannot interleave
// with another request. Keep it that way, or add locking.
app.post('/orders', auth, (req, res) => {
  const { items, coupon } = parse(orderSchema, req.body);
  const user = req.user;

  // Merge repeated lines so the stock check sees the full quantity.
  const quantities = new Map();
  for (const { productId, quantity } of items) {
    quantities.set(productId, (quantities.get(productId) || 0) + quantity);
  }

  const lines = [];
  let subtotalCents = 0;
  for (const [productId, quantity] of quantities) {
    const product = products.get(productId);
    if (!product) throw new HttpError(400, 'Unknown product');
    if (quantity > product.stock) throw new HttpError(409, `Not enough stock for ${product.name}`);
    lines.push({ productId, name: product.name, quantity, priceCents: product.priceCents });
    subtotalCents += product.priceCents * quantity;
  }

  const code = coupon ? coupon.toUpperCase() : null;
  let discountCents = 0;
  if (code) {
    if (code !== 'WELCOME10') throw new HttpError(400, 'Invalid coupon');
    if (user.usedCoupons.has(code)) throw new HttpError(409, 'Coupon already used');
    discountCents = Math.round(subtotalCents * 0.1);
  }

  const totalCents = subtotalCents - discountCents;
  if (totalCents > user.walletCents) throw new HttpError(402, 'Insufficient wallet balance');

  user.walletCents -= totalCents;
  for (const line of lines) products.get(line.productId).stock -= line.quantity;
  if (code) user.usedCoupons.add(code); // stays used even if the order is cancelled

  const order = {
    id: crypto.randomUUID(),
    userId: user.id,
    items: lines,
    coupon: code,
    discountCents,
    totalCents,
    status: 'paid',
    createdAt: new Date().toISOString(),
  };
  orders.set(order.id, order);
  res.status(201).json(publicOrder(order));
});

app.get('/orders/:id', auth, (req, res) => {
  res.json(publicOrder(findOrder(req.params.id, req.user, { allowAdmin: true })));
});

app.post('/orders/:id/cancel', auth, (req, res) => {
  const order = findOrder(req.params.id, req.user);
  if (order.status !== 'paid') throw new HttpError(409, 'Order cannot be cancelled');

  order.status = 'cancelled';
  req.user.walletCents += order.totalCents;
  for (const line of order.items) products.get(line.productId).stock += line.quantity;
  res.json(publicOrder(order));
});

app.get('/admin/orders', auth, adminOnly, (req, res) => {
  res.json([...orders.values()].map(publicOrder));
});

app.use((req, res) => res.status(404).json({ error: 'Not found' }));

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = err.status || err.statusCode || 500;
  if (status >= 500) console.error(err);
  let message = 'Internal server error';
  if (err instanceof HttpError) message = err.message;
  else if (status < 500) message = 'Bad request';
  res.status(status).json({ error: message });
});

async function start() {
  const { ADMIN_EMAIL, ADMIN_PASSWORD } = process.env;
  if (ADMIN_EMAIL && ADMIN_PASSWORD) {
    const admin = registerSchema.parse({
      email: ADMIN_EMAIL,
      password: ADMIN_PASSWORD,
      name: 'Admin',
    });
    createUser({
      email: admin.email,
      passwordHash: await bcrypt.hash(admin.password, BCRYPT_ROUNDS),
      name: admin.name,
      role: 'admin',
    });
  }
  app.listen(PORT, () => console.log(`Shop API listening on port ${PORT}`));
}

start().catch((err) => {
  console.error(err);
  process.exit(1);
});
