'use strict';

const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { v4: uuid } = require('uuid');
const { z } = require('zod');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
// Without JWT_SECRET a random one is used; tokens then expire on restart, as the data does.
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(48).toString('hex');
// Admins are never created through the API unless the operator sets both variables.
const { ADMIN_EMAIL, ADMIN_PASSWORD } = process.env;

const users = new Map(); // id -> user
const emails = new Map(); // email -> user id
const orders = new Map(); // id -> order

// Money is kept in integer cents to avoid rounding errors.
const products = new Map(
  [
    ['p1', 'Coffee Mug', 1200, 50],
    ['p2', 'T-Shirt', 2000, 30],
    ['p3', 'Notebook', 500, 100],
    ['p4', 'Backpack', 4500, 15],
    ['p5', 'Water Bottle', 1500, 40],
  ].map(([id, name, priceCents, stock]) => [id, { id, name, priceCents, stock }])
);

function addUser({ email, passwordHash, name, role }) {
  const user = {
    id: uuid(), email, passwordHash, name, role,
    address: '', phone: '', walletCents: 10000, usedWelcome: false,
  };
  users.set(user.id, user);
  emails.set(email, user.id);
  return user;
}

if (ADMIN_EMAIL && ADMIN_PASSWORD) {
  addUser({
    email: ADMIN_EMAIL.trim().toLowerCase(),
    passwordHash: bcrypt.hashSync(ADMIN_PASSWORD, 12),
    name: 'Admin',
    role: 'admin',
  });
}

const publicUser = (u) => ({
  id: u.id, email: u.email, name: u.name, role: u.role,
  address: u.address, phone: u.phone, wallet: u.walletCents / 100,
});

const publicOrder = (o) => ({
  id: o.id,
  items: o.items.map((i) => ({
    productId: i.productId, name: i.name, quantity: i.quantity, price: i.priceCents / 100,
  })),
  subtotal: o.subtotalCents / 100,
  discount: o.discountCents / 100,
  total: o.totalCents / 100,
  coupon: o.coupon,
  status: o.status,
  createdAt: o.createdAt,
});

const email = z.string().trim().toLowerCase().email().max(254);
// bcrypt only reads the first 72 bytes.
const password = z.string().min(8).refine((p) => Buffer.byteLength(p) <= 72, 'Password is too long');
const name = z.string().trim().min(1).max(100);

const registerSchema = z.object({ email, password, name });
const loginSchema = z.object({ email, password: z.string().min(1).max(200) });
// The form sends the whole user object. Unknown keys (role, wallet, ...) are stripped.
const profileSchema = z.object({
  name: name.optional(),
  address: z.string().trim().max(300).optional(),
  phone: z.string().trim().max(30).regex(/^[0-9+()\-.\s]*$/, 'Invalid phone').optional(),
});
// The client's price is stripped and ignored: prices come from the catalogue.
const orderSchema = z.object({
  items: z.array(z.object({
    productId: z.string().max(64),
    quantity: z.number().int().min(1).max(1000),
  })).min(1).max(50),
  coupon: z.string().trim().max(32).nullish(),
});

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
    this.expose = true;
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

const sign = (u) => jwt.sign({ sub: u.id }, JWT_SECRET, { algorithm: 'HS256', expiresIn: '2h' });

function auth(req, res, next) {
  const [scheme, token] = (req.headers.authorization || '').split(' ');
  if (scheme !== 'Bearer' || !token) return next(new HttpError(401, 'Authentication required'));
  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    req.user = users.get(payload.sub);
  } catch {
    req.user = undefined;
  }
  if (!req.user) return next(new HttpError(401, 'Invalid or expired token'));
  next();
}

// 404 for other people's orders too, so order ids are not confirmed to strangers.
function findOrder(id, user, { allowAdmin = false } = {}) {
  const order = orders.get(id);
  if (!order || (order.userId !== user.id && !(allowAdmin && user.role === 'admin'))) {
    throw new HttpError(404, 'Order not found');
  }
  return order;
}

const app = express();
app.disable('x-powered-by');
// Behind a reverse proxy, set TRUST_PROXY to the number of hops so rate limits see real client IPs.
if (process.env.TRUST_PROXY) app.set('trust proxy', Number(process.env.TRUST_PROXY));
app.use(helmet());
// Set CORS_ORIGIN (comma separated) to the front end's address in production.
app.use(cors(process.env.CORS_ORIGIN
  ? { origin: process.env.CORS_ORIGIN.split(',').map((s) => s.trim()) }
  : {}));
const limiter = (limit) => rateLimit({
  windowMs: 15 * 60 * 1000, limit, standardHeaders: true, legacyHeaders: false,
  message: { error: 'Too many requests, try again later' },
});
app.use(limiter(300));
const authLimiter = limiter(20);
app.use(express.json({ limit: '10kb' }));

// Dummy hash so that unknown emails take as long to reject as wrong passwords.
const DUMMY_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), 12);

app.post('/register', authLimiter, async (req, res, next) => {
  try {
    const data = parse(registerSchema, req.body);
    const passwordHash = await bcrypt.hash(data.password, 12);
    // Checked after the await, so two parallel requests cannot both register.
    if (emails.has(data.email)) throw new HttpError(409, 'Email is already registered');
    const user = addUser({ email: data.email, name: data.name, passwordHash, role: 'customer' });
    res.status(201).json({ token: sign(user), user: publicUser(user) });
  } catch (err) {
    next(err);
  }
});

app.post('/login', authLimiter, async (req, res, next) => {
  try {
    const data = parse(loginSchema, req.body);
    const user = users.get(emails.get(data.email));
    const ok = await bcrypt.compare(data.password, user ? user.passwordHash : DUMMY_HASH);
    if (!user || !ok) throw new HttpError(401, 'Invalid email or password');
    res.json({ token: sign(user), user: publicUser(user) });
  } catch (err) {
    next(err);
  }
});

app.get('/products', (req, res) => {
  res.json([...products.values()].map((p) => ({
    id: p.id, name: p.name, price: p.priceCents / 100, stock: p.stock,
  })));
});

app.get('/me', auth, (req, res) => res.json(publicUser(req.user)));

app.patch('/me', auth, (req, res) => {
  // Only the three allow-listed fields survive parsing.
  Object.assign(req.user, parse(profileSchema, req.body));
  res.json(publicUser(req.user));
});

// The order handlers are synchronous on purpose: checks and updates cannot interleave.
app.post('/orders', auth, (req, res) => {
  const data = parse(orderSchema, req.body);
  const user = req.user;

  const quantities = new Map();
  for (const { productId, quantity } of data.items) {
    quantities.set(productId, (quantities.get(productId) || 0) + quantity);
  }

  const items = [...quantities].map(([productId, quantity]) => {
    const product = products.get(productId);
    if (!product) throw new HttpError(400, 'Unknown product');
    if (quantity > product.stock) throw new HttpError(409, `Not enough stock for ${product.name}`);
    return { productId, name: product.name, quantity, priceCents: product.priceCents };
  });

  const subtotalCents = items.reduce((sum, i) => sum + i.priceCents * i.quantity, 0);
  let discountCents = 0;
  const coupon = data.coupon ? data.coupon.toUpperCase() : null;
  if (coupon) {
    if (coupon !== 'WELCOME10') throw new HttpError(400, 'Invalid coupon');
    if (user.usedWelcome) throw new HttpError(409, 'Coupon already used');
    discountCents = Math.round(subtotalCents * 0.1);
  }
  const totalCents = subtotalCents - discountCents;
  if (totalCents > user.walletCents) throw new HttpError(402, 'Insufficient wallet balance');

  user.walletCents -= totalCents;
  // The coupon stays used after a cancellation: once per customer.
  if (coupon) user.usedWelcome = true;
  for (const i of items) products.get(i.productId).stock -= i.quantity;

  const order = {
    id: uuid(), userId: user.id, items, subtotalCents, discountCents, totalCents, coupon,
    status: 'paid', createdAt: new Date().toISOString(),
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
  for (const i of order.items) products.get(i.productId).stock += i.quantity;
  res.json(publicOrder(order));
});

app.get('/admin/orders', auth, (req, res) => {
  if (req.user.role !== 'admin') throw new HttpError(403, 'Forbidden');
  res.json([...orders.values()].map((o) => ({ ...publicOrder(o), userId: o.userId })));
});

app.use((req, res) => res.status(404).json({ error: 'Not found' }));

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = err.status || err.statusCode || 500;
  if (status >= 500) console.error(err);
  res.status(status).json({
    error: status >= 500 ? 'Internal server error' : err.expose ? err.message : 'Bad request',
  });
});

app.listen(PORT, () => console.log(`Shop API listening on port ${PORT}`));
