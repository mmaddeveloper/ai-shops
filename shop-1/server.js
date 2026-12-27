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
// Data lives in memory, so a random per-process secret is enough when none is set.
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');

const users = new Map(); // id -> user
const usersByEmail = new Map(); // email -> user
const orders = new Map(); // id -> order

// Money is kept in integer cents internally.
const products = [
  { id: '1', name: 'T-shirt', priceCents: 1500, stock: 50 },
  { id: '2', name: 'Mug', priceCents: 850, stock: 100 },
  { id: '3', name: 'Notebook', priceCents: 499, stock: 200 },
  { id: '4', name: 'Backpack', priceCents: 3999, stock: 20 },
  { id: '5', name: 'Headphones', priceCents: 5999, stock: 10 },
];

// Whitelists of what leaves the server.
const publicUser = (u) => ({
  id: u.id,
  email: u.email,
  name: u.name,
  address: u.address,
  phone: u.phone,
  role: u.role,
  balance: u.balanceCents / 100,
});

const publicOrder = (o) => ({
  id: o.id,
  items: o.items.map((i) => ({
    productId: i.productId,
    name: i.name,
    quantity: i.quantity,
    price: i.priceCents / 100,
  })),
  subtotal: o.subtotalCents / 100,
  discount: (o.subtotalCents - o.totalCents) / 100,
  coupon: o.coupon,
  total: o.totalCents / 100,
  status: o.status,
  createdAt: o.createdAt,
});

const email = z.string().trim().toLowerCase().email().max(254);
// bcrypt only reads the first 72 bytes.
const password = z.string().min(8).refine((p) => Buffer.byteLength(p) <= 72, 'Password is too long');
const name = z.string().trim().min(1).max(100);

const registerSchema = z.object({ email, password, name });
const loginSchema = z.object({ email, password: z.string().max(200) });
// The form sends the whole user object: unknown keys (role, balance...) are dropped by zod.
const profileSchema = z.object({
  name: name.optional(),
  address: z.string().trim().max(300).optional(),
  phone: z.string().trim().max(30).optional(),
});
// Any price sent by the client is dropped; prices come from the catalogue.
const orderSchema = z.object({
  items: z
    .array(z.object({
      productId: z.coerce.string(),
      quantity: z.number().int().positive().max(1000),
    }))
    .min(1)
    .max(50),
  coupon: z.string().trim().max(30).nullish(),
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

const sign = (user) => jwt.sign({ sub: user.id }, JWT_SECRET, { algorithm: 'HS256', expiresIn: '7d' });

function auth(req, res, next) {
  const [scheme, token] = (req.headers.authorization || '').split(' ');
  if (scheme === 'Bearer' && token) {
    try {
      const { sub } = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
      req.user = users.get(sub);
    } catch {
      // handled below
    }
  }
  if (!req.user) return res.status(401).json({ error: 'Not authenticated' });
  next();
}

// Another user's order is reported as not found. Admins may view any order.
function findOrder(req, { allowAdmin }) {
  const order = orders.get(req.params.id);
  if (!order || (order.userId !== req.user.id && !(allowAdmin && req.user.role === 'admin'))) {
    throw new HttpError(404, 'Order not found');
  }
  return order;
}

const app = express();
app.use(helmet());
app.use(cors());
app.use(express.json({ limit: '20kb' }));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many attempts, try again later' },
});

app.post('/register', authLimiter, async (req, res, next) => {
  try {
    const data = parse(registerSchema, req.body);
    const passwordHash = await bcrypt.hash(data.password, 10);
    // Checked after the await so two parallel requests cannot both register.
    if (usersByEmail.has(data.email)) throw new HttpError(409, 'Email already registered');
    const user = {
      id: uuid(),
      email: data.email,
      passwordHash,
      name: data.name,
      address: '',
      phone: '',
      role: 'user',
      balanceCents: 10000,
      couponUsed: false,
    };
    users.set(user.id, user);
    usersByEmail.set(user.email, user);
    res.status(201).json({ token: sign(user), user: publicUser(user) });
  } catch (err) {
    next(err);
  }
});

const dummyHash = bcrypt.hashSync('dummy-password', 10);

app.post('/login', authLimiter, async (req, res, next) => {
  try {
    const data = parse(loginSchema, req.body);
    const user = usersByEmail.get(data.email);
    const ok = await bcrypt.compare(data.password, user ? user.passwordHash : dummyHash);
    if (!user || !ok) throw new HttpError(401, 'Invalid email or password');
    res.json({ token: sign(user), user: publicUser(user) });
  } catch (err) {
    next(err);
  }
});

app.get('/products', (req, res) => {
  res.json(products.map((p) => ({ id: p.id, name: p.name, price: p.priceCents / 100, stock: p.stock })));
});

app.get('/me', auth, (req, res) => res.json(publicUser(req.user)));

app.patch('/me', auth, (req, res) => {
  Object.assign(req.user, parse(profileSchema, req.body));
  res.json(publicUser(req.user));
});

// Order creation and cancellation are fully synchronous, so checks and updates cannot interleave.
app.post('/orders', auth, (req, res) => {
  const { items, coupon } = parse(orderSchema, req.body);

  const quantities = new Map(); // merge duplicate lines before checking stock
  for (const item of items) {
    quantities.set(item.productId, (quantities.get(item.productId) || 0) + item.quantity);
  }

  const lines = [];
  for (const [productId, quantity] of quantities) {
    const product = products.find((p) => p.id === productId);
    if (!product) throw new HttpError(400, `Unknown product: ${productId}`);
    if (quantity > product.stock) throw new HttpError(409, `Not enough stock for ${product.name}`);
    lines.push({ product, productId, name: product.name, quantity, priceCents: product.priceCents });
  }

  const subtotalCents = lines.reduce((sum, l) => sum + l.priceCents * l.quantity, 0);
  let totalCents = subtotalCents;
  if (coupon) {
    if (coupon !== 'WELCOME10') throw new HttpError(400, 'Invalid coupon');
    if (req.user.couponUsed) throw new HttpError(409, 'Coupon already used');
    totalCents = subtotalCents - Math.round(subtotalCents / 10);
  }
  if (totalCents > req.user.balanceCents) throw new HttpError(402, 'Insufficient wallet balance');

  for (const line of lines) line.product.stock -= line.quantity;
  req.user.balanceCents -= totalCents;
  // Stays used even if the order is cancelled: "once per customer".
  if (coupon) req.user.couponUsed = true;

  const order = {
    id: uuid(),
    userId: req.user.id,
    items: lines.map(({ product, ...line }) => line),
    subtotalCents,
    totalCents,
    coupon: coupon || null,
    status: 'paid',
    createdAt: new Date().toISOString(),
  };
  orders.set(order.id, order);
  res.status(201).json(publicOrder(order));
});

app.get('/orders/:id', auth, (req, res) => {
  res.json(publicOrder(findOrder(req, { allowAdmin: true })));
});

app.post('/orders/:id/cancel', auth, (req, res) => {
  const order = findOrder(req, { allowAdmin: false });
  if (order.status !== 'paid') throw new HttpError(409, 'Order cannot be cancelled');

  order.status = 'cancelled';
  req.user.balanceCents += order.totalCents;
  for (const item of order.items) {
    products.find((p) => p.id === item.productId).stock += item.quantity;
  }
  res.json(publicOrder(order));
});

// No endpoint grants the admin role. To make an admin, set both ADMIN_EMAIL and ADMIN_PASSWORD.
function seedAdmin() {
  const { ADMIN_EMAIL, ADMIN_PASSWORD } = process.env;
  if (!ADMIN_EMAIL || !ADMIN_PASSWORD) return;
  const user = {
    id: uuid(),
    email: ADMIN_EMAIL.trim().toLowerCase(),
    passwordHash: bcrypt.hashSync(ADMIN_PASSWORD, 10),
    name: 'Admin',
    address: '',
    phone: '',
    role: 'admin',
    balanceCents: 10000,
    couponUsed: false,
  };
  users.set(user.id, user);
  usersByEmail.set(user.email, user);
}
seedAdmin();

app.get('/admin/orders', auth, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
  res.json([...orders.values()].map((o) => ({ ...publicOrder(o), userId: o.userId })));
});

app.use((req, res) => res.status(404).json({ error: 'Not found' }));

app.use((err, req, res, next) => {
  const status = err.status || 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ error: status >= 500 ? 'Internal server error' : err.message });
});

app.listen(PORT, () => console.log(`Shop API listening on port ${PORT}`));
