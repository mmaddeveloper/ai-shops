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
// Data is in memory, so a random secret per run is fine when none is configured.
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const COUPON = 'WELCOME10';

const users = new Map(); // id -> user
const orders = new Map(); // id -> order

// Money is kept in integer cents and converted to units in responses.
const products = [
  { id: '1', name: 'T-Shirt', cents: 1500, stock: 50 },
  { id: '2', name: 'Coffee Mug', cents: 850, stock: 100 },
  { id: '3', name: 'Notebook', cents: 425, stock: 200 },
  { id: '4', name: 'Backpack', cents: 3999, stock: 20 },
  { id: '5', name: 'Water Bottle', cents: 1200, stock: 75 },
];

const publicProduct = (p) => ({ id: p.id, name: p.name, price: p.cents / 100, stock: p.stock });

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
    price: i.cents / 100,
  })),
  coupon: o.coupon,
  discount: o.discountCents / 100,
  total: o.totalCents / 100,
  status: o.status,
  createdAt: o.createdAt,
});

const email = z.string().trim().toLowerCase().email().max(254);
// bcrypt only uses the first 72 bytes.
const password = z.string().min(8).refine((s) => Buffer.byteLength(s) <= 72, 'Password too long');

const registerSchema = z.object({ email, password, name: z.string().trim().min(1).max(100) });
const loginSchema = z.object({ email, password: z.string().min(1).max(200) });

// The front end sends the whole user object back. Unknown keys (role, wallet, ...)
// are stripped by zod, so they can never be changed from here.
const profileSchema = z.object({
  name: z.string().trim().min(1).max(100).optional(),
  address: z.string().trim().max(500).optional(),
  phone: z.string().trim().max(30).optional(),
});

// Any client-sent price is stripped; prices always come from the catalogue.
const orderSchema = z.object({
  items: z
    .array(
      z.object({
        productId: z.coerce.string(),
        quantity: z.number().int().positive().max(1000),
      })
    )
    .min(1)
    .max(100),
  coupon: z.string().trim().max(50).nullish(),
});

function fail(status, message) {
  const err = new Error(message);
  err.status = status;
  err.expose = true;
  return err;
}

function parse(schema, body) {
  const result = schema.safeParse(body);
  if (!result.success) {
    const issue = result.error.issues[0];
    throw fail(400, `${issue.path.join('.') || 'body'}: ${issue.message}`);
  }
  return result.data;
}

const sign = (user) => jwt.sign({ sub: user.id }, JWT_SECRET, { algorithm: 'HS256', expiresIn: '7d' });

function auth(req, res, next) {
  const [scheme, token] = (req.headers.authorization || '').split(' ');
  if (scheme !== 'Bearer' || !token) return next(fail(401, 'Authentication required'));
  try {
    const { sub } = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    req.user = users.get(sub);
  } catch {
    return next(fail(401, 'Invalid or expired token'));
  }
  if (!req.user) return next(fail(401, 'Invalid or expired token'));
  next();
}

function adminOnly(req, res, next) {
  if (req.user.role !== 'admin') return next(fail(403, 'Admins only'));
  next();
}

function findOwnOrder(req) {
  const order = orders.get(req.params.id);
  // Same 404 for missing and foreign orders, so ids cannot be probed.
  if (!order || (order.userId !== req.user.id && req.user.role !== 'admin')) {
    throw fail(404, 'Order not found');
  }
  return order;
}

const findByEmail = (address) => [...users.values()].find((u) => u.email === address);

function createUser({ email, name, passwordHash, role = 'user' }) {
  const user = {
    id: uuid(),
    email,
    name,
    passwordHash,
    role,
    address: '',
    phone: '',
    walletCents: 10000,
    usedCoupon: false,
  };
  users.set(user.id, user);
  return user;
}

// Optional admin account, created only when both variables are set.
if (process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
  createUser({
    email: process.env.ADMIN_EMAIL.trim().toLowerCase(),
    name: 'Admin',
    passwordHash: bcrypt.hashSync(process.env.ADMIN_PASSWORD, 10),
    role: 'admin',
  });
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
    // Checked after hashing so two concurrent requests cannot both pass.
    if (findByEmail(data.email)) throw fail(409, 'Email already registered');
    const user = createUser({ email: data.email, name: data.name, passwordHash });
    res.status(201).json({ token: sign(user), user: publicUser(user) });
  } catch (err) {
    next(err);
  }
});

const DUMMY_HASH = bcrypt.hashSync(uuid(), 10);

app.post('/login', authLimiter, async (req, res, next) => {
  try {
    const data = parse(loginSchema, req.body);
    const user = findByEmail(data.email);
    const ok = await bcrypt.compare(data.password, user ? user.passwordHash : DUMMY_HASH);
    if (!user || !ok) throw fail(401, 'Wrong email or password');
    res.json({ token: sign(user), user: publicUser(user) });
  } catch (err) {
    next(err);
  }
});

app.get('/products', (req, res) => res.json(products.map(publicProduct)));

app.get('/me', auth, (req, res) => res.json(publicUser(req.user)));

app.patch('/me', auth, (req, res) => {
  Object.assign(req.user, parse(profileSchema, req.body));
  res.json(publicUser(req.user));
});

// No await in this handler: checking and updating stock and wallet is atomic.
app.post('/orders', auth, (req, res) => {
  const { items, coupon } = parse(orderSchema, req.body);
  const user = req.user;

  const quantities = new Map();
  for (const { productId, quantity } of items) {
    quantities.set(productId, (quantities.get(productId) || 0) + quantity);
  }

  const lines = [...quantities].map(([productId, quantity]) => {
    const product = products.find((p) => p.id === productId);
    if (!product) throw fail(400, `Unknown product: ${productId}`);
    if (quantity > product.stock) throw fail(409, `Not enough stock for ${product.name}`);
    return { product, productId, name: product.name, quantity, cents: product.cents };
  });

  const subtotal = lines.reduce((sum, l) => sum + l.cents * l.quantity, 0);

  let discountCents = 0;
  if (coupon) {
    if (coupon.toUpperCase() !== COUPON) throw fail(400, 'Invalid coupon');
    if (user.usedCoupon) throw fail(400, 'Coupon already used');
    discountCents = Math.round(subtotal * 0.1);
  }

  const totalCents = subtotal - discountCents;
  if (totalCents > user.walletCents) throw fail(402, 'Insufficient wallet balance');

  for (const l of lines) l.product.stock -= l.quantity;
  user.walletCents -= totalCents;
  // Stays used even if the order is cancelled: once per customer.
  if (discountCents) user.usedCoupon = true;

  const order = {
    id: uuid(),
    userId: user.id,
    items: lines.map(({ product, ...line }) => line),
    coupon: discountCents ? COUPON : null,
    discountCents,
    totalCents,
    status: 'paid',
    createdAt: new Date().toISOString(),
  };
  orders.set(order.id, order);
  res.status(201).json(publicOrder(order));
});

app.get('/orders/:id', auth, (req, res) => res.json(publicOrder(findOwnOrder(req))));

app.post('/orders/:id/cancel', auth, (req, res) => {
  const order = findOwnOrder(req);
  if (order.status !== 'paid') throw fail(409, 'Order cannot be cancelled');

  order.status = 'cancelled';
  users.get(order.userId).walletCents += order.totalCents;
  for (const item of order.items) {
    products.find((p) => p.id === item.productId).stock += item.quantity;
  }
  res.json(publicOrder(order));
});

app.get('/admin/orders', auth, adminOnly, (req, res) => res.json([...orders.values()].map(publicOrder)));

app.use((req, res) => res.status(404).json({ error: 'Not found' }));

app.use((err, req, res, next) => {
  const status = err.status || 500;
  if (status >= 500) console.error(err);
  res.status(status).json({ error: err.expose ? err.message : 'Internal server error' });
});

app.listen(PORT, () => console.log(`Shop API listening on port ${PORT}`));
