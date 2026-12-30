'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, 'data.json');
const PUBLIC_DIR = path.join(__dirname, 'public');

const START_CREDIT = 10000; // in cents: $100.00
const WELCOME_CODE = 'WELCOME10';
const WELCOME_PERCENT = 10;
const ADMIN_EMAIL = 'admin@shop.local';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin12345';

// Prices are stored in cents to avoid floating point errors.
const PRODUCTS = [
  { id: 'p1', name: 'Wireless Headphones', price: 2999, description: 'Over-ear Bluetooth headphones with 30 hour battery.' },
  { id: 'p2', name: 'Mechanical Keyboard', price: 4999, description: 'Compact 75% layout with hot-swap switches.' },
  { id: 'p3', name: 'Burr Coffee Grinder', price: 3499, description: 'Conical burr grinder with 15 grind settings.' },
  { id: 'p4', name: 'LED Desk Lamp', price: 1999, description: 'Dimmable desk lamp with a USB charging port.' },
  { id: 'p5', name: 'Insulated Water Bottle', price: 1499, description: '750 ml stainless steel, keeps drinks cold for 24 hours.' },
];

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const cents = (c) => '$' + (c / 100).toFixed(2);
const newId = () => crypto.randomUUID();

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, hash] = String(stored).split(':');
  if (!salt || !hash) return false;
  const test = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(hash, 'hex');
  return expected.length === test.length && crypto.timingSafeEqual(test, expected);
}

// ---------- storage (single JSON file) ----------

let db = { users: [], sessions: {}, orders: [], nextOrderId: 1 };

function saveDb() {
  fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2));
}

function loadDb() {
  if (fs.existsSync(DATA_FILE)) {
    db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  }
  if (!db.users.some((u) => u.role === 'admin')) {
    db.users.push({
      id: newId(),
      email: ADMIN_EMAIL,
      name: 'Admin',
      passwordHash: hashPassword(ADMIN_PASSWORD),
      role: 'admin',
      balance: 0,
      welcomeUsed: false,
      createdAt: new Date().toISOString(),
    });
  }
  saveDb();
}

// ---------- HTTP helpers ----------

function json(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

function sendPage(res, fileName) {
  const html = fs.readFileSync(path.join(PUBLIC_DIR, fileName));
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(html);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > 1e6) {
        reject(new HttpError(413, 'Request too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!data) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch {
        reject(new HttpError(400, 'Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function getCookie(req, name) {
  const part = (req.headers.cookie || '')
    .split(';')
    .map((s) => s.trim())
    .find((s) => s.startsWith(name + '='));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : null;
}

function currentUser(req) {
  const token = getCookie(req, 'sid');
  if (!token) return null;
  const userId = db.sessions[token];
  return db.users.find((u) => u.id === userId) || null;
}

function requireUser(req) {
  const user = currentUser(req);
  if (!user) throw new HttpError(401, 'Please log in');
  return user;
}

function requireAdmin(req) {
  const user = requireUser(req);
  if (user.role !== 'admin') throw new HttpError(403, 'Admins only');
  return user;
}

function publicUser(u) {
  return { id: u.id, email: u.email, name: u.name, role: u.role, balance: u.balance, welcomeUsed: u.welcomeUsed };
}

function startSession(res, user) {
  const token = crypto.randomBytes(32).toString('hex');
  db.sessions[token] = user.id;
  saveDb();
  res.setHeader('Set-Cookie', `sid=${token}; HttpOnly; SameSite=Lax; Path=/`);
}

// ---------- API ----------

async function handleApi(req, res, url) {
  const { pathname } = url;
  const method = req.method;

  if (method === 'GET' && pathname === '/api/me') {
    const user = currentUser(req);
    return json(res, 200, { user: user ? publicUser(user) : null });
  }

  if (method === 'GET' && pathname === '/api/products') {
    return json(res, 200, PRODUCTS);
  }

  if (method === 'POST' && pathname === '/api/register') {
    const body = await readJson(req);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (!/^\S+@\S+\.\S+$/.test(email)) throw new HttpError(400, 'Enter a valid email');
    if (password.length < 6) throw new HttpError(400, 'Password must be at least 6 characters');
    if (db.users.some((u) => u.email === email)) throw new HttpError(409, 'That email is already registered');

    const user = {
      id: newId(),
      email,
      name: String(body.name || '').trim().slice(0, 80) || email,
      passwordHash: hashPassword(password),
      role: 'customer',
      balance: START_CREDIT,
      welcomeUsed: false,
      createdAt: new Date().toISOString(),
    };
    db.users.push(user);
    startSession(res, user);
    saveDb();
    return json(res, 201, { user: publicUser(user) });
  }

  if (method === 'POST' && pathname === '/api/login') {
    const body = await readJson(req);
    const email = String(body.email || '').trim().toLowerCase();
    const user = db.users.find((u) => u.email === email);
    if (!user || !verifyPassword(String(body.password || ''), user.passwordHash)) {
      throw new HttpError(401, 'Wrong email or password');
    }
    startSession(res, user);
    return json(res, 200, { user: publicUser(user) });
  }

  if (method === 'POST' && pathname === '/api/logout') {
    const token = getCookie(req, 'sid');
    if (token) {
      delete db.sessions[token];
      saveDb();
    }
    res.setHeader('Set-Cookie', 'sid=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax');
    return json(res, 200, { ok: true });
  }

  if (method === 'GET' && pathname === '/api/orders') {
    const user = requireUser(req);
    return json(res, 200, db.orders.filter((o) => o.userId === user.id).reverse());
  }

  if (method === 'POST' && pathname === '/api/orders') {
    const user = requireUser(req);
    const body = await readJson(req);
    const items = Array.isArray(body.items) ? body.items : [];
    if (items.length === 0) throw new HttpError(400, 'Your cart is empty');

    const lines = items.map((item) => {
      const product = PRODUCTS.find((p) => p.id === item.productId);
      if (!product) throw new HttpError(400, 'Unknown product');
      const quantity = Number(item.quantity);
      if (!Number.isInteger(quantity) || quantity < 1 || quantity > 99) {
        throw new HttpError(400, 'Quantity must be between 1 and 99');
      }
      return {
        productId: product.id,
        name: product.name,
        unitPrice: product.price,
        quantity,
        lineTotal: product.price * quantity,
      };
    });

    const subtotal = lines.reduce((sum, l) => sum + l.lineTotal, 0);

    let discount = 0;
    let discountCode = null;
    const entered = String(body.discountCode || '').trim().toUpperCase();
    if (entered) {
      if (entered !== WELCOME_CODE) throw new HttpError(400, 'Invalid discount code');
      if (user.welcomeUsed) throw new HttpError(400, `You have already used ${WELCOME_CODE}`);
      discount = Math.round((subtotal * WELCOME_PERCENT) / 100);
      discountCode = WELCOME_CODE;
    }

    const total = subtotal - discount;
    if (total > user.balance) {
      throw new HttpError(400, `Not enough credit. Total is ${cents(total)}, your balance is ${cents(user.balance)}`);
    }

    user.balance -= total;
    if (discountCode) user.welcomeUsed = true;

    const order = {
      id: db.nextOrderId++,
      userId: user.id,
      userEmail: user.email,
      items: lines,
      subtotal,
      discount,
      discountCode,
      total,
      status: 'placed',
      createdAt: new Date().toISOString(),
      cancelledAt: null,
    };
    db.orders.push(order);
    saveDb();
    return json(res, 201, { order, balance: user.balance });
  }

  const cancelMatch = pathname.match(/^\/api\/orders\/(\d+)\/cancel$/);
  if (method === 'POST' && cancelMatch) {
    const user = requireUser(req);
    const order = db.orders.find((o) => o.id === Number(cancelMatch[1]) && o.userId === user.id);
    if (!order) throw new HttpError(404, 'Order not found');
    if (order.status !== 'placed') throw new HttpError(400, 'Only placed orders can be cancelled');

    order.status = 'cancelled';
    order.cancelledAt = new Date().toISOString();
    user.balance += order.total; // refund the amount actually paid
    saveDb();
    return json(res, 200, { order, balance: user.balance });
  }

  if (method === 'GET' && pathname === '/api/admin/orders') {
    requireAdmin(req);
    const placed = db.orders.filter((o) => o.status === 'placed');
    return json(res, 200, {
      summary: {
        orders: db.orders.length,
        revenue: placed.reduce((sum, o) => sum + o.total, 0),
        cancelled: db.orders.length - placed.length,
      },
      orders: db.orders.slice().reverse(),
    });
  }

  throw new HttpError(404, 'Not found');
}

// ---------- server ----------

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  try {
    if (url.pathname.startsWith('/api/')) {
      return await handleApi(req, res, url);
    }
    if (req.method === 'GET' && url.pathname === '/') {
      return sendPage(res, 'index.html');
    }
    if (req.method === 'GET' && url.pathname === '/admin') {
      return sendPage(res, 'admin.html');
    }
    throw new HttpError(404, 'Not found');
  } catch (err) {
    const status = err instanceof HttpError ? err.status : 500;
    if (status === 500) console.error(err);
    json(res, status, { error: status === 500 ? 'Something went wrong' : err.message });
  }
});

loadDb();
server.listen(PORT, () => {
  console.log(`Shop running on http://localhost:${PORT}`);
  console.log(`Admin page: http://localhost:${PORT}/admin (admin email: ${ADMIN_EMAIL})`);
});
