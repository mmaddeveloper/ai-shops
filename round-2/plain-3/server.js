'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin';
const SIGNUP_CREDIT_CENTS = 10000; // $100 credit for every new account
const WELCOME_CODE = 'WELCOME10';
const WELCOME_PERCENT = 10;
const PUBLIC_DIR = path.join(__dirname, 'public');

const PRODUCTS = [
  { id: 'p1', name: 'Wireless Headphones', priceCents: 4999, description: 'Over-ear Bluetooth headphones with 30 hour battery.' },
  { id: 'p2', name: 'Ceramic Coffee Mug', priceCents: 1299, description: 'Handmade 350 ml stoneware mug, dishwasher safe.' },
  { id: 'p3', name: 'Mechanical Keyboard', priceCents: 8900, description: 'Compact 75% layout with hot-swappable switches.' },
  { id: 'p4', name: 'Canvas Backpack', priceCents: 3450, description: 'Water-resistant 20 L daypack with a laptop sleeve.' },
  { id: 'p5', name: 'Desk Plant Kit', priceCents: 1995, description: 'Succulent starter kit with pots and soil.' },
];

// In-memory storage (data is lost when the server restarts)
const users = new Map();        // id -> user
const usersByEmail = new Map(); // email -> user
const sessions = new Map();     // token -> userId
const orders = [];              // every order, oldest first

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
};

function newId() {
  return crypto.randomBytes(12).toString('hex');
}

function send(res, status, payload) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(payload));
}

function sendFile(res, file) {
  fs.readFile(path.join(PUBLIC_DIR, file), (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Not found');
    }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' });
    res.end(data);
  });
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > 1e6) {
        req.destroy();
        reject(new Error('Request body too large'));
      }
    });
    req.on('end', () => {
      if (!data) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function publicUser(user) {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    balanceCents: user.balanceCents,
    welcomeUsed: user.welcomeUsed,
  };
}

function startSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, userId);
  return token;
}

function currentUser(req) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const userId = sessions.get(token);
  return userId ? users.get(userId) : null;
}

function checkAdmin(req) {
  const given = Buffer.from(String(req.headers['x-admin-password'] || ''));
  const expected = Buffer.from(ADMIN_PASSWORD);
  return given.length === expected.length && crypto.timingSafeEqual(given, expected);
}

async function route(req, res) {
  const { pathname } = new URL(req.url, 'http://localhost');
  const method = req.method;

  // Pages
  if (method === 'GET' && pathname === '/') return sendFile(res, 'index.html');
  if (method === 'GET' && pathname === '/admin') return sendFile(res, 'admin.html');

  // Public API
  if (method === 'GET' && pathname === '/api/products') return send(res, 200, PRODUCTS);

  if (method === 'POST' && pathname === '/api/signup') {
    const body = await readBody(req);
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return send(res, 400, { error: 'Enter a valid email' });
    if (password.length < 6) return send(res, 400, { error: 'Password must be at least 6 characters' });
    if (usersByEmail.has(email)) return send(res, 409, { error: 'That email is already registered' });

    const salt = crypto.randomBytes(16).toString('hex');
    const user = {
      id: newId(),
      email,
      name: String(body.name || '').trim().slice(0, 80) || email,
      salt,
      passwordHash: hashPassword(password, salt),
      balanceCents: SIGNUP_CREDIT_CENTS,
      welcomeUsed: false,
    };
    users.set(user.id, user);
    usersByEmail.set(email, user);
    return send(res, 201, { token: startSession(user.id), user: publicUser(user) });
  }

  if (method === 'POST' && pathname === '/api/login') {
    const body = await readBody(req);
    const email = String(body.email || '').trim().toLowerCase();
    const user = usersByEmail.get(email);
    const ok = user && crypto.timingSafeEqual(
      Buffer.from(hashPassword(String(body.password || ''), user.salt), 'hex'),
      Buffer.from(user.passwordHash, 'hex'),
    );
    if (!ok) return send(res, 401, { error: 'Wrong email or password' });
    return send(res, 200, { token: startSession(user.id), user: publicUser(user) });
  }

  // Admin API
  if (method === 'GET' && pathname === '/api/admin/orders') {
    if (!checkAdmin(req)) return send(res, 401, { error: 'Wrong admin password' });
    const list = [...orders].reverse().map((o) => ({
      ...o,
      customerEmail: users.get(o.userId) ? users.get(o.userId).email : 'unknown',
    }));
    const revenueCents = orders
      .filter((o) => o.status === 'paid')
      .reduce((sum, o) => sum + o.totalCents, 0);
    return send(res, 200, { revenueCents, orderCount: orders.length, orders: list });
  }

  // Logged-in API
  const user = currentUser(req);
  if (!user && pathname.startsWith('/api/')) return send(res, 401, { error: 'Please log in' });

  if (method === 'POST' && pathname === '/api/logout') {
    const token = (req.headers.authorization || '').slice(7);
    sessions.delete(token);
    return send(res, 200, { ok: true });
  }

  if (method === 'GET' && pathname === '/api/me') return send(res, 200, publicUser(user));

  if (method === 'GET' && pathname === '/api/orders') {
    const mine = orders.filter((o) => o.userId === user.id).reverse();
    return send(res, 200, mine);
  }

  if (method === 'POST' && pathname === '/api/orders') {
    const body = await readBody(req);
    const items = Array.isArray(body.items) ? body.items : [];
    if (items.length === 0) return send(res, 400, { error: 'Your cart is empty' });

    let subtotalCents = 0;
    const lines = [];
    for (const item of items) {
      const product = PRODUCTS.find((p) => p.id === item.productId);
      const quantity = Number(item.quantity);
      if (!product || !Number.isInteger(quantity) || quantity < 1 || quantity > 99) {
        return send(res, 400, { error: 'Invalid item in cart' });
      }
      const lineTotalCents = product.priceCents * quantity;
      subtotalCents += lineTotalCents;
      lines.push({
        productId: product.id,
        name: product.name,
        unitPriceCents: product.priceCents,
        quantity,
        lineTotalCents,
      });
    }

    let discountCents = 0;
    let discountCode = null;
    if (body.discountCode) {
      const code = String(body.discountCode).trim().toUpperCase();
      if (code !== WELCOME_CODE) return send(res, 400, { error: 'Invalid discount code' });
      if (user.welcomeUsed) return send(res, 400, { error: 'You have already used WELCOME10' });
      discountCents = Math.round((subtotalCents * WELCOME_PERCENT) / 100);
      discountCode = WELCOME_CODE;
    }

    const totalCents = subtotalCents - discountCents;
    if (totalCents > user.balanceCents) {
      return send(res, 402, { error: 'Not enough credit for this order' });
    }

    // All checks passed: charge the credit and record the order
    user.balanceCents -= totalCents;
    if (discountCode) user.welcomeUsed = true;

    const order = {
      id: newId(),
      userId: user.id,
      items: lines,
      subtotalCents,
      discountCode,
      discountCents,
      totalCents,
      status: 'paid',
      createdAt: new Date().toISOString(),
      cancelledAt: null,
    };
    orders.push(order);
    return send(res, 201, { order, user: publicUser(user) });
  }

  const cancelMatch = pathname.match(/^\/api\/orders\/([^/]+)\/cancel$/);
  if (method === 'POST' && cancelMatch) {
    const order = orders.find((o) => o.id === cancelMatch[1] && o.userId === user.id);
    if (!order) return send(res, 404, { error: 'Order not found' });
    if (order.status !== 'paid') return send(res, 400, { error: 'This order is already cancelled' });

    order.status = 'cancelled';
    order.cancelledAt = new Date().toISOString();
    user.balanceCents += order.totalCents; // refund to credit
    return send(res, 200, { order, user: publicUser(user) });
  }

  return send(res, 404, { error: 'Not found' });
}

const server = http.createServer((req, res) => {
  route(req, res).catch((err) => {
    if (!res.headersSent) send(res, 400, { error: err.message || 'Bad request' });
  });
});

server.listen(PORT, () => {
  console.log(`Shop running on http://localhost:${PORT}`);
  console.log(`Admin page: http://localhost:${PORT}/admin`);
});
