'use strict';

const http = require('http');
const crypto = require('crypto');
const store = require('./store');
const views = require('./views');

const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || crypto.randomBytes(9).toString('base64url');
const SESSION_MS = 24 * 60 * 60 * 1000;
const MAX_BODY = 10 * 1024;

const sessions = new Map(); // session id -> { username, csrf, expires, flash }

function getSession(req) {
  const match = /(?:^|;\s*)sid=([a-f0-9]+)/.exec(req.headers.cookie || '');
  const session = match && sessions.get(match[1]);
  if (!session) return null;
  if (session.expires < Date.now()) {
    sessions.delete(match[1]);
    return null;
  }
  return { ...session, id: match[1], raw: session };
}

function startSession(res, username) {
  const id = crypto.randomBytes(32).toString('hex');
  sessions.set(id, { username, csrf: crypto.randomBytes(32).toString('hex'), expires: Date.now() + SESSION_MS });
  res.setHeader('Set-Cookie', `sid=${id}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_MS / 1000}`);
}

function readForm(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    let tooBig = false;
    req.on('data', (chunk) => {
      if (tooBig) return;
      body += chunk;
      if (body.length > MAX_BODY) tooBig = true;
    });
    req.on('end', () => {
      if (tooBig) return reject(new store.ShopError('Request too large.'));
      resolve(Object.fromEntries(new URLSearchParams(body)));
    });
    req.on('error', reject);
  });
}

function send(res, status, html) {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
  });
  res.end(html);
}

function redirect(res, location) {
  res.writeHead(303, { Location: location });
  res.end();
}

function isAdmin(req) {
  const [scheme, encoded] = (req.headers.authorization || '').split(' ');
  if (scheme !== 'Basic' || !encoded) return false;
  const digest = (s) => crypto.createHash('sha256').update(s).digest();
  return crypto.timingSafeEqual(
    digest(Buffer.from(encoded, 'base64').toString('utf8')),
    digest(`admin:${ADMIN_PASSWORD}`)
  );
}

async function handle(req, res) {
  const path = req.url.split('?')[0];
  const session = getSession(req);
  const user = session ? store.findUser(session.username) : null;

  const page = (title, body, extra = {}, status = 200) =>
    send(res, status, views.layout({ title, body, user, session, ...extra }));

  // A one-time message set by the previous POST, shown after the redirect.
  const takeFlash = () => {
    if (!session || !session.raw.flash) return {};
    const flash = session.raw.flash;
    delete session.raw.flash;
    return flash;
  };

  if (req.method === 'GET') {
    if (path === '/') {
      const discountUsed = user ? store.hasUsedDiscount(user.username) : false;
      return page('Shop', views.shopPage({ user, session, discountUsed }), takeFlash());
    }
    if (path === '/signup') return page('Sign up', views.authForm('/signup', 'Sign up'));
    if (path === '/login') return page('Log in', views.authForm('/login', 'Log in'));
    if (path === '/orders') {
      if (!user) return redirect(res, '/login');
      return page('My orders', views.ordersPage({ orders: store.ordersFor(user.username), session }), takeFlash());
    }
    if (path === '/admin') {
      if (!isAdmin(req)) {
        res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="Shop admin", charset="UTF-8"' });
        return res.end('Admin login required.');
      }
      return page('Admin: all orders', views.adminPage(store.allOrders()));
    }
  }

  if (req.method === 'POST') {
    const form = await readForm(req);

    if (path === '/signup' || path === '/login') {
      const signingUp = path === '/signup';
      try {
        const account = await (signingUp ? store.signUp : store.logIn)(form.username, form.password);
        if (session) sessions.delete(session.id);
        startSession(res, account.username);
        return redirect(res, '/');
      } catch (err) {
        if (!(err instanceof store.ShopError)) throw err;
        const title = signingUp ? 'Sign up' : 'Log in';
        return page(title, views.authForm(path, title), { error: err.message }, 400);
      }
    }

    if (!user) return redirect(res, '/login');
    if (form.csrf !== session.csrf) return page('Forbidden', '<p>Reload the page and try again.</p>', {}, 403);

    if (path === '/logout') {
      sessions.delete(session.id);
      return redirect(res, '/');
    }

    const cancel = /^\/orders\/(\d+)\/cancel$/.exec(path);
    if (path === '/orders' || cancel) {
      try {
        if (cancel) {
          const order = store.cancelOrder(user.username, cancel[1]);
          session.raw.flash = { notice: `Order #${order.id} cancelled. Your money has been returned.` };
        } else {
          const quantities = Object.fromEntries(store.PRODUCTS.map((p) => [p.id, form[`qty_${p.id}`]]));
          const order = store.placeOrder(user.username, quantities, form.code);
          session.raw.flash = { notice: `Order #${order.id} placed.` };
        }
        return redirect(res, '/orders');
      } catch (err) {
        if (!(err instanceof store.ShopError)) throw err;
        session.raw.flash = { error: err.message };
        return redirect(res, cancel ? '/orders' : '/');
      }
    }
  }

  return page('Not found', '<p>That page does not exist.</p>', {}, 404);
}

function onRequest(req, res) {
  handle(req, res).catch((err) => {
    const known = err instanceof store.ShopError;
    if (!known) console.error(err);
    if (res.headersSent) return res.end();
    res.writeHead(known ? 400 : 500, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(known ? err.message : 'Something went wrong.');
  });
}

if (require.main === module) {
  http.createServer(onRequest).listen(PORT, () => {
    console.log(`Shop running at http://localhost:${PORT}`);
    console.log(`Admin page: http://localhost:${PORT}/admin  (username: admin)`);
    if (!process.env.ADMIN_PASSWORD) console.log(`Admin password for this run: ${ADMIN_PASSWORD}`);
  });
}

module.exports = { onRequest };
