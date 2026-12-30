'use strict';
// HTTP server: routing, sessions and form handling. No dependencies.

const http = require('http');
const path = require('path');
const crypto = require('crypto');
const { createStore, ShopError } = require('./store');
const views = require('./views');

const SESSION_MS = 24 * 60 * 60 * 1000;
const MAX_BODY = 10 * 1024;

function createApp({ store, adminPassword }) {
  const sessions = new Map(); // token -> { userId, admin, csrf, expires }

  const digest = (s) => crypto.createHash('sha256').update(s).digest();

  function getSession(req) {
    const match = /(?:^|;\s*)sid=([a-f0-9]+)/.exec(req.headers.cookie || '');
    const session = match && sessions.get(match[1]);
    if (!session) return null;
    if (session.expires < Date.now()) {
      sessions.delete(match[1]);
      return null;
    }
    return { token: match[1], ...session };
  }

  function cookie(req, value, maxAge) {
    const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
    return `sid=${value}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${secure}`;
  }

  // Always issues a new token, keeping whatever the old session was logged in as.
  function startSession(req, res, old, changes) {
    if (old) sessions.delete(old.token);
    for (const [token, s] of sessions) if (s.expires < Date.now()) sessions.delete(token);
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, {
      userId: old ? old.userId : null,
      admin: old ? old.admin : false,
      ...changes,
      csrf: crypto.randomBytes(32).toString('hex'),
      expires: Date.now() + SESSION_MS,
    });
    res.setHeader('Set-Cookie', cookie(req, token, SESSION_MS / 1000));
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
        if (tooBig) reject(new ShopError('The form is too large.'));
        else resolve(Object.fromEntries(new URLSearchParams(body)));
      });
      req.on('error', reject);
    });
  }

  function context(session, extra) {
    return {
      user: session && session.userId ? store.getUser(session.userId) : null,
      admin: Boolean(session && session.admin),
      csrf: session ? session.csrf : '',
      ...extra,
    };
  }

  const NOTICES = {
    welcome: 'Welcome! You have $100.00 of credit.',
    bought: 'Order placed.',
    cancelled: 'Order cancelled and your money was returned.',
  };

  function handleGet(req, res, url, session) {
    const ctx = context(session, { notice: NOTICES[url.searchParams.get('msg')] });
    switch (url.pathname) {
      case '/':
        return send(res, 200, views.shopPage(ctx));
      case '/signup':
        return send(res, 200, views.accountPage(ctx, '/signup', 'Sign up'));
      case '/login':
        return send(res, 200, views.accountPage(ctx, '/login', 'Log in'));
      case '/orders':
        if (!ctx.user) return redirect(res, '/login');
        return send(res, 200, views.ordersPage(ctx, store.ordersFor(ctx.user.id)));
      case '/admin':
        if (!ctx.admin) return send(res, 200, views.adminLoginPage(ctx));
        return send(res, 200, views.adminPage(ctx, store.allOrders()));
      default:
        return send(res, 404, views.layout('Page not found', '', ctx));
    }
  }

  function handlePost(req, res, url, session, form) {
    // Forms that work without being logged in.
    switch (url.pathname) {
      case '/signup':
      case '/login': {
        const user = url.pathname === '/signup'
          ? store.signUp(form.email, form.password)
          : store.logIn(form.email, form.password);
        startSession(req, res, session, { userId: user.id });
        return redirect(res, url.pathname === '/signup' ? '/?msg=welcome' : '/');
      }
      case '/admin/login':
        if (!crypto.timingSafeEqual(digest(form.password || ''), digest(adminPassword))) {
          throw new ShopError('Wrong admin password.');
        }
        startSession(req, res, session, { admin: true });
        return redirect(res, '/admin');
    }

    // Everything else needs a session and its CSRF token.
    if (!session) return redirect(res, '/login');
    if (form.csrf !== session.csrf) {
      return send(res, 403, views.layout('Request refused', '<p>Reload the page and try again.</p>', context(session)));
    }

    switch (url.pathname) {
      case '/buy':
        if (!session.userId) return redirect(res, '/login');
        store.buy(session.userId, form.productId, form.quantity, form.code);
        return redirect(res, '/orders?msg=bought');
      case '/cancel':
        if (!session.userId) return redirect(res, '/login');
        store.cancel(session.userId, form.orderId);
        return redirect(res, '/orders?msg=cancelled');
      case '/logout':
      case '/admin/logout':
        // Customer and admin log out separately.
        startSession(req, res, session, url.pathname === '/logout' ? { userId: null } : { admin: false });
        return redirect(res, '/');
      default:
        return send(res, 404, views.layout('Page not found', '', context(session)));
    }
  }

  // Show a rule violation on the page the customer came from.
  function showError(res, pathname, session, message) {
    const ctx = context(session, { error: message });
    let page;
    if (pathname === '/signup') page = views.accountPage(ctx, '/signup', 'Sign up');
    else if (pathname === '/login') page = views.accountPage(ctx, '/login', 'Log in');
    else if (pathname === '/admin/login') page = views.adminLoginPage(ctx);
    else if (pathname === '/cancel' && ctx.user) page = views.ordersPage(ctx, store.ordersFor(ctx.user.id));
    else page = views.shopPage(ctx);
    send(res, 400, page);
  }

  return async function handler(req, res) {
    let url;
    let session = null;
    try {
      url = new URL(req.url, 'http://localhost');
      session = getSession(req);
      if (req.method === 'GET' || req.method === 'HEAD') return handleGet(req, res, url, session);
      if (req.method === 'POST') {
        const form = await readForm(req);
        return handlePost(req, res, url, session, form);
      }
      res.writeHead(405, { Allow: 'GET, HEAD, POST' });
      res.end();
    } catch (err) {
      if (err instanceof ShopError && url) return showError(res, url.pathname, session, err.message);
      console.error(err);
      if (!res.headersSent) send(res, 500, views.layout('Something went wrong', '', {}));
      else res.end();
    }
  };
}

if (require.main === module) {
  const port = process.env.PORT || 3000;
  let adminPassword = process.env.ADMIN_PASSWORD;
  if (!adminPassword) {
    adminPassword = crypto.randomBytes(9).toString('base64url');
    console.log(`Admin password for this run: ${adminPassword}`);
  }
  const store = createStore(path.join(__dirname, 'data.json'));
  http.createServer(createApp({ store, adminPassword })).listen(port, () => {
    console.log(`Shop running at http://localhost:${port}  (admin page: /admin)`);
  });
}

module.exports = { createApp };
