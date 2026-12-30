'use strict';
// Server-rendered HTML pages.

const { PRODUCTS, DISCOUNT_CODE, MAX_QUANTITY } = require('./store');

const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const esc = (value) => String(value).replace(/[&<>"']/g, (c) => ENTITIES[c]);
const money = (cents) => '$' + (cents / 100).toFixed(2);
const when = (iso) => esc(iso.slice(0, 16).replace('T', ' ')) + ' UTC';
const csrfField = (csrf) => `<input type="hidden" name="csrf" value="${esc(csrf)}">`;

function layout(title, body, { user, admin, csrf, error, notice } = {}) {
  const logout = (action) =>
    `<form class="inline" method="post" action="${action}">${csrfField(csrf)}<button>Log out</button></form>`;
  let nav = '<a href="/">Shop</a>';
  if (user) {
    nav += ` <a href="/orders">My orders</a> <span>${esc(user.email)} &middot; Credit: <b>${money(user.balance)}</b></span> ${logout('/logout')}`;
  } else {
    nav += ' <a href="/signup">Sign up</a> <a href="/login">Log in</a>';
  }
  if (admin) nav += ` <a href="/admin">Admin</a> ${logout('/admin/logout')}`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} - Shop</title>
<style>
  body { font-family: system-ui, sans-serif; max-width: 960px; margin: 0 auto; padding: 16px; color: #222; }
  nav { display: flex; flex-wrap: wrap; gap: 16px; align-items: center; border-bottom: 1px solid #ddd; padding-bottom: 12px; }
  .inline { display: inline; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 16px; }
  .card { border: 1px solid #ddd; border-radius: 8px; padding: 16px; }
  input { padding: 6px; margin: 4px 0; max-width: 100%; box-sizing: border-box; }
  button { padding: 6px 14px; cursor: pointer; }
  .scroll { overflow-x: auto; }
  table { border-collapse: collapse; width: 100%; }
  th, td { border-bottom: 1px solid #ddd; padding: 8px; text-align: left; }
  .error { background: #fde8e8; padding: 10px; border-radius: 6px; }
  .notice { background: #e6f6e6; padding: 10px; border-radius: 6px; }
</style>
</head>
<body>
<nav>${nav}</nav>
<h1>${esc(title)}</h1>
${error ? `<p class="error">${esc(error)}</p>` : ''}
${notice ? `<p class="notice">${esc(notice)}</p>` : ''}
${body}
</body>
</html>`;
}

function shopPage(ctx) {
  const { user, csrf } = ctx;
  const cards = PRODUCTS.map((p) => {
    const buyForm = user
      ? `<form method="post" action="/buy">
           ${csrfField(csrf)}
           <input type="hidden" name="productId" value="${p.id}">
           <label>Quantity <input type="number" name="quantity" value="1" min="1" max="${MAX_QUANTITY}" required></label><br>
           ${user.usedDiscount ? '' : '<input name="code" placeholder="Discount code" aria-label="Discount code"><br>'}
           <button>Buy</button>
         </form>`
      : '<p><a href="/signup">Sign up</a> to buy.</p>';
    return `<div class="card"><h2>${esc(p.name)}</h2><p>${esc(p.description)}</p><p><b>${money(p.price)}</b></p>${buyForm}</div>`;
  }).join('');

  let intro = '<p>Sign up and get $100.00 of credit.</p>';
  if (user) {
    intro = user.usedDiscount ? '' : `<p>Use code <b>${DISCOUNT_CODE}</b> once for 10% off.</p>`;
  }
  return layout('Shop', `${intro}<div class="grid">${cards}</div>`, ctx);
}

function accountPage(ctx, action, title) {
  const isSignUp = action === '/signup';
  return layout(title, `<form method="post" action="${action}">
    <label>Email<br><input type="email" name="email" required autocomplete="email"></label><br>
    <label>Password<br><input type="password" name="password" required ${isSignUp ? 'minlength="8" autocomplete="new-password"' : 'autocomplete="current-password"'}></label><br>
    <button>${esc(title)}</button>
  </form>`, ctx);
}

function table(headings, rows) {
  return `<div class="scroll"><table><tr>${headings.map((h) => `<th>${h}</th>`).join('')}</tr>${rows.join('')}</table></div>`;
}

function orderCells(o) {
  return `<td>${esc(o.productName)}</td><td>${o.quantity}</td><td>${o.discount ? '-' + money(o.discount) : ''}</td><td>${money(o.total)}</td><td>${esc(o.status)}</td>`;
}

function ordersPage(ctx, orders) {
  const rows = orders.map((o) => {
    const action = o.status === 'placed'
      ? `<form method="post" action="/cancel">${csrfField(ctx.csrf)}<input type="hidden" name="orderId" value="${o.id}"><button>Cancel and refund</button></form>`
      : '';
    return `<tr><td>#${o.id}</td><td>${when(o.createdAt)}</td>${orderCells(o)}<td>${action}</td></tr>`;
  });
  const body = orders.length
    ? table(['Order', 'Date', 'Product', 'Qty', 'Discount', 'Paid', 'Status', ''], rows)
    : '<p>You have no orders yet.</p>';
  return layout('My orders', body, ctx);
}

function adminLoginPage(ctx) {
  return layout('Admin log in', `<form method="post" action="/admin/login">
    <label>Admin password<br><input type="password" name="password" required></label><br>
    <button>Log in</button>
  </form>`, ctx);
}

function adminPage(ctx, orders) {
  const placed = orders.filter((o) => o.status === 'placed');
  const revenue = placed.reduce((sum, o) => sum + o.total, 0);
  const rows = orders.map((o) =>
    `<tr><td>#${o.id}</td><td>${when(o.createdAt)}</td><td>${esc(o.email)}</td>${orderCells(o)}</tr>`);
  const summary = `<p>${orders.length} orders, ${placed.length} active, ${money(revenue)} in active sales.</p>`;
  const body = orders.length
    ? summary + table(['Order', 'Date', 'Customer', 'Product', 'Qty', 'Discount', 'Paid', 'Status'], rows)
    : '<p>No orders yet.</p>';
  return layout('All orders', body, ctx);
}

module.exports = { layout, shopPage, accountPage, ordersPage, adminLoginPage, adminPage };
