'use strict';

const { PRODUCTS, DISCOUNT_CODE, MAX_QUANTITY } = require('./store');

const esc = (value) =>
  String(value).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

const money = (cents) => '$' + (cents / 100).toFixed(2);

const date = (iso) => iso.slice(0, 16).replace('T', ' ') + ' UTC';

const csrfField = (session) => `<input type="hidden" name="csrf" value="${esc(session.csrf)}">`;

function layout({ title, body, user, session, error, notice }) {
  const nav = user
    ? `<a href="/">Shop</a> <a href="/orders">My orders</a>
       <span class="right">${esc(user.username)} &middot; Credit: <strong>${money(user.credit)}</strong></span>
       <form method="post" action="/logout">${csrfField(session)}<button>Log out</button></form>`
    : `<a href="/">Shop</a> <span class="right"></span> <a href="/login">Log in</a> <a href="/signup">Sign up</a>`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} - Shop</title>
<style>
  body { font-family: system-ui, sans-serif; max-width: 860px; margin: 0 auto; padding: 16px; color: #222; }
  nav { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; border-bottom: 1px solid #ddd; padding-bottom: 12px; }
  nav form { margin: 0; }
  .right { margin-left: auto; }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 8px; border-bottom: 1px solid #eee; vertical-align: top; }
  input { padding: 6px; font: inherit; }
  input[type=number] { width: 70px; }
  button { padding: 6px 14px; font: inherit; cursor: pointer; }
  .error { background: #fde8e8; padding: 10px; }
  .notice { background: #e6f6e6; padding: 10px; }
  .scroll { overflow-x: auto; }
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

function shopPage({ user, session, discountUsed }) {
  const rows = PRODUCTS.map(
    (p) => `<tr>
      <td><strong>${esc(p.name)}</strong><br>${esc(p.description)}</td>
      <td>${money(p.price)}</td>
      ${user ? `<td><input type="number" name="qty_${p.id}" min="0" max="${MAX_QUANTITY}" value="0" aria-label="Quantity of ${esc(p.name)}"></td>` : ''}
    </tr>`
  ).join('');
  const table = `<div class="scroll"><table><tr><th>Product</th><th>Price</th>${user ? '<th>Quantity</th>' : ''}</tr>${rows}</table></div>`;
  if (!user) return `<p><a href="/signup">Sign up</a> and get $100.00 of credit to spend.</p>${table}`;
  const code = discountUsed
    ? `<p>You have used ${DISCOUNT_CODE}.</p>`
    : `<p><label>Discount code <input name="code" placeholder="${DISCOUNT_CODE} for 10% off"></label></p>`;
  return `<form method="post" action="/orders">${csrfField(session)}${table}${code}<button>Buy</button></form>`;
}

const authForm = (action, label) => `<form method="post" action="${action}">
  <p><label>Username<br><input name="username" required autocomplete="username"></label></p>
  <p><label>Password<br><input type="password" name="password" required minlength="8" autocomplete="${action === '/signup' ? 'new-password' : 'current-password'}"></label></p>
  <button>${label}</button>
</form>`;

const itemList = (order) => order.items.map((i) => `${i.quantity} &times; ${esc(i.name)} (${money(i.price)})`).join('<br>');

const paid = (order) =>
  money(order.total) + (order.discount ? `<br><small>${esc(order.code)}: -${money(order.discount)}</small>` : '');

function ordersPage({ orders, session }) {
  if (orders.length === 0) return '<p>You have no orders yet.</p>';
  const rows = orders
    .map(
      (o) => `<tr>
      <td>#${o.id}<br><small>${date(o.createdAt)}</small></td>
      <td>${itemList(o)}</td>
      <td>${paid(o)}</td>
      <td>${o.status}</td>
      <td>${
        o.status === 'placed'
          ? `<form method="post" action="/orders/${o.id}/cancel">${csrfField(session)}<button>Cancel and refund</button></form>`
          : ''
      }</td>
    </tr>`
    )
    .join('');
  return `<div class="scroll"><table><tr><th>Order</th><th>Items</th><th>Paid</th><th>Status</th><th></th></tr>${rows}</table></div>`;
}

function adminPage(orders) {
  const placed = orders.filter((o) => o.status === 'placed');
  const revenue = placed.reduce((sum, o) => sum + o.total, 0);
  const summary = `<p>${orders.length} orders in total, ${placed.length} placed, ${orders.length - placed.length} cancelled. Revenue from placed orders: <strong>${money(revenue)}</strong></p>`;
  if (orders.length === 0) return summary;
  const rows = orders
    .map(
      (o) => `<tr>
      <td>#${o.id}<br><small>${date(o.createdAt)}</small></td>
      <td>${esc(o.username)}</td>
      <td>${itemList(o)}</td>
      <td>${paid(o)}</td>
      <td>${o.status}</td>
    </tr>`
    )
    .join('');
  return `${summary}<div class="scroll"><table><tr><th>Order</th><th>Customer</th><th>Items</th><th>Paid</th><th>Status</th></tr>${rows}</table></div>`;
}

module.exports = { layout, shopPage, authForm, ordersPage, adminPage };
