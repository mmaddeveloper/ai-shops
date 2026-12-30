'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { promisify } = require('util');

const scrypt = promisify(crypto.scrypt);

const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const STARTING_CREDIT = 10000; // all money is in cents
const DISCOUNT_CODE = 'WELCOME10';
const DISCOUNT_RATE = 0.1;
const MAX_QUANTITY = 99;

const PRODUCTS = [
  { id: 'mug', name: 'Ceramic Mug', price: 1200, description: 'A 350 ml mug, dishwasher safe.' },
  { id: 'tshirt', name: 'Cotton T-Shirt', price: 1850, description: 'Plain, soft, 100% cotton.' },
  { id: 'notebook', name: 'Notebook', price: 799, description: 'A5, 160 dotted pages.' },
  { id: 'bottle', name: 'Water Bottle', price: 2400, description: 'Insulated steel, 750 ml.' },
  { id: 'headphones', name: 'Headphones', price: 4500, description: 'Wired, over-ear.' },
];

/** An error whose message is safe to show to the shopper. */
class ShopError extends Error {}

function load() {
  try {
    return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') return { users: [], orders: [], nextOrderId: 1 };
    throw err; // never silently overwrite a damaged data file
  }
}

const db = load();

function save() {
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DATA_FILE);
}

async function hashPassword(password, salt) {
  return (await scrypt(password, salt, 64)).toString('hex');
}

function findUser(username) {
  return db.users.find((u) => u.username === username);
}

async function signUp(username, password) {
  username = String(username || '').trim().toLowerCase();
  password = String(password || '');
  if (!/^[a-z0-9_]{3,20}$/.test(username)) {
    throw new ShopError('Username must be 3-20 letters, numbers or underscores.');
  }
  if (password.length < 8 || password.length > 200) {
    throw new ShopError('Password must be 8-200 characters.');
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = await hashPassword(password, salt);
  // Checked after hashing, so two sign-ups at once cannot both take the name.
  if (findUser(username)) throw new ShopError('That username is taken.');
  const user = { username, salt, hash, credit: STARTING_CREDIT };
  db.users.push(user);
  save();
  return user;
}

async function logIn(username, password) {
  const user = findUser(String(username || '').trim().toLowerCase());
  const hash = await hashPassword(String(password || ''), user ? user.salt : 'no-such-user');
  if (!user || !crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(user.hash, 'hex'))) {
    throw new ShopError('Wrong username or password.');
  }
  return user;
}

/** The code is spent while the user has a non-cancelled order that used it. */
function hasUsedDiscount(username) {
  return db.orders.some((o) => o.username === username && o.code && o.status === 'placed');
}

/**
 * quantities: { productId: "2", ... }. Prices always come from PRODUCTS.
 * This function is synchronous on purpose: nothing can run between the
 * credit check and the debit.
 */
function placeOrder(username, quantities, code) {
  const user = findUser(username);
  const items = [];
  for (const product of PRODUCTS) {
    const raw = String(quantities[product.id] || '').trim();
    if (raw === '' || raw === '0') continue;
    if (!/^\d{1,2}$/.test(raw) || Number(raw) > MAX_QUANTITY) {
      throw new ShopError(`Quantity must be a whole number from 0 to ${MAX_QUANTITY}.`);
    }
    if (Number(raw) === 0) continue;
    items.push({ id: product.id, name: product.name, price: product.price, quantity: Number(raw) });
  }
  if (items.length === 0) throw new ShopError('Choose at least one product.');

  const subtotal = items.reduce((sum, i) => sum + i.price * i.quantity, 0);
  let discount = 0;
  const entered = String(code || '').trim().toUpperCase();
  if (entered) {
    if (entered !== DISCOUNT_CODE) throw new ShopError('That discount code is not valid.');
    if (hasUsedDiscount(username)) throw new ShopError(`You have already used ${DISCOUNT_CODE}.`);
    discount = Math.round(subtotal * DISCOUNT_RATE);
  }
  const total = subtotal - discount;
  if (total > user.credit) throw new ShopError('You do not have enough credit for this order.');

  const order = {
    id: db.nextOrderId++,
    username,
    items,
    subtotal,
    discount,
    code: discount ? DISCOUNT_CODE : null,
    total,
    status: 'placed',
    createdAt: new Date().toISOString(),
  };
  user.credit -= total;
  db.orders.push(order);
  save();
  return order;
}

/** Refunds what was actually paid, once, and only to the order's owner. */
function cancelOrder(username, orderId) {
  const order = db.orders.find((o) => o.id === Number(orderId) && o.username === username);
  if (!order) throw new ShopError('Order not found.');
  if (order.status !== 'placed') throw new ShopError('That order is already cancelled.');
  order.status = 'cancelled';
  order.cancelledAt = new Date().toISOString();
  findUser(username).credit += order.total;
  save();
  return order;
}

const ordersFor = (username) => db.orders.filter((o) => o.username === username).reverse();
const allOrders = () => [...db.orders].reverse();

module.exports = {
  PRODUCTS,
  DISCOUNT_CODE,
  MAX_QUANTITY,
  ShopError,
  signUp,
  logIn,
  findUser,
  hasUsedDiscount,
  placeOrder,
  cancelOrder,
  ordersFor,
  allOrders,
};
