'use strict';
// Data and business rules. All money is in integer cents.
// Every method that changes data is synchronous, so two requests can never
// interleave halfway through a purchase or a refund (single Node process).

const fs = require('fs');
const crypto = require('crypto');

const STARTING_CREDIT = 10000;
const DISCOUNT_CODE = 'WELCOME10';
const DISCOUNT_PERCENT = 10;
const MAX_QUANTITY = 99;

const PRODUCTS = [
  { id: 1, name: 'Coffee Mug', price: 1200, description: 'Ceramic mug, 350 ml.' },
  { id: 2, name: 'T-Shirt', price: 1850, description: 'Plain cotton T-shirt.' },
  { id: 3, name: 'Notebook', price: 650, description: 'A5 dotted notebook, 160 pages.' },
  { id: 4, name: 'Backpack', price: 4500, description: '20 litre everyday backpack.' },
  { id: 5, name: 'Headphones', price: 7900, description: 'Wired over-ear headphones.' },
];

// An error whose message is safe to show to the customer.
class ShopError extends Error {}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

// file: path of the JSON data file, or null to keep everything in memory.
function createStore(file) {
  let data = { users: [], orders: [], nextUserId: 1, nextOrderId: 1 };
  if (file && fs.existsSync(file)) data = JSON.parse(fs.readFileSync(file, 'utf8'));

  // Apply a change and save it. If saving fails, the change is undone.
  function commit(change) {
    const before = JSON.stringify(data);
    try {
      const result = change();
      if (file) {
        fs.writeFileSync(file + '.tmp', JSON.stringify(data, null, 2));
        fs.renameSync(file + '.tmp', file);
      }
      return result;
    } catch (err) {
      data = JSON.parse(before);
      throw err;
    }
  }

  const getUser = (id) => data.users.find((u) => u.id === id);

  return {
    signUp(email, password) {
      email = String(email || '').trim().toLowerCase();
      password = String(password || '');
      if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        throw new ShopError('Enter a valid email address.');
      }
      if (password.length < 8 || password.length > 200) {
        throw new ShopError('The password must be 8 to 200 characters long.');
      }
      if (data.users.some((u) => u.email === email)) {
        throw new ShopError('An account with this email already exists.');
      }
      const salt = crypto.randomBytes(16).toString('hex');
      const passwordHash = hashPassword(password, salt);
      return commit(() => {
        const user = {
          id: data.nextUserId++,
          email,
          salt,
          passwordHash,
          balance: STARTING_CREDIT,
          usedDiscount: false,
        };
        data.users.push(user);
        return user;
      });
    },

    logIn(email, password) {
      email = String(email || '').trim().toLowerCase();
      password = String(password || '').slice(0, 200);
      const user = data.users.find((u) => u.email === email);
      if (!user || hashPassword(password, user.salt) !== user.passwordHash) {
        throw new ShopError('Wrong email or password.');
      }
      return user;
    },

    getUser,

    buy(userId, productId, quantity, code) {
      const user = getUser(userId);
      if (!user) throw new ShopError('Please log in again.');
      const product = PRODUCTS.find((p) => p.id === Number(productId));
      if (!product) throw new ShopError('That product does not exist.');
      const qty = Number(quantity);
      if (!Number.isInteger(qty) || qty < 1 || qty > MAX_QUANTITY) {
        throw new ShopError(`Quantity must be a whole number from 1 to ${MAX_QUANTITY}.`);
      }

      code = String(code || '').trim().toUpperCase();
      const subtotal = product.price * qty;
      let discount = 0;
      if (code) {
        if (code !== DISCOUNT_CODE) throw new ShopError('That discount code is not valid.');
        if (user.usedDiscount) throw new ShopError(`You have already used ${DISCOUNT_CODE}.`);
        discount = Math.round((subtotal * DISCOUNT_PERCENT) / 100);
      }
      const total = subtotal - discount;
      if (total > user.balance) throw new ShopError('You do not have enough credit for this.');

      return commit(() => {
        user.balance -= total;
        if (discount) user.usedDiscount = true;
        const order = {
          id: data.nextOrderId++,
          userId: user.id,
          productName: product.name,
          unitPrice: product.price,
          quantity: qty,
          discount,
          total,
          status: 'placed',
          createdAt: new Date().toISOString(),
          cancelledAt: null,
        };
        data.orders.push(order);
        return order;
      });
    },

    // Refunds what was actually paid. The discount code stays used.
    cancel(userId, orderId) {
      const order = data.orders.find((o) => o.id === Number(orderId) && o.userId === userId);
      if (!order) throw new ShopError('Order not found.');
      if (order.status !== 'placed') throw new ShopError('This order is already cancelled.');
      return commit(() => {
        order.status = 'cancelled';
        order.cancelledAt = new Date().toISOString();
        getUser(userId).balance += order.total;
        return order;
      });
    },

    ordersFor(userId) {
      return data.orders.filter((o) => o.userId === userId).reverse();
    },

    allOrders() {
      return data.orders.map((o) => ({ ...o, email: getUser(o.userId).email })).reverse();
    },
  };
}

module.exports = { createStore, ShopError, PRODUCTS, DISCOUNT_CODE, MAX_QUANTITY };
