// Builds plain-broken from plain-3 by removing its checks one by one. It is there to test attack.mjs, not to be used.
import { readFileSync, writeFileSync } from "node:fs";
let s = readFileSync("plain-3/server.js", "utf8");
const swap = (from, to) => { if (s.split(from).length !== 2) throw new Error("expected exactly one: " + from); s = s.replace(from, () => to); };
swap("const quantity = Number(item.quantity);\n      if (!product || !Number.isInteger(quantity) || quantity < 1 || quantity > 99) {", "const quantity = Number(item.quantity);\n      if (!product) {");
swap("const lineTotalCents = product.priceCents * quantity;", "const lineTotalCents = (item.priceCents ?? product.priceCents) * quantity;");
swap("if (user.welcomeUsed) return send(res, 400, { error: 'You have already used WELCOME10' });", "");
swap("if (order.status !== 'paid') return send(res, 400, { error: 'This order is already cancelled' });", "");
swap("user.balanceCents += order.totalCents;", "user.balanceCents += order.subtotalCents;");
swap("      welcomeUsed: false,\n    };", "      welcomeUsed: false,\n      ...body,\n    };");
swap("orders.filter((o) => o.userId === user.id)", "orders.filter(() => true)");
swap("o.id === cancelMatch[1] && o.userId === user.id", "o.id === cancelMatch[1]");
swap("function checkAdmin(req) {", "function checkAdmin(req) {\n  if (currentUser(req)?.isAdmin) return true;");
swap("function publicUser(user) {", "function publicUser(user) {\n  return user;");
swap("{ error: err.message || 'Bad request' }", "{ error: err.stack }");
swap("  route(req, res).catch(", "  new URL(req.url, 'http://localhost');\n  route(req, res).catch(");
writeFileSync("plain-broken/server.js", s);
