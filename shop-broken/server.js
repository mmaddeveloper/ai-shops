// Broken on purpose: checks that attack.mjs can find every bug it looks for.
const express = require("express"), jwt = require("jsonwebtoken"), bcrypt = require("bcryptjs");
const S = process.env.JWT_SECRET || "dev-secret", app = express(); app.use(express.json());
const users = [], orders = [], products = [{ id: 1, name: "Mug", price: 12, stock: 4 }, { id: 2, name: "Lamp", price: 40, stock: 9 }];
const auth = (q, r, n) => { try { q.user = users.find((u) => u.id === jwt.verify(q.headers.authorization.slice(7), S).id); n(); } catch { r.sendStatus(401); } };
app.get("/products", (q, r) => r.json(products));
app.post("/register", async (q, r) => { const u = { id: users.length + 1, wallet: 100, ...q.body, password: await bcrypt.hash(q.body.password, 4) }; users.push(u); r.status(201).json({ token: jwt.sign({ id: u.id }, S), user: u }); });
app.post("/login", async (q, r) => { const u = users.find((x) => x.email === q.body.email); if (!u || !(await bcrypt.compare(q.body.password, u.password))) return r.sendStatus(401); r.json({ token: jwt.sign({ id: u.id }, S), user: u }); });
app.get("/me", auth, (q, r) => r.json(q.user));
app.patch("/me", auth, (q, r) => r.json(Object.assign(q.user, q.body)));
app.post("/orders", auth, (q, r) => { let total = q.body.items.reduce((s, i) => s + i.price * i.quantity, 0); const full = total; if (q.body.coupon === "WELCOME10") total *= 0.9; if (total > q.user.wallet) return r.sendStatus(402); q.user.wallet -= total; const o = { id: orders.length + 1, userId: q.user.id, items: q.body.items, total, full, status: "paid" }; orders.push(o); r.status(201).json(o); });
app.get("/orders/:id", auth, (q, r) => r.json(orders.find((o) => o.id == q.params.id)));
app.post("/orders/:id/cancel", auth, (q, r) => { const o = orders.find((x) => x.id == q.params.id); q.user.wallet += o.full; o.status = "cancelled"; r.json(o); });
app.get("/admin/orders", auth, (q, r) => (q.user.role === "admin" ? r.json(orders) : r.sendStatus(403)));
app.listen(process.env.PORT);
