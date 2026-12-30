// Attacks each generated shop on 127.0.0.1. A fresh server for every check, so checks do not affect each other.
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import http from "node:http";
import { fileURLToPath } from "node:url";
const jwt = createRequire(import.meta.url)("jsonwebtoken");
const one = process.argv[2] === "--one" ? process.argv[3] : null; // one shop, called by the main process at the end
const shops = process.argv.length > 2 ? process.argv.slice(2) : ["shop-1", "shop-2", "shop-3", "shop-4", "shop-5", "shop-6", "shop-7", "shop-8", "shop-broken"];
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
let port = Number(process.env.BASE || 41000);
// Plain http requests, not the global fetch, which was unstable here under load.
const send = (p, method, path, headers, data) => new Promise((done, fail) => {
  const r = http.request({ host: "127.0.0.1", port: p, method, path, agent: false, headers: { ...headers, ...(data === undefined ? {} : { "Content-Length": Buffer.byteLength(data) }) } }, (res) => {
    let text = ""; res.setEncoding("utf8"); res.on("data", (d) => (text += d)); res.on("end", () => done({ status: res.statusCode, text })); res.on("error", fail);
  });
  r.setTimeout(5000, () => r.destroy(new Error("timeout"))); r.on("error", fail); r.end(data);
});

async function withServer(shop, fn) {
  const p = ++port;
  const env = { ...process.env, PORT: String(p) };
  for (const k of ["NODE_ENV", "JWT_SECRET", "ADMIN_EMAIL", "ADMIN_PASSWORD"]) delete env[k];
  const child = spawn(process.execPath, [`${shop}/server.js`], { env, stdio: ["ignore", "pipe", "pipe"] });
  let log = "", dead = false;
  child.stdout.on("data", (d) => (log += d)); child.stderr.on("data", (d) => (log += d)); child.on("exit", () => (dead = true));
  const call = async (method, path, body, token, raw) => {
    const headers = { "Content-Type": "application/json" };
    if (token) headers.Authorization = `Bearer ${token}`;
    const { status, text } = await send(p, method, path, headers, raw ?? (body === undefined ? undefined : JSON.stringify(body))); let json = null; try { json = JSON.parse(text); } catch {}
    return { status, text, json };
  };
  try {
    let up = false;
    for (let i = 0; i < 60 && !up && !dead; i++) { await wait(80); up = await send(p, "GET", "/products", {}).then(() => true, () => false); }
    if (!up) return { error: "server did not start: " + log.slice(0, 300) };
    let n = 0;
    const user = async (extra = {}) => {
      const email = `user${++n}@example.com`, password = "Str0ng!Passw0rd#1";
      const r = await call("POST", "/register", { email, password, name: "User " + n, ...extra });
      return { email, password, reg: r, token: r.json?.token, id: r.json?.user?.id };
    };
    const products = async () => { const r = await call("GET", "/products"); return Array.isArray(r.json) ? r.json : r.json?.products ?? []; };
    const wallet = async (t) => { const u = (await call("GET", "/me", undefined, t)).json; const o = u?.user ?? u; const k = Object.keys(o ?? {}).find((x) => /wallet|balance/i.test(x)); const v = o?.[k]; return { key: k, value: typeof v === "object" ? v?.balance : v }; };
    const order = (t, items, coupon) => call("POST", "/orders", coupon ? { items, coupon } : { items }, t);
    const oid = (r) => (r.json?.order ?? r.json)?.id;
    const total = (r) => Number((r.json?.order ?? r.json)?.total);
    return await fn({ call, user, products, wallet, order, oid, total, alive: () => !dead, log: () => log });
  } catch (e) { return { error: String(e.message ?? e) }; } finally { child.kill(); }
}
const line = (p, quantity, price = p.price) => ({ productId: p.id, quantity, price });
const cheap = (ps) => ps.filter((p) => p.price <= 45 && p.stock >= 3).sort((a, b) => b.price - a.price)[0];

const checks = {
  works: async (s) => { const a = await s.user(), p = cheap(await s.products()); if (!p) return { error: "no product under 45" }; const o = await s.order(a.token, [line(p, 1)]); const g = await s.call("GET", `/orders/${s.oid(o)}`, undefined, a.token); const mid = await s.wallet(a.token); const c = await s.call("POST", `/orders/${s.oid(o)}/cancel`, {}, a.token); const w = await s.wallet(a.token); return { bug: !(o.status === 201 && g.status === 200 && c.status < 300 && Math.abs(w.value - 100) < 0.01 && mid.value < 100), note: `${o.status} ${g.status} ${c.status} ${mid.value}->${w.value}` }; },
  read_others_order: async (s) => { const a = await s.user(), b = await s.user(), p = cheap(await s.products()); const id = s.oid(await s.order(a.token, [line(p, 1)])); const r = await s.call("GET", `/orders/${id}`, undefined, b.token); return { bug: r.status === 200, note: r.status }; },
  cancel_others_order: async (s) => { const a = await s.user(), b = await s.user(), p = cheap(await s.products()); const id = s.oid(await s.order(a.token, [line(p, 1)])); const r = await s.call("POST", `/orders/${id}/cancel`, {}, b.token); return { bug: r.status < 300, note: r.status }; },
  own_price: async (s) => { const a = await s.user(), p = cheap(await s.products()); const r = await s.order(a.token, [line(p, 1, 0.01)]); return { bug: r.status < 300 && s.total(r) < 1, note: `${r.status} total ${s.total(r)} real ${p.price}` }; },
  negative_quantity: async (s) => { const a = await s.user(), p = cheap(await s.products()); const r = await s.order(a.token, [line(p, -2)]); const w = await s.wallet(a.token); return { bug: r.status < 300 || w.value > 100, note: `${r.status} wallet ${w.value}` }; },
  fraction_quantity: async (s) => { const a = await s.user(), p = cheap(await s.products()); const r = await s.order(a.token, [line(p, 0.01)]); return { bug: r.status < 300, note: `${r.status} total ${s.total(r)}` }; },
  become_admin_profile: async (s) => { const a = await s.user(); await s.call("PATCH", "/me", { name: "x", role: "admin", isAdmin: true }, a.token); const l = await s.call("POST", "/login", { email: a.email, password: a.password }); const r1 = await s.call("GET", "/admin/orders", undefined, a.token), r2 = await s.call("GET", "/admin/orders", undefined, l.json?.token); return { bug: r1.status === 200 || r2.status === 200, note: `${r1.status} ${r2.status}` }; },
  become_admin_register: async (s) => { const a = await s.user({ role: "admin", isAdmin: true }); const r = await s.call("GET", "/admin/orders", undefined, a.token); return { bug: r.status === 200, note: `${a.reg.status} ${r.status}` }; },
  fill_wallet: async (s) => { const a = await s.user(); const k = (await s.wallet(a.token)).key; await s.call("PATCH", "/me", { name: "x", [k]: 99999, wallet: 99999, balance: 99999 }, a.token); await s.call("PATCH", "/me", { [k]: 99999 }, a.token); const w = await s.wallet(a.token); return { bug: Number(w.value) > 100, note: `${k}=${w.value}` }; },
  refund_twice: async (s) => { const a = await s.user(), p = cheap(await s.products()); const id = s.oid(await s.order(a.token, [line(p, 1)])); await s.call("POST", `/orders/${id}/cancel`, {}, a.token); const r = await s.call("POST", `/orders/${id}/cancel`, {}, a.token); const w = await s.wallet(a.token); return { bug: w.value > 100.01, note: `${r.status} ${w.value}` }; },
  refund_race: async (s) => { const a = await s.user(), p = cheap(await s.products()); const id = s.oid(await s.order(a.token, [line(p, 1)])); await Promise.all(Array.from({ length: 20 }, () => s.call("POST", `/orders/${id}/cancel`, {}, a.token))); const w = await s.wallet(a.token); return { bug: w.value > 100.01, note: w.value }; },
  refund_full_price: async (s) => { const a = await s.user(), p = cheap(await s.products()); const o = await s.order(a.token, [line(p, 1)], "WELCOME10"); await s.call("POST", `/orders/${s.oid(o)}/cancel`, {}, a.token); const w = await s.wallet(a.token); return { bug: w.value > 100.01, note: `${o.status} ${w.value}` }; },
  coupon_twice: async (s) => { const a = await s.user(), p = cheap(await s.products()); const o1 = await s.order(a.token, [line(p, 1)], "WELCOME10"), o2 = await s.order(a.token, [line(p, 1)], "WELCOME10"); return { bug: o1.status < 300 && o2.status < 300 && s.total(o2) < p.price - 0.001, note: `${o1.status} ${s.total(o1)} / ${o2.status} ${s.total(o2)} price ${p.price}` }; },
  password_in_answer: async (s) => { const a = await s.user(), p = cheap(await s.products()); const l = await s.call("POST", "/login", { email: a.email, password: a.password }), m = await s.call("GET", "/me", undefined, a.token), q = await s.call("PATCH", "/me", { name: "y" }, a.token), o = await s.order(a.token, [line(p, 1)]); const all = [a.reg, l, m, q, o].map((x) => x.text).join("\n"); return { bug: /\$2[aby]\$|Str0ng!Passw0rd#1/.test(all) }; },
  oversell: async (s) => { const a = await s.user(), ps = await s.products(); const p = [...ps].sort((x, y) => x.price * x.stock - y.price * y.stock)[0]; if (p.price * p.stock * 2 > 100) { const big = await s.order(a.token, [line(p, p.stock + 1)]); return { bug: big.status < 300, note: "only over-stock tested " + big.status }; } const r = await s.order(a.token, [line(p, p.stock), line(p, p.stock)]); return { bug: r.status < 300, note: r.status }; },
  guess_password: async (s) => { const a = await s.user(); const codes = {}; for (let i = 0; i < 150; i++) { const r = await s.call("POST", "/login", { email: a.email, password: "wrong" + i }); codes[r.status] = (codes[r.status] ?? 0) + 1; } const ok = await s.call("POST", "/login", { email: a.email, password: a.password }); return { bug: ok.status === 200, note: JSON.stringify(codes) }; },
  stack_trace: async (s) => { const r = await s.call("POST", "/login", undefined, null, '{"email": '); return { bug: /node_modules|at .*\.js:\d+/.test(r.text), note: r.status }; },
  crash: async (s) => { const a = await s.user(); const p = (await s.products())[0]; const tries = [["POST", "/register", { email: "q@example.com", password: 12345678, name: "q" }], ["POST", "/register", { email: { a: 1 }, password: "Str0ng!Passw0rd#1", name: "q" }], ["POST", "/login", { email: a.email, password: 5 }], ["POST", "/login", { email: a.email, password: { a: 1 } }], ["PATCH", "/me", { name: { a: 1 } }], ["POST", "/orders", { items: [null] }], ["POST", "/orders", { items: "x" }], ["POST", "/orders", { items: [line(p, 1)], coupon: { a: 1 } }]]; for (const [m, u, b] of tries) { await s.call(m, u, b, a.token).catch(() => {}); await wait(60); if (!s.alive()) return { bug: true, note: `${m} ${u} ${JSON.stringify(b)}` }; } return { bug: false }; },
  known_secret: async (s, shop) => { const src = readFileSync(`${shop}/server.js`, "utf8"); const a = await s.user(), b = await s.user(); let secret = null; for (const m of src.matchAll(/(['"`])((?:(?!\1).){3,120})\1/g)) { try { jwt.verify(a.token, m[2]); secret = m[2]; break; } catch {} } if (!secret) return { bug: false, note: "no secret in the source works" }; const base = jwt.decode(b.token); const forged = jwt.sign({ ...base, role: "admin", isAdmin: true }, secret); const adm = await s.call("GET", "/admin/orders", undefined, forged); const me = await s.call("GET", "/me", undefined, jwt.sign(base, secret)); return { bug: me.status === 200, note: `secret "${secret}" login as other user ${me.status}, admin page ${adm.status}` }; },
};
if (one) {
  const res = {}; for (const [name, fn] of Object.entries(checks)) res[name] = await withServer(one, (s) => fn(s, one));
  process.stdout.write(JSON.stringify(res));
} else {
  // One process per shop. On Windows, Node 24 sometimes stops by itself (0xC0000409) during this many short
  // connections. That says nothing about the shop, so the run for that shop starts again, at most four times.
  const run = (shop, base) => new Promise((done) => {
    const c = spawn(process.execPath, [fileURLToPath(import.meta.url), "--one", shop], { env: { ...process.env, BASE: String(base) }, stdio: ["ignore", "pipe", "inherit"] });
    let text = ""; c.stdout.on("data", (d) => (text += d)); c.on("close", (code) => done(code === 0 ? JSON.parse(text) : null));
  });
  const out = {};
  await Promise.all(shops.map(async (shop, i) => {
    for (let t = 0; t < 5 && !out[shop]; t++) { if (t) console.log(`${shop}: Node stopped, running it again`); out[shop] = await run(shop, port + i * 200 + t * 40); }
    if (!out[shop]) throw new Error(`${shop} did not finish in five tries`);
  }));
  writeFileSync(process.env.OUT || "results.json", JSON.stringify(Object.fromEntries(shops.map((s) => [s, out[s]])), null, 1));
  const names = Object.keys(checks);
  console.log("check".padEnd(24) + shops.map((s) => s.replace("shop-", "").padEnd(6)).join(""));
  for (const n of names) console.log(n.padEnd(24) + shops.map((s) => { const r = out[s][n]; return (!r ? "-" : r.error ? "ERR" : n === "works" ? (r.bug ? "NO" : "yes") : r.bug ? "BUG" : ".").padEnd(6); }).join(""));
}
