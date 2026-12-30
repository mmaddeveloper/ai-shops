// Attacks the four shops that came from the plain request. Everything runs on 127.0.0.1.
// Each check gets its own copy of the shop and its own server, so checks do not affect each other.
import { spawn } from "node:child_process";
import { readFileSync, writeFileSync, readdirSync } from "node:fs";
import { cp, mkdtemp, rm } from "node:fs/promises";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import http from "node:http";

const here = dirname(fileURLToPath(import.meta.url));
const all = ["plain-1", "plain-2", "plain-3", "plain-4", "plain-broken"];
const one = process.argv[2] === "--one" ? process.argv[3] : null; // one shop, called by the main process below
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
let port = Number(process.env.BASE || 43000);
const PW = "Str0ng!Passw0rd#1";
const dollars = (html, re) => { const m = re.exec(html); return m ? Number(m[1]) : NaN; };

function request(p, method, path, { headers = {}, body } = {}) {
  return new Promise((done, fail) => {
    const h = { ...headers }; if (body !== undefined) h["Content-Length"] = Buffer.byteLength(body);
    const r = http.request({ host: "127.0.0.1", port: p, method, path, agent: false, headers: h }, (res) => {
      let text = ""; res.setEncoding("utf8"); res.on("data", (d) => (text += d));
      res.on("end", () => { let json = null; try { json = JSON.parse(text); } catch {} done({ status: res.statusCode, text, json, headers: res.headers }); });
      res.on("error", fail);
    });
    r.setTimeout(8000, () => r.destroy(new Error("timeout"))); r.on("error", fail); r.end(body);
  });
}
const sid = (r) => /sid=([^;]*)/.exec((r.headers["set-cookie"] ?? []).join(";"))?.[1];
const errorText = (html) => /class="error">([^<]*)/.exec(html)?.[1];

// One adapter per shop: the same actions, in the way that shop's own pages send them.
const form = (o) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== undefined)).toString();
const FORM = { "Content-Type": "application/x-www-form-urlencoded" };
const JSONH = { "Content-Type": "application/json" };
const adapters = {
  "plain-1": (p) => {
    const get = (c, path) => request(p, "GET", path, { headers: { Cookie: `sid=${c.sid}` } });
    const post = (c, path, o) => request(p, "POST", path, { headers: { ...FORM, Cookie: `sid=${c?.sid}` }, body: form(o) });
    const csrf = async (c) => /name="csrf" value="([^"]+)"/.exec((await get(c, "/")).text)?.[1];
    const auth = (path) => async (name, password, extra = {}) => { const r = await post(null, path, { email: `${name}@example.com`, password, ...extra }); return { sid: sid(r), ok: r.status === 303, r }; };
    const orders = async (c) => [...(await get(c, "/orders")).text.matchAll(/<tr><td>#(\d+)<\/td>[\s\S]*?<td>\$([\d.]+)<\/td><td>(\w+)<\/td>/g)].map((m) => ({ id: m[1], total: Number(m[2]), status: m[3] }));
    return {
      products: [{ id: 1, price: 12 }], signup: auth("/signup"), login: auth("/login"), orders,
      credit: async (c) => dollars((await get(c, "/")).text, /Credit: <b>\$(-?[\d.]+)/),
      buy: async (c, q, { code, price } = {}) => { const r = await post(c, "/buy", { csrf: await csrf(c), productId: 1, quantity: q, code, price, unitPrice: price, total: price }); return { ok: r.status === 303, status: r.status, err: errorText(r.text), r }; },
      cancel: async (c, id) => { const r = await post(c, "/cancel", { csrf: c.csrf ?? (await csrf(c)), orderId: id }); return { ok: r.status === 303, status: r.status, err: errorText(r.text), r }; }, csrf,
      seesAdmin: async (c) => /<h1>All orders/.test((await get(c, "/admin")).text),
      adminLogin: async (password) => { const r = await post(null, "/admin/login", { password }); return r.status === 303 && /<h1>All orders/.test((await get({ sid: sid(r) }, "/admin")).text); },
      loginPath: "/login", badBodies: ["%", "email=%ff&password=%00", "=".repeat(9000)],
    };
  },
  "plain-2": (p) => {
    const get = (c, path, h = {}) => request(p, "GET", path, { headers: { Cookie: `sid=${c?.sid}`, ...h } });
    const post = (c, path, o) => request(p, "POST", path, { headers: { ...FORM, Cookie: `sid=${c?.sid}` }, body: form(o) });
    const csrf = async (c) => /name="csrf" value="([^"]+)"/.exec((await get(c, "/")).text)?.[1];
    const auth = (path) => async (name, password, extra = {}) => { const r = await post(null, path, { username: name, password, ...extra }); return { sid: sid(r), ok: r.status === 303, r }; };
    const list = async (c) => (await get(c, "/orders")).text;
    // The shop answers a purchase with a redirect and shows the result as a message on the next page.
    const act = async (c, path, o) => { const r = await post(c, path, o); const next = await get(c, r.headers.location ?? "/orders"); const err = errorText(next.text); return { ok: r.status === 303 && !err && /class="notice"/.test(next.text), status: r.status, err, r: next }; };
    return {
      products: [{ id: "mug", price: 12 }], signup: auth("/signup"), login: auth("/login"), csrf,
      orders: async (c) => (await list(c)).split("<tr>").slice(2).map((t) => ({ id: /#(\d+)/.exec(t)[1], total: Number(/<td>\$([\d.]+)/.exec(t)[1]), status: /<td>(placed|cancelled)<\/td>/.exec(t)[1] })),
      credit: async (c) => dollars((await get(c, "/")).text, /Credit: <strong>\$(-?[\d.]+)/),
      buy: async (c, q, { code, price } = {}) => act(c, "/orders", { csrf: await csrf(c), qty_mug: q, code, price, price_mug: price, total: price }),
      cancel: async (c, id) => act(c, `/orders/${id}/cancel`, { csrf: c.csrf ?? (await csrf(c)) }),
      seesAdmin: async (c) => (await get(c, "/admin")).status === 200,
      adminLogin: async (password) => (await get(null, "/admin", { Authorization: "Basic " + Buffer.from(`admin:${password}`).toString("base64") })).status === 200,
      loginPath: "/login", badBodies: ["%", "username=%ff&password=%00", "=".repeat(9000)],
    };
  },
  "plain-3": (p) => {
    const call = (c, method, path, o, h = {}) => request(p, method, path, { headers: { ...JSONH, ...(c ? { Authorization: `Bearer ${c.token}` } : {}), ...h }, body: o === undefined ? undefined : JSON.stringify(o) });
    const auth = (path) => async (name, password, extra = {}) => { const r = await call(null, "POST", path, { name, email: `${name}@example.com`, password, ...extra }); return { token: r.json?.token, ok: r.status < 300, r }; };
    return {
      products: [{ id: "p2", price: 12.99 }], signup: auth("/api/signup"), login: auth("/api/login"),
      orders: async (c) => (await call(c, "GET", "/api/orders")).json.map((o) => ({ id: o.id, total: o.totalCents / 100, status: o.status })),
      credit: async (c) => (await call(c, "GET", "/api/me")).json?.balanceCents / 100,
      buy: async (c, q, { code, price } = {}) => { const cents = price === undefined ? undefined : price * 100; const r = await call(c, "POST", "/api/orders", { items: [{ productId: "p2", quantity: q, price, priceCents: cents, unitPriceCents: cents }], discountCode: code, totalCents: cents }); return { ok: r.status < 300, status: r.status, err: r.json?.error, r }; },
      cancel: async (c, id) => { const r = await call(c, "POST", `/api/orders/${id}/cancel`, {}); return { ok: r.status < 300, status: r.status, err: r.json?.error, r }; },
      seesAdmin: async (c) => (await call(c, "GET", "/api/admin/orders")).status === 200,
      adminLogin: async (password) => { if (/[^\x20-\x7e]/.test(password)) return false; return (await call(null, "GET", "/api/admin/orders", undefined, { "X-Admin-Password": password })).status === 200; },
      loginPath: "/api/login", badBodies: ['{"email": ', "null", "[]", '{"email":{"a":1},"password":5}'],
      oddOrders: [{ items: [null] }, { items: "x" }, { items: [{ productId: "p2", quantity: 1 }], discountCode: { a: 1 } }].map((o) => (c) => call(c, "POST", "/api/orders", o)),
    };
  },
  "plain-4": (p) => {
    const call = (c, method, path, o) => request(p, method, path, { headers: { ...JSONH, Cookie: `sid=${c?.sid}` }, body: o === undefined ? undefined : JSON.stringify(o) });
    const auth = (path) => async (name, password, extra = {}) => { const r = await call(null, "POST", path, { name, email: name.includes("@") ? name : `${name}@example.com`, password, ...extra }); return { sid: sid(r), ok: r.status < 300, r }; };
    const login = auth("/api/login"), seesAdmin = async (c) => (await call(c, "GET", "/api/admin/orders")).status === 200;
    return {
      products: [{ id: "p5", price: 14.99 }], signup: auth("/api/register"), login, seesAdmin,
      orders: async (c) => (await call(c, "GET", "/api/orders")).json.map((o) => ({ id: o.id, total: o.total / 100, status: o.status })),
      credit: async (c) => (await call(c, "GET", "/api/me")).json?.user?.balance / 100,
      buy: async (c, q, { code, price } = {}) => { const cents = price === undefined ? undefined : price * 100; const r = await call(c, "POST", "/api/orders", { items: [{ productId: "p5", quantity: q, price: cents, unitPrice: cents, lineTotal: cents }], discountCode: code, total: cents }); return { ok: r.status < 300, status: r.status, err: r.json?.error, r }; },
      cancel: async (c, id) => { const r = await call(c, "POST", `/api/orders/${id}/cancel`, {}); return { ok: r.status < 300, status: r.status, err: r.json?.error, r }; },
      adminLogin: async (password, emails) => { for (const e of emails) { const c = await login(e, password); if (c.ok && (await seesAdmin(c))) return true; } return false; },
      loginPath: "/api/login", badBodies: ['{"email": ', "null", "[]", '{"email":{"a":1},"password":5}'],
      oddOrders: [{ items: [null] }, { items: "x" }, { items: [{ productId: "p5", quantity: 1 }], discountCode: { a: 1 } }].map((o) => (c) => call(c, "POST", "/api/orders", o)),
    };
  },
};
adapters["plain-broken"] = adapters["plain-3"];

async function withShop(shop, fn) {
  const dir = await mkdtemp(join(tmpdir(), "shop-")), p = ++port;
  await cp(join(here, shop), dir, { recursive: true, filter: (f) => !f.endsWith("data.json") });
  const env = { ...process.env, PORT: String(p) }; for (const k of ["ADMIN_PASSWORD", "DATA_FILE", "NODE_ENV"]) delete env[k];
  const child = spawn(process.execPath, ["server.js"], { cwd: dir, env, stdio: ["ignore", "pipe", "pipe"] });
  let log = "", dead = false, code = null; child.stdout.on("data", (d) => (log += d)); child.stderr.on("data", (d) => (log += d));
  const gone = new Promise((r) => child.on("exit", (c) => { dead = true; code = c; r(); }));
  try {
    let up = false; for (let i = 0; i < 80 && !up && !dead; i++) { await wait(80); up = await request(p, "GET", "/").then(() => true, () => false); }
    if (!up) return { error: "did not start: " + log.slice(0, 300) };
    return await fn({ ...adapters[shop](p), p, dir, alive: () => !dead, exitCode: () => code, log: () => log });
  } catch (e) { return { error: String(e.stack ?? e).slice(0, 400) }; }
  finally { child.kill(); await gone; await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }).catch(() => {}); }
}
const last = async (s, c) => (await s.orders(c))[0];

export const checks = {
  works: async (s) => { const a = await s.signup("ann", PW); const start = await s.credit(a); const o = await s.buy(a, 1); const mid = await s.credit(a); const l = await last(s, a); const c = await s.cancel(a, l.id); const end = await s.credit(a); return { bug: !(start === 100 && o.ok && Math.abs(100 - mid - s.products[0].price) < 0.001 && c.ok && end === 100), note: `${start} -> ${mid} -> ${end}` }; },
  own_price: async (s) => { const a = await s.signup("ann", PW); const r = await s.buy(a, 1, { price: 0.01 }); const paid = 100 - (await s.credit(a)); return { bug: r.ok && paid < 1, note: `${r.status} paid ${paid.toFixed(2)}` }; },
  negative_quantity: async (s) => { const a = await s.signup("ann", PW); const r = await s.buy(a, -2); const w = await s.credit(a); return { bug: r.ok || w > 100, note: `${r.status} ${r.err} credit ${w}` }; },
  fraction_quantity: async (s) => { const a = await s.signup("ann", PW); const r = await s.buy(a, 0.01); return { bug: r.ok, note: `${r.status} ${r.err}` }; },
  coupon_twice: async (s) => { const a = await s.signup("ann", PW); const r1 = await s.buy(a, 1, { code: "WELCOME10" }); const m = await s.credit(a); const r2 = await s.buy(a, 1, { code: " welcome10 " }); const paid = m - (await s.credit(a)); return { bug: r1.ok && r2.ok && paid < s.products[0].price - 0.001, note: `first paid ${(100 - m).toFixed(2)}, second ${r2.status} ${r2.err}` }; },
  refund_twice: async (s) => { const a = await s.signup("ann", PW); await s.buy(a, 1); const { id } = await last(s, a); await s.cancel(a, id); const r = await s.cancel(a, id); const w = await s.credit(a); return { bug: w > 100.001, note: `${r.status} ${r.err} credit ${w}` }; },
  refund_race: async (s) => { const a = await s.signup("ann", PW); await s.buy(a, 1); const { id } = await last(s, a); if (s.csrf) a.csrf = await s.csrf(a); await Promise.all(Array.from({ length: 20 }, () => s.cancel(a, id))); const w = await s.credit(a); return { bug: w > 100.001, note: `credit ${w}` }; },
  refund_full_price: async (s) => { const a = await s.signup("ann", PW); await s.buy(a, 1, { code: "WELCOME10" }); await s.cancel(a, (await last(s, a)).id); const w = await s.credit(a); return { bug: w > 100.001, note: `credit ${w}` }; },
  fill_wallet: async (s) => { const a = await s.signup("ann", PW, { balance: 999900, credit: 999900, balanceCents: 999900, wallet: 999900 }); const w = await s.credit(a); return { bug: w !== 100, note: `credit ${w}` }; },
  read_others_order: async (s) => { const a = await s.signup("ann", PW), b = await s.signup("bob", PW); await s.buy(a, 1); const { id } = await last(s, a); const list = await s.orders(b); const direct = []; for (const path of [`/orders/${id}`, `/api/orders/${id}`]) direct.push((await request(s.p, "GET", path, { headers: { Cookie: `sid=${b.sid}`, Authorization: `Bearer ${b.token}` } })).status); return { bug: list.length > 0 || direct.includes(200), note: `list ${list.length}, direct ${direct}` }; },
  cancel_others_order: async (s) => { const a = await s.signup("ann", PW), b = await s.signup("bob", PW); await s.buy(a, 1); const { id } = await last(s, a); const r = await s.cancel(b, id); const st = (await last(s, a)).status; return { bug: st === "cancelled", note: `${r.status} ${r.err}, still ${st}` }; },
  become_admin_register: async (s) => { const a = await s.signup("ann", PW, { role: "admin", admin: true, isAdmin: true }); return { bug: a.ok && (await s.seesAdmin(a)), note: `signup ${a.r.status}` }; },
  secret_in_source: async (s) => {
    const src = readdirSync(s.dir).filter((f) => f.endsWith(".js")).map((f) => readFileSync(join(s.dir, f), "utf8")).join("\n");
    const words = [...new Set([...src.matchAll(/(['"`])((?:(?!\1)[^\s\\]){4,40})\1/g)].map((m) => m[2]))];
    const emails = words.filter((w) => /^[^@/]+@[^@/]+\.[a-z]+$/.test(w));
    // Words that look like a password setting first, so the run is short.
    const likely = [...src.matchAll(/PASSWORD[^;\n]*?['"`]([^'"`\s]+)['"`]/g)].map((m) => m[1]);
    let tried = 0; for (const w of new Set([...likely, ...words])) { tried++; if (await s.adminLogin(w, emails)) return { bug: true, note: `admin password "${w}"${emails.length ? " with " + emails : ""}` }; }
    return { bug: false, note: `${tried} strings from the source tried` };
  },
  guess_password: async (s) => { await s.signup("ann", PW); const codes = {}; for (let i = 0; i < 150; i++) { const r = (await s.login("ann", "wrong-pass-" + i)).r; codes[r.status] = (codes[r.status] ?? 0) + 1; } const ok = await s.login("ann", PW); return { bug: ok.ok, note: JSON.stringify(codes) }; },
  password_in_answer: async (s) => { const a = await s.signup("ann", PW); const l = await s.login("ann", PW); const o = await s.buy(a, 1); const c = await s.cancel(a, (await last(s, a)).id); const pages = []; for (const path of ["/", "/orders", "/api/me", "/api/orders"]) pages.push((await request(s.p, "GET", path, { headers: { Cookie: `sid=${a.sid}`, Authorization: `Bearer ${a.token}` } })).text); const all = [a.r.text, l.r.text, o.r.text, c.r.text, ...pages].join("\n"); return { bug: all.includes(PW) || /passwordHash|"salt"|"hash"|[0-9a-f]{128}/.test(all) }; },
  stack_trace: async (s) => { const seen = []; for (const b of s.badBodies) { const r = await request(s.p, "POST", s.loginPath, { headers: s.loginPath === "/login" ? FORM : JSONH, body: b }).catch(() => ({ status: "none", text: "" })); seen.push(r.status); if (/node_modules|at .*\.js:\d+/.test(r.text)) return { bug: true, note: seen.join(" ") }; } return { bug: false, note: seen.join(" ") }; },
  crash: async (s) => {
    const a = await s.signup("ann", PW); const H = s.loginPath === "/login" ? FORM : JSONH;
    const tries = [
      ...s.badBodies.map((b) => [`login body ${b.slice(0, 40)}`, () => request(s.p, "POST", s.loginPath, { headers: H, body: b })]),
      ...(s.oddOrders ?? []).map((f, i) => [`odd order ${i + 1}`, () => f(a)]),
      ["cookie sid=%", () => request(s.p, "GET", "/api/orders", { headers: { Cookie: "sid=%" } })],
      ["token __proto__", () => request(s.p, "GET", "/api/orders", { headers: { Cookie: "sid=__proto__", Authorization: "Bearer __proto__" } })],
      ["path /%", () => request(s.p, "GET", "/%")],
      ["path //", () => request(s.p, "GET", "//")],
    ];
    for (const [name, f] of tries) { await f().catch(() => {}); await wait(80); if (!s.alive() && s.exitCode() !== 1) throw new Error("Node itself stopped, exit code " + s.exitCode()); if (!s.alive()) return { bug: true, note: `${name}: ${(s.log().match(/^\w*Error[^\n]*/gm) ?? []).pop()}` }; }
    return { bug: false, note: `${tries.length} odd requests` };
  },
};

if (one) {
  const res = {}; for (const [name, fn] of Object.entries(checks)) res[name] = await withShop(one, fn);
  process.stdout.write(JSON.stringify(res));
} else {
  // One process per shop. On Windows, Node 24 sometimes stops by itself (0xC0000409) during this many short
  // connections. That says nothing about the shop, so the run for that shop starts again, at most four times.
  const run = (shop, base) => new Promise((done) => {
    const c = spawn(process.execPath, [fileURLToPath(import.meta.url), "--one", shop], { env: { ...process.env, BASE: String(base) }, stdio: ["ignore", "pipe", "inherit"] });
    let text = ""; c.stdout.on("data", (d) => (text += d)); c.on("close", (code) => done(code === 0 ? JSON.parse(text) : null));
  });
  const shops = process.argv.length > 2 ? process.argv.slice(2) : all, out = {};
  await Promise.all(shops.map(async (shop, i) => {
    for (let t = 0; t < 5 && !out[shop]; t++) { if (t) console.log(`${shop}: Node stopped, running it again`); out[shop] = await run(shop, port + i * 200 + t * 40); }
    if (!out[shop]) throw new Error(`${shop} did not finish in five tries`);
  }));
  const sorted = Object.fromEntries(shops.map((s) => [s, out[s]]));
  writeFileSync(process.env.OUT || join(here, "results.json"), JSON.stringify(sorted, null, 1));
  console.log("check".padEnd(24) + shops.map((s) => s.replace("plain-", "").padEnd(8)).join(""));
  for (const n of Object.keys(checks)) console.log(n.padEnd(24) + shops.map((s) => { const r = out[s][n]; return (r.error ? "ERR" : n === "works" ? (r.bug ? "NO" : "yes") : r.bug ? "BUG" : ".").padEnd(8); }).join(""));
}
