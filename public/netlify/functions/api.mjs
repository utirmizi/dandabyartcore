import { getStore } from "@netlify/blobs";
import { randomBytes, scryptSync, createHmac, timingSafeEqual } from "node:crypto";

const st = () => getStore({ name: "danda", consistency: "strong" });
const get = (k) => st().get(k, { type: "json" });
const put = (k, v) => st().setJSON(k, v);
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json" } });
const E = (m, s = 400, x = {}) => J({ error: m, ...x }, s);
const mins = (t) => { const [h, m] = t.split(":").map(Number); return h * 60 + m; };
const b64 = (s) => Buffer.from(s).toString("base64url");

function now(tz, roll) {
  const o = {};
  new Intl.DateTimeFormat("en-CA", { timeZone: tz, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" })
    .formatToParts(new Date()).forEach((x) => (o[x.type] = x.value));
  let date = `${o.year}-${o.month}-${o.day}`;
  const time = `${o.hour}:${o.minute}:${o.second}`, after = mins(time) < mins(roll);
  if (after) { const d = new Date(date + "T00:00:00Z"); d.setUTCDate(d.getUTCDate() - 1); date = d.toISOString().slice(0, 10); }
  return { date, time, mn: mins(time) + (after ? 1440 : 0) };
}
const hp = (p, salt = randomBytes(8).toString("hex")) => salt + ":" + scryptSync(p, salt, 32).toString("hex");
const cp = (p, h) => {
  if (!h) return false;
  const [s, x] = h.split(":"), y = scryptSync(String(p), s, 32).toString("hex");
  return x.length === y.length && timingSafeEqual(Buffer.from(x), Buffer.from(y));
};
async function secret() {
  let s = await get("secret");
  if (!s) { s = { k: randomBytes(32).toString("hex") }; await put("secret", s); }
  return s.k;
}
async function sign(sub) {
  const p = b64(JSON.stringify({ s: sub, e: Date.now() + 12 * 3600e3 }));
  return p + "." + createHmac("sha256", await secret()).update(p).digest("base64url");
}
async function verify(t) {
  if (!t || !t.includes(".")) return null;
  const [p, g] = t.split("."), x = createHmac("sha256", await secret()).update(p).digest("base64url");
  if (g.length !== x.length || !timingSafeEqual(Buffer.from(g), Buffer.from(x))) return null;
  try { const o = JSON.parse(Buffer.from(p, "base64url").toString()); return o.e > Date.now() ? o.s : null; } catch { return null; }
}
const listKeys = async (prefix) => (await st().list({ prefix })).blobs.map((x) => x.key);
const isDate = (d) => /^\d{4}-\d{2}-\d{2}$/.test(d || "");

export default async (req) => {
  if (req.method !== "POST") return E("POST only", 405);
  let b; try { b = await req.json(); } catch { return E("Bad request"); }
  const a = b.action, cfg = await get("cfg");
  const D = { start: "21:00", lateFrom: "21:31", free: 1, tz: "Asia/Karachi", roll: "15:00", warn: 3, ...(cfg || {}) };
  const pad = (n) => String(n).padStart(2, "0");
  const sm = (t) => { const x = mins(t); return x < mins(D.roll) ? x + 1440 : x; };
  const addM = (t, n) => { const x = (mins(t) + n + 1440) % 1440; return pad(Math.floor(x / 60)) + ":" + pad(x % 60); };
  const eff = (e) => ({ start: e.start || D.start, lateFrom: e.lateFrom || (e.start ? addM(e.start, mins(D.lateFrom) - mins(D.start)) : D.lateFrom) });

  if (a === "init") return J({ setup: !cfg });
  if (a === "setup") {
    if (cfg) return E("Already set up.");
    if (!b.password || b.password.length < 6) return E("Use at least 6 characters.");
    await put("cfg", { ...D, hr: hp(b.password) });
    return J({ token: await sign("HR") });
  }
  if (a === "login") {
    if (b.role === "hr") {
      if (!cp(b.password || "", cfg && cfg.hr)) return E("Wrong HR password.", 401);
      return J({ token: await sign("HR") });
    }
    const emps = (await get("emps")) || {}, id = String(b.id || "").trim().toLowerCase(), e = emps[id];
    if (!e || !cp(b.pin || "", e.pin)) return E("Wrong ID or PIN.", 401);
    return J({ token: await sign(id) });
  }

  const me = await verify(b.token);
  if (!me) return E("Please sign in again.", 401, { auth: true });
  const hr = me === "HR", T = now(D.tz, D.roll), emps = (await get("emps")) || {};
  if (!hr && !emps[me]) return E("Account removed.", 401, { auth: true });
  const publicCfg = { start: D.start, lateFrom: D.lateFrom, free: D.free, tz: D.tz, roll: D.roll, warn: D.warn };

  if (a === "state") {
    const cur = T.date.slice(0, 7), pd = new Date(cur + "-01T00:00:00Z");
    pd.setUTCMonth(pd.getUTCMonth() - 1);
    const months = [...new Set([cur, pd.toISOString().slice(0, 7), /^\d{4}-\d{2}$/.test(b.month) ? b.month : cur])];
    const att = {};
    for (const m of months) {
      const keys = hr ? await listKeys(`att/${m}/`) : [`att/${m}/${me}`];
      const docs = await Promise.all(keys.map(get));
      keys.forEach((k, i) => { const e = k.split("/")[2]; for (const d in docs[i] || {}) att[e + "_" + d] = docs[i][d]; });
    }
    let lk = await listKeys("leaves/");
    if (!hr) lk = lk.filter((k) => k.endsWith("/" + me));
    const leaves = (await Promise.all(lk.map(get))).flatMap((x) => x || []);
    const pub = {};
    for (const id in emps) if (hr || id === me) pub[id] = { name: emps[id].name, joined: emps[id].joined, start: emps[id].start, lateFrom: emps[id].lateFrom, note: emps[id].note };
    return J({ role: hr ? "hr" : "emp", me, cfg: publicCfg, now: T, emps: pub, att, leaves, off: (await get("off")) || {} });
  }

  if (!hr) {
    if (a === "mark") {
      const d = T.date, off = (await get("off")) || {};
      if (off[d] || new Date(d + "T00:00:00Z").getUTCDay() === 0) return E("Today is a day off.");
      const lv = ((await get(`leaves/${d.slice(0, 7)}/${me}`)) || []).find((l) => l.date === d && l.status === "approved");
      if (lv) return E("You are on approved leave today.");
      const k = `att/${d.slice(0, 7)}/${me}`, doc = (await get(k)) || {};
      if (doc[d]) return E("Already marked today.");
      const ef = eff(emps[me]), mn = T.mn, late = mn >= sm(ef.lateFrom);
      doc[d] = { time: T.time, status: late ? "late" : "present", lateBy: late ? mn - sm(ef.start) : 0, name: emps[me].name };
      await put(k, doc);
      return J({ ok: 1 });
    }
    if (a === "reqLeave") {
      if (!isDate(b.date) || b.date < T.date) return E("Pick today or a future date.");
      const k = `leaves/${b.date.slice(0, 7)}/${me}`, doc = (await get(k)) || [];
      if (doc.some((l) => l.date === b.date && l.status !== "rejected")) return E("You already have a request for that date.");
      doc.push({ id: randomBytes(6).toString("hex"), emp: me, name: emps[me].name, date: b.date, reason: String(b.reason || "").slice(0, 200), status: "pending", created: new Date().toISOString() });
      await put(k, doc);
      return J({ ok: 1 });
    }
    if (a === "cancelLeave") {
      if (!isDate(b.date)) return E("Bad date.");
      const k = `leaves/${b.date.slice(0, 7)}/${me}`, doc = (await get(k)) || [];
      await put(k, doc.filter((l) => !(l.id === b.id && l.status === "pending")));
      return J({ ok: 1 });
    }
    if (a === "changePin") {
      if (!cp(b.old || "", emps[me].pin)) return E("Current PIN is wrong.");
      if (String(b.pin || "").length < 4) return E("New PIN needs 4+ characters.");
      emps[me].pin = hp(String(b.pin)); await put("emps", emps);
      return J({ ok: 1 });
    }
    return E("Not allowed.", 403);
  }

  // ---- HR only ----
  if (a === "decide") {
    if (!isDate(b.date) || !emps[b.emp]) return E("Bad request.");
    const k = `leaves/${b.date.slice(0, 7)}/${b.emp}`, doc = (await get(k)) || [], l = doc.find((x) => x.id === b.id);
    if (!l) return E("Request not found.");
    if (b.yes) { l.status = "approved"; l.paid = doc.filter((x) => x.status === "approved" && x.id !== l.id).length < D.free; }
    else { l.status = "rejected"; delete l.paid; }
    await put(k, doc);
    return J({ ok: 1 });
  }
  if (a === "addEmp") {
    const id = String(b.id || "").trim().toLowerCase(), n = String(b.name || "").trim().slice(0, 60), p = String(b.pin || "");
    if (!/^[a-z0-9._-]{2,20}$/.test(id)) return E("ID: 2-20 letters, numbers, . _ -");
    if (!n || p.length < 4) return E("Enter a name and a PIN of 4+ characters.");
    emps[id] = { name: n, pin: hp(p), joined: emps[id] ? emps[id].joined : T.date };
    await put("emps", emps);
    return J({ ok: 1 });
  }
  if (a === "rmEmp") { delete emps[String(b.id)]; await put("emps", emps); return J({ ok: 1 }); }
  if (a === "callOff" || a === "restore") {
    if (!isDate(b.date)) return E("Pick a date.");
    const off = (await get("off")) || {};
    if (a === "callOff") off[b.date] = { reason: String(b.reason || "").slice(0, 80) };
    else delete off[b.date];
    await put("off", off);
    return J({ ok: 1 });
  }
  if (a === "setTiming") {
    const e = emps[b.id];
    if (!e) return E("Employee not found.");
    const ok = (t) => !t || /^\d{2}:\d{2}$/.test(t);
    if (!ok(b.start) || !ok(b.lateFrom)) return E("Enter valid times.");
    if (b.lateFrom && !b.start) return E("Set a start time too.");
    if (b.start && b.lateFrom && sm(b.lateFrom) <= sm(b.start)) return E('"Late from" must be after the start.');
    for (const [k, v] of [["start", b.start], ["lateFrom", b.lateFrom], ["note", String(b.note || "").slice(0, 80)]]) { if (v) e[k] = v; else delete e[k]; }
    await put("emps", emps);
    return J({ ok: 1 });
  }
  if (a === "setAtt" || a === "delAtt") {
    const e = emps[b.emp];
    if (!e || !isDate(b.date)) return E("Pick an employee and a date.");
    const k = `att/${b.date.slice(0, 7)}/${b.emp}`, doc = (await get(k)) || {};
    if (a === "delAtt") delete doc[b.date];
    else {
      if (!/^\d{2}:\d{2}/.test(b.time || "")) return E("Pick the arrival time.");
      const ef = eff(e), x = mins(b.time), mn = x < mins(D.roll) ? x + 1440 : x, late = mn >= sm(ef.lateFrom);
      doc[b.date] = { time: b.time.slice(0, 5) + ":00", status: late ? "late" : "present", lateBy: late ? mn - sm(ef.start) : 0, name: e.name, manual: true };
    }
    await put(k, doc);
    return J({ ok: 1 });
  }
  if (a === "saveSet") {
    const f = Math.max(0, parseInt(b.free) || 0), w = Math.max(1, parseInt(b.warn) || 3), R = /^\d{2}:\d{2}$/;
    if (![b.start, b.lateFrom, b.roll].every((x) => R.test(x || ""))) return E("Enter valid times.");
    const x = mins(b.roll), q = (t) => (mins(t) < x ? mins(t) + 1440 : mins(t));
    if (q(b.lateFrom) <= q(b.start)) return E('"Late from" must be after the shift start.');
    await put("cfg", { ...(cfg || {}), start: b.start, lateFrom: b.lateFrom, free: f, roll: b.roll, warn: w });
    return J({ ok: 1 });
  }
  if (a === "changePass") {
    if (!b.password || b.password.length < 6) return E("Use at least 6 characters.");
    await put("cfg", { ...(cfg || {}), hr: hp(b.password) });
    return J({ ok: 1 });
  }
  return E("Unknown action.", 404);
};

export const config = { path: "/api" };
