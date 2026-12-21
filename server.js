// Máy chủ game chạy TRỰC TIẾP (Northflank / VPS / máy nào có Node): không còn giới hạn lượt gọi, CSDL nằm ngay trong tiến trình.
// - HTTP: chạy nguyên worker.js (cùng đường dẫn /login, /save, /map/sync ...) → game cũ không cần đổi giao thức.
// - WebSocket /live: máy chủ "đánh thức" các máy khác NGAY khi có tin nhắn / lời mời / giao dịch ... → không phải chờ chu kỳ hỏi lại.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { Readable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';
import { monitorEventLoopDelay } from 'node:perf_hooks';
import worker, { pk3DirectHit, pk3Relay, thSimHandle, thSimClose, alphaResetTick, wsOffline, wbTick, wbMine } from './worker.js';   // [BOSS THẾ GIỚI] thêm wbTick, wbMine   // [RESET ALPHA] thêm alphaResetTick
import { makeThBridge } from './tahon_sim_ws.js';
import { openD1 } from './d1.js';
import { openMedia } from './r2.js';

const gzipAsync = promisify(zlib.gzip);   // nén không chặn tiến trình (gzipSync làm đứng mọi người chơi khi nén file lớn)
const HERE = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 8080);
const DATA = process.env.DATA_DIR || path.join(HERE, 'data');
const HOPS = Math.max(1, Number(process.env.TRUST_PROXY_HOPS || 1));
fs.mkdirSync(DATA, { recursive: true });

/* Có file import.db (tạo bởi import-d1.js) → thay vào làm CSDL chính; bản cũ được giữ lại */
{
  const imp = path.join(DATA, 'import.db'), main = path.join(DATA, 'game.db');
  if (fs.existsSync(imp)) {
    const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 12);
    if (fs.existsSync(main)) fs.renameSync(main, main + '.truoc-khi-nhap-' + stamp);
    for (const x of ['-wal', '-shm']) { try { fs.unlinkSync(main + x); } catch (e) {} try { fs.unlinkSync(imp + x); } catch (e) {} }
    fs.renameSync(imp, main);
    console.log('[game] đã nạp dữ liệu cũ từ import.db (game.db trước đó giữ lại với đuôi .truoc-khi-nhap-' + stamp + ')');
  }
}
const { db, drv } = openD1(path.join(DATA, 'game.db'));
drv.exec(fs.readFileSync(path.join(HERE, 'schema.sql'), 'utf8'));
// Tạo sẵn MỌI bảng/cột mà worker dùng (D1 cũ đã có sẵn; CSDL mới thì trống nên phải tạo trước, tránh lỗi "no such table")
function bootstrapFromWorker() {
  const src = fs.readFileSync(path.join(HERE, 'worker.js'), 'utf8');
  const re = /'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\]|\\.)*`/g;
  const T = [], A = [], I = [];
  let m;
  while ((m = re.exec(src))) {
    const lit = m[0], body = lit.slice(1);
    let bucket = null;
    if (/^\s*CREATE TABLE IF NOT EXISTS/i.test(body)) bucket = T;
    else if (/^\s*ALTER TABLE \w+ ADD COLUMN/i.test(body)) bucket = A;
    else if (/^\s*CREATE (UNIQUE )?INDEX IF NOT EXISTS/i.test(body)) bucket = I;
    if (!bucket) continue;
    try { bucket.push(Function('"use strict";return ' + lit)()); } catch (e) { /* có ${...} → bỏ qua, worker tự tạo khi cần */ }
  }
  let ok = 0;
  for (const s of [...T, ...A, ...I]) { try { drv.exec(s); ok++; } catch (e) { /* cột/bảng đã có → bỏ qua */ } }
  console.log(`[game] khởi tạo CSDL: ${T.length} bảng, ${A.length} cột thêm, ${I.length} chỉ mục (${ok} lệnh chạy)`);
}
bootstrapFromWorker();
const media = openMedia(path.join(DATA, 'media'));

const env = { DB: db, MEDIA: media };
/* [RESET ALPHA] sao lưu riêng trước khi reset (tên truoc-reset-*.db, KHÔNG bị xoay vòng xoá như game-*.db) */
env.BACKUP_NOW = () => { const dir = path.join(DATA, 'backup'); fs.mkdirSync(dir, { recursive: true }); const f = path.join(dir, 'truoc-reset-' + new Date().toISOString().replace(/[-:T]/g, '').slice(0, 12) + '.db'); drv.backup(f); return f; };
setInterval(() => { alphaResetTick(env).catch((e) => console.error('[alpha-reset]', e && e.message)); }, 30000).unref();
for (const k of ['ALLOWED_ORIGINS', 'ADMIN_USERS', 'RESEND_KEY', 'RESEND_API_KEY', 'MAIL_FROM', 'TURN_KEY_ID', 'TURN_API_TOKEN', 'TRADE_SERVER_APPLY', 'TIEU_STRICT', 'SV_MODE', 'SV2_MODE', 'HACK_MODE', 'TH_SIM_STRICT', 'DUEL_HM_SEC', 'PK_HM_SEC', 'AC_ENFORCE', 'AC2_ENFORCE', 'AC3_SOFT_ENFORCE']) if (process.env[k] !== undefined) env[k] = process.env[k];
for (const k of Object.keys(process.env)) if (k.startsWith('SV_')) env[k] = process.env[k];   // mọi biến SV_* (SV_NV_TOTAL, SV_NV_KILLK, SV_GOLD_...) đều tới được worker
/* [CHỐNG GIAN LẬN · MẶC ĐỊNH CHẶN THẬT như game lớn] biến môi trường nào đặt tay thì vẫn thắng */
for (const [k, v] of Object.entries({ SV_MODE: 'block', SV2_MODE: 'block', HACK_MODE: 'clamp', AC_ENFORCE: '1', AC2_ENFORCE: '1', AC3_SOFT_ENFORCE: '1', TH_SIM_STRICT: '1', TIEU_STRICT: '1', TRADE_SERVER_APPLY: '1' })) if (env[k] === undefined) env[k] = v;
/* [TÀ HỒN · MÔ PHỎNG] cầu nối tin { k:'th' } trên /live → thSimHandle trong worker.js (xem tahon_sim_ws.js) */
const thBridge = makeThBridge(env, { thSimHandle, thSimClose });
const ctx = { waitUntil: (p) => { Promise.resolve(p).catch(() => {}); }, passThroughOnException() {} };

/* ───── Đánh thức theo thời gian thực: CHỈ báo cho người liên quan ─────
   Không tìm ra người liên quan (lỗi CSDL ...) → báo tất cả như cũ. Máy khách vẫn tự hỏi lại theo chu kỳ nên lỡ 1 tin báo chỉ chậm chứ không mất. */
const WAKE = [
  [/^\/(chat|voice)\/send$|^\/admin\/chatdel$/, 'chat'],
  [/^\/rtc\/(join|signal|leave)$/, 'rtc'],
  [/^\/party\/trac\/(ask|ans|dead|win|claim|chest)$/, 'trac'],   // phải đứng TRƯỚC 'soc', nếu không sẽ bị 'soc' bắt mất
  [/^\/(friend|party)\/(?!trac)/, 'soc'],
  [/^\/duel\/(challenge|accept|decline|cancel|end)$/, 'duel'],
  [/^\/cs\/(start|end)$/, 'cs'],
  [/^\/trade\/(open|accept|decline|commit|msg|ack)$/, 'trade'],
  [/^\/pk3s?\/(cancel|open|bye)$/, 'pk3'],   // /pk3/match xử lý riêng bên dưới: chỉ đánh thức khi THỰC SỰ ghép được trận (tránh các máy đang chờ tự gọi nhau liên tục)
  [/^\/market\/(sell|buy|down|collect)$/, 'market'],
  [/^\/guild\/(invite|iaccept|idecline)$/, 'soc'],   // lời mời vào lãnh địa đi chung đường báo với tổ đội/kết bạn
  [/^\/guild\/(create|join|leave|gift|spend)$/, 'guild'],   // KHÔNG đưa 'sync' vào: mọi máy đều gọi sync định kỳ → sẽ tự đánh thức nhau vô hạn
];
const sockets = new Set();
/* [GIẢM GỌI] người chơi hiện trên bản đồ nhờ đang nối WebSocket: thoát app / rớt mạng → đóng kết nối → sau 8 giây (chờ nối lại) máy chủ xoá vị trí, khỏi cần máy báo 'còn online' mỗi 5 giây */
function dropPos(uid) {
  if (!uid) return;
  setTimeout(() => {
    for (const w of sockets) if (w.uid === uid && w.readyState === 1) return;
    try { Promise.resolve(db.prepare('DELETE FROM tk_pos WHERE user_id=?').bind(uid).run()).catch(() => {}); } catch (e) { /* bảng chưa có → bỏ qua */ }
  }, 8000).unref();
}
/* [OFFLINE = TỰ THOÁT ĐỘI] rớt /live quá 20 giây (cho phép chớp mạng / đổi wifi) → rời đội, đội trưởng nhảy ngẫu nhiên cho người khác; báo ngay cho cả đội */
function dropParty(uid) {
  if (!uid) return;
  setTimeout(async () => {
    for (const w of sockets) if (w.uid === uid && w.readyState === 1) return;
    try { const ids = await wsOffline(env, uid); if (ids && ids.length) wake('soc', new Set(ids)); } catch (e) { console.error('[offline]', e && e.message); }
  }, 20000).unref();
}
/* [ĐANG ONLINE = ĐANG NỐI /live] thay cho việc máy khách gọi /soc/sync mỗi 15 giây chỉ để báo "tôi còn": máy chủ tự làm tươi mốc thấy-lần-cuối cho mọi máy đang nối */
async function touchSeen(uids) {
  const now = Date.now();
  for (let i = 0; i < uids.length; i += 100) {
    const part = uids.slice(i, i + 100);
    try {
      await db.batch(part.map((u) => db.prepare('INSERT INTO tk_seen(user_id,t) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET t=excluded.t').bind(u, now)).concat(part.map((u) => db.prepare('UPDATE tk_gmem SET seen=? WHERE user_id=?').bind(now, u))));
    } catch (e) { /* bảng chưa có (chưa ai dùng đội/bang) → bỏ qua */ }
  }
}
setInterval(() => { const u = [...new Set([...sockets].filter((w) => w.readyState === 1 && w.uid).map((w) => w.uid))]; if (u.length) touchSeen(u); }, 20000).unref();
/* [ĐẨY THAY CHO HỎI ĐỊNH KỲ] tin {k:'rf', w} = "mục w có thay đổi, hãy tải lại": mail (thư mới) · cr (quà/ngọc/thu hồi) · cfg (cấu hình, thông báo chạy, reset) · news (tin giải PK) */
function sendRf(w, to) { const out = JSON.stringify({ k: 'rf', w, t: Date.now() }); for (const ws of sockets) if (ws.readyState === 1 && (!to || to.has(ws.uid))) { try { ws.send(out); } catch (e) {} } }
let rfNewsAt = 0;
async function rfHook(p, body, resp) {
  try {
    const m = /^\/admin\/(mail\/send|credit|revoke|config|announce|reset)$/.exec(p), pk = /^\/pk3\/(end|result)$/.test(p), og = /^\/orchard\/(donate|harvest)$/.test(p);
    if (!m && !pk && !og) return;
    const j = await resp.json().catch(() => null);
    if (!j || !j.ok) return;
    if (og) return sendRf('orch', null);   // vườn táo: có người góp vàng / hái táo → mọi máy tải lại trạng thái vườn
    if (pk) { if (j.done && Date.now() - rfNewsAt > 30000) { rfNewsAt = Date.now(); sendRf('news', null); } return; }
    if (m[1] === 'config' || m[1] === 'announce' || m[1] === 'reset') return sendRf('cfg', null);
    const b = JSON.parse(body.toString('utf8')) || {};
    const isMail = m[1] === 'mail/send';
    if (isMail && b.all === true) return sendRf('mail', null);
    const names = (isMail ? (Array.isArray(b.users) ? b.users : []) : [b.user]).map((s) => String(s || '').trim().toLowerCase()).filter((s) => /^[a-z0-9_]{3,20}$/.test(s));
    const to = new Set();
    for (const n of names) { const r = await db.prepare('SELECT id FROM tk_accounts WHERE username=?').bind(n).first(); if (r) to.add(r.id); }
    if (to.size) sendRf(isMail ? 'mail' : 'cr', to);
  } catch (e) { console.error('[rf]', e && e.message); }
}
const WAKE_GAP = 80;
/* Gộp tin dồn dập theo TỪNG máy: tin đến trong lúc đang chờ được gửi bù ngay sau đó (không bỏ mất). v = 1: chỉ cần làm mới danh sách đang mở (chợ). */
function sendWake(ws, kind, v) {
  const s = ws.wk[kind] || (ws.wk[kind] = { at: 0, timer: null, v: 0 });
  if (s.timer) { if (!v) s.v = 0; return; }
  s.v = v;
  const go = () => { s.timer = null; s.at = Date.now(); if (ws.readyState === 1) { try { ws.send(JSON.stringify(s.v ? { k: kind, t: s.at, v: 1 } : { k: kind, t: s.at })); } catch (e) {} } };
  const wait = WAKE_GAP - (Date.now() - s.at);
  if (wait <= 0) go(); else s.timer = setTimeout(go, wait);
}
/* to = null → tất cả */
function wake(kind, to) { for (const ws of sockets) if (!to || to.has(ws.uid)) sendWake(ws, kind, 0); }

/* ───── [BOSS THẾ GIỚI · MÁY CHỦ TỰ CANH + ĐẨY XUỐNG] như game lớn ─────
   Máy chủ treo 24/24 nên TỰ canh giờ: tới giờ tự sinh boss + tự chọn chỗ (wbTick trong worker.js), rồi ĐẨY { k:'wb', boss, mine } xuống mọi máy đang nối /live.
   Máy khách không còn gọi /wb/state định kỳ; chỉ báo sát thương (/wb/hit) khi đang đánh. Máy vừa nối (lại) được gửi trạng thái ngay.
   · boss đổi (sinh mới / bị hạ / hết giờ) → gửi kèm 'mine' (sát thương người đó đã gây) cho TỪNG máy, để máy tự đi nhận quà
   · chỉ máu boss đổi → gửi chung 1 tin cho tất cả (không kèm mine) */
let wbSig = '', wbStruct = '', wbBusy = false, wbCache = null;
const wbSigOf = (b) => (b ? [b.n, b.dead ? 1 : 0, b.gone ? 1 : 0, Math.floor(b.hp)].join('|') : '-');
const wbStructOf = (b) => (b ? [b.n, b.dead ? 1 : 0, b.gone ? 1 : 0].join('|') : '-');
async function wbPush() {
  if (wbBusy) return;
  wbBusy = true;
  try {
    const snap = await wbTick(env);
    wbCache = snap;
    const b = snap.boss, sig = wbSigOf(b);
    if (sig === wbSig) return;
    const st = wbStructOf(b), structural = st !== wbStruct;
    wbSig = sig; wbStruct = st;
    if (structural && b) {
      const mine = new Map((await wbMine(env, b.n)).map((r) => [r.user_id, r.dmg]));
      for (const ws of sockets) if (ws.readyState === 1) { try { ws.send(JSON.stringify({ k: 'wb', t: snap.now, boss: b, mine: mine.get(ws.uid) || 0 })); } catch (e) {} }
    } else {
      const out = JSON.stringify({ k: 'wb', t: snap.now, boss: b });
      for (const ws of sockets) if (ws.readyState === 1) { try { ws.send(out); } catch (e) {} }
    }
  } catch (e) { console.error('[wb]', e && e.message); } finally { wbBusy = false; }
}
/* máy vừa nối /live → gửi riêng trạng thái boss hiện tại (kèm 'mine' của người đó) */
async function wbSendTo(ws) {
  try {
    const snap = wbCache || (await wbTick(env)), b = snap.boss;
    const m = b ? (await wbMine(env, b.n, ws.uid))[0] : null;
    if (ws.readyState === 1) ws.send(JSON.stringify({ k: 'wb', t: Date.now(), boss: b, mine: m ? m.dmg : 0 }));
  } catch (e) { console.error('[wb→máy mới]', e && e.message); }
}
setInterval(() => { wbPush(); }, 2000).unref();
setTimeout(() => { wbPush(); }, 1500).unref();

const rows = async (sql, ...a) => (await db.prepare(sql).bind(...a).all()).results || [];
const int = (v) => Math.floor(Number(v)) || 0;
async function uidByName(name) {
  if (!name) return 0;
  const u = await db.prepare('SELECT a.id AS id FROM tk_accounts a LEFT JOIN tk_rank r ON r.user_id=a.id WHERE COALESCE(r.name,a.username)=? LIMIT 1').bind(String(name).slice(0, 40)).first();
  return u ? u.id : 0;
}
async function uidByToken(auth) {
  const t = String(auth || '').replace(/^Bearer\s+/i, '');
  if (!t) return 0;
  const r = await db.prepare('SELECT user_id FROM tk_sessions WHERE token_hash=?').bind(crypto.createHash('sha256').update(t).digest('hex')).first();
  return r ? r.user_id : 0;
}
/* Ai liên quan tới lệnh này? Gọi 2 lần (TRƯỚC và SAU khi xử lý) rồi gộp, để người vừa rời / bị mời ra / bị xóa vẫn được báo. */
async function audience(kind, p, me, b) {
  const ids = [me];
  if (kind === 'soc' || kind === 'trac') {
    ids.push(await uidByName(b.to || b.from || b.name));
    for (const r of await rows('SELECT user_id FROM tk_ptm WHERE pid=(SELECT pid FROM tk_ptm WHERE user_id=?)', me)) ids.push(r.user_id);
    if (b.iid) for (const r of await rows('SELECT frm AS user_id FROM tk_pti WHERE id=? UNION SELECT user_id FROM tk_ptm WHERE pid=(SELECT pid FROM tk_pti WHERE id=?)', int(b.iid), int(b.iid))) ids.push(r.user_id);
  } else if (kind === 'duel' || kind === 'cs' || kind === 'trade') {
    ids.push(await uidByName(b.to));
    const id = int(kind === 'trade' ? b.tid : b.did);
    if (id) for (const r of await rows(`SELECT a,b FROM tk_${kind === 'duel' ? 'duel' : kind} WHERE id=?`, id)) ids.push(r.a, r.b);
  } else if (kind === 'rtc') {
    if (p === '/rtc/signal') return new Set([int(b.to)]);
    for (const r of await rows('SELECT user_id FROM tk_rtc_peer WHERE room=(SELECT room FROM tk_rtc_peer WHERE user_id=?)', me)) ids.push(r.user_id);
  } else if (kind === 'guild') {
    for (const r of await rows('SELECT user_id FROM tk_gmem WHERE guild_id=(SELECT guild_id FROM tk_gmem WHERE user_id=?)', me)) ids.push(r.user_id);
  } else if (kind === 'market') {
    if (p === '/market/buy') for (const r of await rows('SELECT seller FROM tk_mk WHERE id=?', int(b.id))) ids.push(r.seller);
  }
  return new Set(ids.filter(Boolean));
}

/* Chat: gửi luôn NỘI DUNG tới đúng người nhận (cùng điều kiện với chatPoll trong worker.js) → máy nhận khỏi phải gọi /chat/poll. */
const NEAR = { range: 700, seenMs: 30000 };   // giữ giống CHAT_NEAR trong worker.js
async function pushChat(id, from) {
  const m = await db.prepare('SELECT id,ch,user_id,to_user,gid,cls,name,lv,gname,text,created,px,py,pmap FROM tk_chat WHERE id=? AND user_id=?').bind(id, from).first();
  if (!m) return;
  let to = null;
  const set = async (sql, ...a) => new Set((await rows(sql, ...a)).map((r) => r.user_id));
  if (m.ch === 'rieng') to = new Set([m.to_user]);
  else if (m.ch === 'doi') to = await set('SELECT user_id FROM tk_ptm WHERE pid=?', m.gid);
  else if (m.ch === 'bang') to = await set('SELECT user_id FROM tk_gmem WHERE guild_id=?', m.gid);
  else if (m.ch === 'phai') to = await set('SELECT user_id FROM tk_rank WHERE cls=?', m.cls);
  else if (m.ch === 'gan') to = await set("SELECT user_id FROM tk_pos WHERE map=? AND seen>?", m.pmap || '', Date.now() - NEAR.seenMs);
  else if (m.ch !== 'tg') return;
  const out = JSON.stringify({ k: 'chat', t: Date.now(), m: { id: m.id, ch: m.ch, n: m.name, lv: m.lv, g: m.ch === 'tg' ? m.gname || '' : '', t: m.text, ts: m.created } });
  for (const ws of sockets) if (ws.readyState === 1 && ws.uid !== from && (!to || to.has(ws.uid))) { try { ws.send(out); } catch (e) {} }
}

/* Trả về hàm cần chạy SAU khi worker xử lý xong (hoặc null nếu lệnh này không cần báo ai) */
async function prepareWake(p, auth, body) {
  const hit = WAKE.find(([re]) => re.test(p));
  if (!hit) return null;
  const kind = hit[1];
  if (p === '/admin/chatdel' || kind === 'pk3') return async () => wake(kind, null);   // pk3: máy khách tự lọc (chỉ máy đang chờ trận mới hỏi lại)
  let me = 0, b = {}, before = null;
  try {
    me = await uidByToken(auth);
    b = JSON.parse(body.toString('utf8')) || {};
    if (me && kind !== 'chat') before = await audience(kind, p, me, b);
  } catch (e) { /* lỗi → báo tất cả ở dưới */ }
  if (!me) return null;
  return async (resp) => {
    const j = await resp.json().catch(() => null);
    try {
      if (kind === 'chat') { if (j && j.ok && j.id) await pushChat(j.id, me); return; }
      const after = await audience(kind, p, me, b);
      const to = new Set([...(before || []), ...after]);
      wake(kind, to);
      if (kind === 'market') for (const ws of sockets) if (!to.has(ws.uid)) sendWake(ws, kind, 1);   // người khác: chỉ làm mới nếu đang mở chợ
    } catch (e) { console.error('[wake]', p, e && e.message); wake(kind, null); }
  };
}

const MV_RATE = Number(process.env.MV_RATE ?? 0), MV_BURST = Number(process.env.MV_BURST ?? 12000);   // MV_RATE=0 → TẮT kiểm tốc độ (bật thì máy chủ kéo vị trí lệch với máy khách, 2 người không gặp nhau được)
const SHARED_MAP = /^(main|mp:act-[a-z0-9]{1,8})$/;   // phải khớp SHARED_MAP trong worker.js
/* ───── [VỊ TRÍ NGƯỜI CHƠI · MÁY CHỦ GIỮ VÀ ĐẨY] như game lớn: máy chủ nhớ trong bộ nhớ ai đang ở map nào.
   · máy khách chỉ gửi tin 'pos' khi mình đổi chỗ / đổi map (kèm cấp, phái, tấn công), không còn hỏi danh sách
   · vừa vào map → nhận 'roster' (cả danh sách người đang có mặt) · ai đổi chỗ → 'pos' · ai rời / rớt mạng → 'gone'
   · máy chủ tự ghi vị trí vào CSDL (tk_pos) mỗi 5-10 giây cho các tính năng khác (chat Gần, mời gần, boss thế giới ...) thay cho máy khách ───── */
/* [CHIA NGƯỜI THEO MAP] trước đây mỗi tin di chuyển phải duyệt TẤT CẢ kết nối của mọi map; giờ mỗi map có sẵn danh sách riêng */
const byMap = new Map();
const AOI_R = Number(process.env.AOI_R || 2400), ROS_MAX = Number(process.env.ROS_MAX || 150);   // [TẦM NHÌN] chỉ báo người trong bán kính AOI_R px, tối đa ROS_MAX người gần nhất
let AVSEQ = 0;   // [PHIÊN BẢN NGOẠI HÌNH] tăng mỗi khi cấp/phái/bang/thú/trang bị của 1 người đổi hoặc người đó vào map → máy nhận chỉ cần tải lại phần ngoại hình khi số này đổi
function mapAdd(ws, mp) { let s = byMap.get(mp); if (!s) byMap.set(mp, (s = new Set())); s.add(ws); }
function mapDel(ws, mp) { const s = byMap.get(mp); if (s) { s.delete(ws); if (!s.size) byMap.delete(mp); } }
function sameMap(from, mp, fn) { const s = byMap.get(mp); if (s) for (const ws of s) if (ws !== from && ws.readyState === 1) fn(ws); }
function nearMap(from, mp, fn) {
  const s = byMap.get(mp); if (!s) return;
  for (const ws of s) if (ws !== from && ws.readyState === 1 && Math.abs(ws.px - from.px) < AOI_R && Math.abs(ws.py - from.py) < AOI_R) fn(ws);
}
/* ảnh chụp danh sách người quanh ws: gần nhất trước, trong tầm nhìn; người máy này đã có đủ ngoại hình (cùng av) chỉ gửi {n,x,y}, còn lại gửi kèm f:1 + ngoại hình đầy đủ */
function rosterFor(ws, full) {
  if (!ws.map || !Number.isFinite(ws.px) || !ws.nick) return null;
  const known = full || !ws.known ? new Map() : ws.known, next = new Map(), cand = [], s = byMap.get(ws.map);
  if (s) for (const o of s) {
    if (o === ws || o.readyState !== 1 || !o.nick || !Number.isFinite(o.px)) continue;
    const dx = o.px - ws.px, dy = o.py - ws.py;
    if (Math.abs(dx) > AOI_R || Math.abs(dy) > AOI_R) continue;
    cand.push([dx * dx + dy * dy, o]);
  }
  cand.sort((p, q) => p[0] - q[0]);
  const list = [];
  for (const [, o] of cand.slice(0, ROS_MAX)) {
    next.set(o.nick, o.av);
    list.push(known.get(o.nick) === o.av ? { n: o.nick, x: o.px, y: o.py } : { n: o.nick, x: o.px, y: o.py, f: 1, lv: o.plv, c: o.pc, g: o.pg || '', rd: o.prd || '', pt: o.ppt || '', pk: o.ppk || '', eq: o.peq || '' });
  }
  ws.known = next;
  return JSON.stringify({ k: 'roster', m: ws.map, list });
}
function leaveMap(ws) {
  if (!ws.map) return;
  const mp = ws.map;
  if (ws.nick) { const out = JSON.stringify({ k: 'gone', n: ws.nick, m: mp }); sameMap(ws, mp, (o) => { try { o.send(out); } catch (e) {} }); }
  mapDel(ws, mp); ws.map = '';
}
function relayPos(from, text) {
  if (text.length > 400 || !from.nick) return;   // [ĐỒNG BỘ NGOẠI HÌNH] tin pos giờ kèm rd/pt/pk/eq nên dài hơn
  let m; try { m = JSON.parse(text); } catch (e) { return; }
  if (m && m.k === 'ros') {   /* [GẶP NHAU CHẬM] máy khách xin lại danh sách người quanh mình (m.full = máy mất dữ liệu ngoại hình, gửi lại đầy đủ) */
    if (!from.map || !Number.isFinite(from.px)) return;
    { const nw = Date.now(); if (nw - (from.rosAt || 0) < 1000) return; from.rosAt = nw; }   // chặn xin danh sách dồn dập
    const o = rosterFor(from, !!m.full); if (o) { try { from.send(o); } catch (e) {} }
    return;
  }
  if (!m || m.k !== 'pos') return;
  const now = Date.now();
  const mp = typeof m.m === 'string' && SHARED_MAP.test(m.m) ? m.m : '';   // map không nằm trong SHARED_MAP = rời map
  if (!mp) { if (from.map) { leaveMap(from); from.dbLeave = 1; } return; }
  if (!Number.isFinite(m.x) || !Number.isFinite(m.y)) return;
  if (now - (from.posAt || 0) < 50 && from.map === mp) return;   /* [GẶP NHAU CHẬM] chỉ nén tin di chuyển cùng map; tin vào map mới không được bỏ */
  from.posAt = now;
  let x = Math.max(0, Math.min(2e5, m.x)), y = Math.max(0, Math.min(2e5, m.y));
  const changed = from.map !== mp;
  if (changed) leaveMap(from);
  /* [KIỂM TỐC ĐỘ DI CHUYỂN · MÁY CHỦ] bình thường 150px/s × (bùa, thú cưỡi, buff, bù góc nhìn ≤2,5) ≈ dưới 1500px/s. Cho thùng chứa MV_RATE px/s (mặc định 2500) + dự trữ MV_BURST (mặc định 12000px, đủ cho lướt / dịch chuyển ngắn).
     Vượt thùng thì máy chủ chỉ cho vị trí "đi" tới mức được phép (người khác thấy trượt tới nơi, không bay tức thì); máy hack bay xa không còn xuất hiện ở chỗ lạ / đánh boss từ xa theo vị trí máy chủ. Vào map mới thì nhận thẳng. */
  if (MV_RATE > 0) {
    if (changed || from.px == null || now - (from.joinAt || 0) < 90000) { from.bk = MV_BURST; }   // [SỬA] 90 giây đầu sau khi nối /live (đăng nhập → tải dữ liệu → vào game, nhân vật nhảy từ vị trí tạm tới vị trí thật) nhận thẳng, không bắt trượt chậm
    else {
      from.bk = Math.min(MV_BURST, (from.bk == null ? MV_BURST : from.bk) + MV_RATE * Math.min(5000, now - (from.mvAt || now)) / 1000);
      const dx = x - from.px, dy = y - from.py, d = Math.hypot(dx, dy);
      if (d > from.bk) {
        const k = from.bk / d; x = Math.round(from.px + dx * k); y = Math.round(from.py + dy * k); from.bk = 0;
        if ((from.mvFlag = (from.mvFlag || 0) + 1) === 1 || from.mvFlag % 200 === 0) console.warn('[move] vượt tốc độ', from.nick, 'lần', from.mvFlag);
      } else from.bk -= d;
    }
    from.mvAt = now;
  }
  from.px = x; from.py = y; from.dirty = 1;
  from.plv = Math.min(9999, Math.max(1, Math.floor(Number(m.lv)) || 1));
  from.pc = String(m.c || '').replace(/[^a-z0-9-]/g, '').slice(0, 12);
  from.pa = Math.max(0, Math.min(1e12, Number(m.a) || 0));
  /* [ĐỒNG BỘ NGOẠI HÌNH] thú đang cưỡi (rd) · loại thú cưng (pt) · da thú cưng (pk) · cấp trang bị đang mặc ao,quan,giay,vuKhi,lenhBai (eq): ép kiểu + kẹp độ dài rồi mới lưu */
  { const idOk = (v) => String(v || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 24);
    from.prd = idOk(m.rd); from.ppt = idOk(m.pt); from.ppk = idOk(m.pk);
    from.peq = String(m.eq || '').replace(/[^0-9,]/g, '').slice(0, 24); }
  from.map = mp;
  if (changed) { mapAdd(from, mp); from.known = null; from.av = ++AVSEQ; }
  else { const sig = from.plv + '|' + from.pc + '|' + from.prd + '|' + from.ppt + '|' + from.ppk + '|' + from.peq + '|' + (from.pg || ''); if (sig !== from.asig) from.av = ++AVSEQ; }
  from.asig = from.plv + '|' + from.pc + '|' + from.prd + '|' + from.ppt + '|' + from.ppk + '|' + from.peq + '|' + (from.pg || '');
  if (changed) {   // vừa vào map: gửi cho riêng máy này danh sách người quanh mình
    const o = rosterFor(from, true); if (o) { try { from.send(o); } catch (e) {} }
    from.dbAt = 0;   // ghi CSDL ngay
  }
  const out = JSON.stringify({ k: 'pos', n: from.nick, x, y, m: mp, lv: from.plv, c: from.pc, g: from.pg || '', rd: from.prd || '', pt: from.ppt || '', pk: from.ppk || '', eq: from.peq || '' });
  nearMap(from, mp, (o) => { try { o.send(out); } catch (e) {} });   // [TẦM NHÌN] chỉ người trong bán kính AOI_R
}
/* [MÁY CHỦ LÀ NGUỒN DUY NHẤT · KIỂU GAME LỚN] cứ 1 giây máy chủ TỰ gửi cho mỗi máy ảnh chụp đầy đủ danh sách người trong map (máy khách thay hẳn danh sách của mình bằng nó).
   Tin 'pos'/'gone' chỉ để mượt giữa 2 ảnh chụp; lỡ tin nào cũng được sửa trong ≤1 giây, không cần máy khách hỏi, không cần đường dự phòng. Chia 2 nhóm xoay vòng (mỗi 0,5 giây 1 nhóm) để không dồn cục. */
function sendRoster(ws) {
  if (ws.readyState !== 1) return;
  const o = rosterFor(ws, false); if (o) { try { ws.send(o); } catch (e) {} }
}
let rosTick = 0, rosSeq = 0;
setInterval(() => { const slot = rosTick++ % 2; for (const ws of sockets) { if (ws.rosSlot === undefined) ws.rosSlot = rosSeq++ % 2; if (ws.rosSlot === slot) sendRoster(ws); } }, 500).unref();
/* ghi vị trí vào CSDL thay cho máy khách (không trả danh sách) + trả cho máy đó "tấn công cao nhất map" */
let posInflight = 0;
async function dbPos(ws) {
  const headers = new Headers({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + ws.tok, 'CF-Connecting-IP': ws.ip });
  const body = ws.dbLeave ? { m: '' } : { m: ws.map, x: ws.px, y: ws.py, lv: ws.plv, c: ws.pc, a: ws.pa, nl: 1 };
  ws.dbLeave = 0;
  const resp = await worker.fetch(new Request('http://localhost/map/sync', { method: 'POST', headers, body: JSON.stringify(body) }), env, ctx);
  const r = await resp.json().catch(() => null);
  if (body.m && r && r.ok && ws.readyState === 1) {
    if (body.m === 'main') { try { ws.send(JSON.stringify({ k: 'top', v: r.top || 0 })); } catch (e) {} }
    try { const g = await db.prepare('SELECT g.name AS n FROM tk_gmem gm JOIN tk_guilds g ON g.id=gm.guild_id WHERE gm.user_id=?').bind(ws.uid).first(); { const ng = g ? String(g.n) : ''; if (ng !== (ws.pg || '')) { ws.pg = ng; ws.av = ++AVSEQ; } } } catch (e) { /* chưa có bảng bang */ }
  }
}
setInterval(() => {
  const now = Date.now();
  for (const ws of sockets) {
    if (ws.readyState !== 1 || posInflight >= 40) continue;
    if (!ws.map && !ws.dbLeave) continue;
    if (now - (ws.dbAt || 0) < (ws.dbLeave || ws.dirty ? 5000 : 10000) && !ws.dbLeave) continue;
    ws.dbAt = now; ws.dirty = 0; posInflight++;
    dbPos(ws).catch(() => {}).finally(() => { posInflight--; });
  }
}, 2500).unref();

/* ───── Chống đánh sập: giới hạn dung lượng gửi lên + số lần đăng nhập/đăng ký theo IP ───── */
const MAX_BODY = Number(process.env.MAX_BODY_MB || 4) * 1024 * 1024;   // lưu game (~0,9MB) và tin thoại (~1,7MB) đều nhỏ hơn nhiều
const AUTH_PER_MIN = Number(process.env.AUTH_PER_MIN ?? 60);          // 0 = tắt. Để rộng vì nhiều người dùng 4G chung 1 IP
const REG_PER_HOUR = Number(process.env.REG_PER_HOUR ?? 20);          // 0 = tắt
const AUTH_PATH = /^\/(register|login|link|forgot|reset)$/;
const hits = new Map();
function limited(key, max, ms) {
  if (!(max > 0)) return false;
  const now = Date.now();
  let h = hits.get(key);
  if (!h || now >= h.until) hits.set(key, (h = { n: 0, until: now + ms }));
  if (++h.n <= max) return false;
  if (h.n === max + 1) console.warn('[limit] chặn tạm', key);
  return true;
}
setInterval(() => { const now = Date.now(); for (const [k, h] of hits) if (now >= h.until) hits.delete(k); }, 60000).unref();
/* Đọc toàn bộ nội dung gửi lên; vượt MAX_BODY → null (phần còn lại bị bỏ, không giữ trong bộ nhớ) */
function readBody(req) {
  return new Promise((resolve, reject) => {
    if (Number(req.headers['content-length'] || 0) > MAX_BODY) { req.resume(); return resolve(null); }
    const parts = []; let n = 0;
    const onData = (c) => { n += c.length; if (n > MAX_BODY) { parts.length = 0; req.off('data', onData); req.resume(); resolve(null); } else parts.push(c); };
    req.on('data', onData); req.on('end', () => resolve(Buffer.concat(parts))); req.on('error', reject);
  });
}
function refuse(res, status, err) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', Connection: 'close' });
  res.end(JSON.stringify({ ok: false, err }));
}

/* ───── [GHÉP TRẬN PK 3 · MÁY CHỦ TỰ GHÉP + ĐẨY KẾT QUẢ] như game lớn ─────
   Máy khách chỉ xếp hàng 1 lần (/pk3/match trả 'wait'). Máy chủ nhớ người đó, cứ 2,5 giây tự gọi lại /pk3/match thay họ (chạy ngay trong tiến trình, không qua mạng),
   khi ghép được / được thắng luôn / bị lỗi → đẩy { k:'pk3r', rd, r } xuống máy đó rồi thôi. Dừng khi: người đó huỷ, rớt /live, hoặc quá 100 giây. */
const pk3Wait = new Map();   // uid -> { headers, body, rd, until, busy }
const PK3_WAIT_MS = 100000;
function hasSocket(uid) { for (const w of sockets) if (w.uid === uid && w.readyState === 1) return true; return false; }
async function pk3Tick() {
  const now = Date.now();
  for (const [uid, w] of [...pk3Wait]) {
    if (now > w.until || !hasSocket(uid)) { pk3Wait.delete(uid); continue; }
    if (w.busy) continue;
    w.busy = true;
    try {
      const resp = await worker.fetch(new Request('http://localhost/pk3/match', { method: 'POST', headers: w.headers, body: w.body }), env, ctx);
      const r = await resp.json().catch(() => null);
      if (pk3Wait.get(uid) !== w) continue;   // trong lúc chờ đã huỷ / đăng ký lại
      if (!r || (r.ok && r.st === 'wait')) continue;
      pk3Wait.delete(uid);
      const out = JSON.stringify({ k: 'pk3r', rd: w.rd, r, t: Date.now() });
      for (const ws of sockets) if (ws.uid === uid && ws.readyState === 1) { try { ws.send(out); } catch (e) {} }
      if (r.ok && r.st === 'match') wake('pk3', null);
    } catch (e) { console.error('[pk3-wait]', e && e.message); }
    finally { w.busy = false; }
  }
}
setInterval(() => { if (pk3Wait.size) pk3Tick().catch(() => {}); }, 2500).unref();

/* ───── HTTP ───── */
function clientIp(req) {
  const x = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (x.length) return x[Math.max(0, x.length - HOPS)];
  return req.socket.remoteAddress || '';
}
const server = http.createServer(async (req, res) => {
  try {
    if (req.url.startsWith('/stats')) {
      if (!STATS_KEY || req.headers['x-stats-key'] !== STATS_KEY && new URL(req.url, 'http://x').searchParams.get('key') !== STATS_KEY) { res.writeHead(404); return res.end(); }
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end(JSON.stringify({ online: new Set([...sockets].map((w) => w.uid)).size, connections: sockets.size, ...snap, ramMB: Math.round(process.memoryUsage().rss / 1048576), uptimeH: +(process.uptime() / 3600).toFixed(1), errors: errCount, lastErrors: lastErrs }, null, 1));
    }
    if (req.url === '/healthz') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('ok'); }
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) if (v !== undefined && !/^(host|connection|content-length|transfer-encoding|cf-connecting-ip)$/i.test(k)) headers.set(k, Array.isArray(v) ? v.join(', ') : v);
    headers.set('CF-Connecting-IP', clientIp(req));
    const hasBody = !['GET', 'HEAD'].includes(req.method);
    if (hasBody && req.headers['content-length']) headers.set('content-length', req.headers['content-length']);
    const url = 'http://' + (req.headers.host || 'localhost') + req.url;
    let body = hasBody && req.method !== 'POST' ? Readable.toWeb(req) : undefined, after = null;   // POST đọc ở readBody bên dưới (không mở luồng 2 lần)
    if (req.method === 'POST') {   // PUT /admin/upload vẫn đi thẳng (worker kiểm quyền admin + 80MB trước khi đọc)
      const p = new URL(url).pathname, ip = headers.get('CF-Connecting-IP');
      if (AUTH_PATH.test(p) && limited('auth ' + ip, AUTH_PER_MIN, 60000)) { req.resume(); return refuse(res, 429, 'Thao tác quá nhanh, hãy đợi 1 phút rồi thử lại'); }
      if (p === '/register' && limited('reg ' + ip, REG_PER_HOUR, 3600000)) { req.resume(); return refuse(res, 429, 'Mạng này tạo quá nhiều tài khoản, hãy thử lại sau'); }
      /* [CHỐNG ĐÁNH SẬP THEO TÀI KHOẢN] mỗi phiên đăng nhập: /save tối đa 120 lần/phút (máy thật ghi trễ ~1 giây), mọi lệnh khác tối đa 900 lần/phút; vượt thì từ chối ngay, không đọc nội dung */
      { const tk = String(req.headers.authorization || '').slice(-64);
        if (tk) {
          if (p === '/save' && limited('save ' + tk, Number(process.env.SAVE_PER_MIN ?? 120), 60000)) { req.resume(); return refuse(res, 429, 'Lưu quá nhanh, hãy đợi giây lát'); }
          if (limited('api ' + tk, Number(process.env.API_PER_MIN ?? 900), 60000)) { req.resume(); return refuse(res, 429, 'Thao tác quá nhanh, hãy đợi giây lát'); }
        } }
      body = await readBody(req);
      if (p === '/admin/online') {   // [NGƯỜI ONLINE · CHỈ ADMIN] đếm số tài khoản đang kết nối /live; kiểm quyền admin qua /admin/whoami của worker
        const wh = new Headers(headers); wh.set('content-length', '2');
        const who = await worker.fetch(new Request('http://' + (req.headers.host || 'localhost') + '/admin/whoami', { method: 'POST', headers: wh, body: '{}', duplex: 'half' }), env, ctx);
        const wj = await who.json().catch(() => null);
        const out = wj && wj.ok && wj.admin ? { ok: true, n: new Set([...sockets].filter((w) => w.readyState === 1).map((w) => w.uid)).size } : { ok: false, err: 'Chỉ tài khoản quản trị mới xem được' };
        const oh = {}; who.headers.forEach((v, k) => { if (!/^(content-length|content-encoding|transfer-encoding)$/i.test(k)) oh[k] = v; }); oh['content-type'] = 'application/json';
        res.writeHead(200, oh); return res.end(JSON.stringify(out));
      }
      if (body === null) return refuse(res, 413, 'Dữ liệu gửi lên quá lớn');
      headers.set('content-length', String(body.length));
      after = await prepareWake(p, req.headers.authorization, body);
    }
    const request = new Request(url, { method: req.method, headers, body, duplex: 'half' });
    const resp = await worker.fetch(request, env, ctx);
    const h = {}; resp.headers.forEach((v, k) => { h[k] = v; });
    if (after && resp.status === 200) { const copy = resp.clone(); setImmediate(() => after(copy).catch((e) => console.error('[wake]', e && e.message))); }
    if (req.method === 'POST' && resp.status === 200 && new URL(url).pathname === '/wb/hit') setImmediate(() => { wbPush(); });   // [BOSS THẾ GIỚI] có người vừa đánh → đẩy máu mới cho mọi máy ngay
    if (req.method === 'POST' && resp.status === 200 && new URL(url).pathname === '/pk3/match') {
      const mh = new Headers(headers); mh.delete('content-length'); const mb = body, auth0 = req.headers.authorization;
      resp.clone().json().then(async (j) => {
        if (!j || !j.ok) return;
        const uid0 = await uidByToken(auth0); if (!uid0) return;
        if (j.st === 'wait') { let rd = 0; try { rd = Number(JSON.parse(mb.toString('utf8')).rd) || 0; } catch (e) {} pk3Wait.set(uid0, { headers: mh, body: mb, rd, until: Date.now() + PK3_WAIT_MS, busy: false }); }
        else { pk3Wait.delete(uid0); if (j.st === 'match') wake('pk3', null); }
      }).catch(() => {});
    }
    if (req.method === 'POST' && resp.status === 200 && new URL(url).pathname === '/pk3/cancel') uidByToken(req.headers.authorization).then((u0) => { if (u0) pk3Wait.delete(u0); }).catch(() => {});
    if (req.method === 'POST' && resp.status === 200 && body) { const rc = resp.clone(), rp = new URL(url).pathname; setImmediate(() => rfHook(rp, body, rc)); }
    if (!resp.body) { res.writeHead(resp.status, h); return res.end(); }
    const ct = String(h['content-type'] || '');
    if (/json|text/.test(ct) && /gzip/.test(String(req.headers['accept-encoding'] || ''))) {
      const buf = Buffer.from(await resp.arrayBuffer());
      if (buf.length > 1024) { const z = await gzipAsync(buf, { level: 4 }); h['content-encoding'] = 'gzip'; h['content-length'] = String(z.length); h['vary'] = 'Accept-Encoding'; res.writeHead(resp.status, h); return res.end(z); }
      h['content-length'] = String(buf.length); res.writeHead(resp.status, h); return res.end(buf);
    }
    res.writeHead(resp.status, h);
    Readable.fromWeb(resp.body).on('error', () => res.destroy()).pipe(res);
  } catch (e) {
    console.error('[http]', req.method, req.url, e && e.stack || e);
    if (!res.headersSent) { res.writeHead(500, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }); res.end(JSON.stringify({ ok: false, err: 'Lỗi server' })); } else res.destroy();
  }
});
server.keepAliveTimeout = 65000; server.headersTimeout = 70000;

/* ───── Gọi thẳng qua WebSocket (không qua HTTP): nhịp trận PK gửi/nhận ngay trên đường đã mở ───── */
const RPC_OK = new Set(['/pk3/sync', '/duel/sync', '/cs/sync']);   // nhịp PK / cừu sát cũng đi thẳng WebSocket
async function runRpc(ws, text) {
  let m; try { m = JSON.parse(text); } catch (e) { return; }
  if (!m || m.k !== 'rpc' || !RPC_OK.has(m.p)) return;
  { const nw = Date.now(); if (nw - (ws.rw || 0) > 1000) { ws.rw = nw; ws.rn = 0; } if (++ws.rn > 24) return; }   // chặn máy gửi dồn dập (nhịp thật ~4–8 lần/giây)
  const send = (o) => { if (ws.readyState === 1) { try { ws.send(JSON.stringify(o)); } catch (e) {} } };
  try {
    const headers = new Headers({ 'Content-Type': 'application/json', Authorization: 'Bearer ' + ws.tok, 'CF-Connecting-IP': ws.ip });
    if (ws.origin) headers.set('Origin', ws.origin);
    if (typeof m.x === 'string' && m.x.length < 200) headers.set('X-Dev', m.x);
    const resp = await worker.fetch(new Request('http://localhost' + m.p, { method: 'POST', headers, body: JSON.stringify(m.b || {}) }), env, ctx);
    const r = await resp.json();
    send({ k: 'rpc', i: m.i, r });
    if (m.p === '/pk3/sync' && r && r.ok && m.b && Array.isArray(m.b.hits)) wakeCc(ws, m.b.hits);
  } catch (e) { console.error('[rpc]', m.p, e && e.message); send({ k: 'rpc', i: m.i, r: { ok: false, err: 'Lỗi server' } }); }
}

/* ───── [BƯỚC 2] Trạng thái trận PK (vị trí · hướng · đang đánh · máu · Ki) chuyển thẳng giữa các máy trong trận, không qua CSDL.
   Máy chủ KHÔNG chuyển tiếp nguyên văn: đọc từng trường, ép kiểu + kẹp giá trị rồi dựng lại tin theo khuôn cố định; tối đa 6 người nhận, cách nhau ≥40ms/tin. ───── */
function relayPs(from, text) {
  if (text.length > 400 || !from.nick) return;
  let m; try { m = JSON.parse(text); } catch (e) { return; }
  if (!m || m.k !== 'ps' || !Array.isArray(m.to)) return;
  const now = Date.now();
  if (now - (from.psAt || 0) < 40) return;
  from.psAt = now;
  const to = new Set();
  for (const n of m.to.slice(0, 6)) if (typeof n === 'string' && n.length <= 60 && n !== from.nick) to.add(n);
  if (!to.size) return;
  const num = (v, lo, hi) => { v = Number(v); return Number.isFinite(v) ? Math.max(lo, Math.min(hi, v)) : lo; };
  const out = JSON.stringify({ k: 'ps', t: now, n: from.nick, x: num(m.x, 0, 1), y: num(m.y, 0, 1), f: m.f ? 1 : 0, a: m.a ? 1 : 0, hp: Math.round(num(m.hp, 0, 1e8)), mx: Math.round(num(m.mx, 1, 1e8)), kf: num(m.kf == null ? 1 : m.kf, 0, 1), su: Math.round(num(m.su, 0, 30000)), sw: Math.round(num(m.sw, 0, 30000)) });
  for (const ws of sockets) if (ws !== from && ws.readyState === 1 && to.has(ws.nick)) { try { ws.send(out); } catch (e) {} }
}
/* Người đánh vừa gây choáng / chậm / kéo lên ai → báo máy người đó đọc /pk3/sync NGAY (không chờ nhịp thưa của bước 2). Bước 3 sẽ chuyển hẳn hiệu ứng này sang đường trực tiếp. */
function wakeCc(from, hits) {
  const to = new Set();
  for (const h of hits.slice(0, 12)) if (h && typeof h.to === 'string' && h.to !== from.nick && (h.st > 0 || h.sl > 0 || (Array.isArray(h.pl) && h.pl.length === 2))) to.add(h.to);
  if (!to.size) return;
  const out = JSON.stringify({ k: 'pkcc', t: Date.now() });
  for (const ws of sockets) if (ws.readyState === 1 && to.has(ws.nick)) { try { ws.send(out); } catch (e) {} }
}

/* ───── [ĐỒNG BỘ ĐÒN ĐÁNH / SKILL] máy khách báo { k:'at', a: hướng đánh 0 trước/1 sau/2 ngang, f: quay mặt, s: số ô skill 1-5 (0 = đánh thường) }.
   Máy chủ ép kiểu, chặn dồn dập (≥120ms/tin) rồi chỉ báo cho người cùng map trong bán kính 1400px: máy họ phát hoạt ảnh vung đòn + hiệu ứng skill của người này. Chỉ là hình ảnh, không ảnh hưởng sát thương. ───── */
function relayAt(from, text) {
  if (text.length > 120 || !from.nick || !from.map || !Number.isFinite(from.px)) return;
  let m; try { m = JSON.parse(text); } catch (e) { return; }
  if (!m || m.k !== 'at') return;
  const now = Date.now();
  if (now - (from.atAt || 0) < 120) return;
  from.atAt = now;
  const a = Number(m.a), s = Math.floor(Number(m.s)) || 0;
  const out = JSON.stringify({ k: 'at', n: from.nick, m: from.map, a: a === 0 || a === 1 ? a : 2, f: m.f ? 1 : 0, s: Math.max(0, Math.min(5, s)) });
  nearMap(from, from.map, (o) => { try { o.send(out); } catch (e) {} });
}

/* ───── [MỤC 6] ĐÒN ĐÁNH PK: MÁY CHỦ TỰ TÍNH ─────
   Người đánh gửi 'hit' (tên mục tiêu + hệ số đòn). Máy chủ tính sát thương bằng chỉ số thật trong CSDL, trừ máu ngay trong CSDL, rồi báo:
   · người bị đánh: {k:'hit', sv: sát thương, dg, ck, hp, mx} → máy đó chỉ việc hiển thị + trừ máu theo sv (sửa máy cũng không tránh được vì máu thật nằm ở máy chủ)
   · người đánh:   {k:'hr', n: tên người bị đánh, d, dg, ck, hp, mx} → hiện số sát thương. Tin 'hr' do máy khách gửi lên bị bỏ (không cho giả kết quả). */
function directOk(from) {   // trọng tài nhẹ: chặn máy gửi dồn dập (sửa client) — người chơi thật không bao giờ chạm mức này
  const nw = Date.now(); if (nw - (from.hw || 0) > 1000) { from.hw = nw; from.hn = 0; }
  return ++from.hn <= 80;
}
function relayHit(from, text) {
  if (text.length > 600 || !from.nick || !from.uid) return;
  let m; try { m = JSON.parse(text); } catch (e) { return; }
  if (!m || m.k !== 'hit' || typeof m.to !== 'string' || !(Number(m.d) > 0) || !directOk(from)) return;
  from.pkc = from.pkc || {};
  pk3DirectHit(env, from.uid, m.to, m.d, from.pkc).then((r) => {
    if (!r) return;
    const put = (ws, o) => { if (ws && ws.readyState === 1) { try { ws.send(JSON.stringify(o)); } catch (e) {} } };
    for (const ws of sockets) if (ws.uid === r.tuid) put(ws, { k: 'hit', n: from.nick, sv: r.dmg, dg: r.dg, ck: r.ck, hp: r.hp, mx: r.mx });
    put(from, { k: 'hr', n: m.to, d: r.dmg, dg: r.dg, ck: r.ck, hp: r.hp, mx: r.mx });
  }).catch((e) => console.error('[hit]', e && e.message));
}

/* ───── Choáng / chậm / kéo (cc) lên đối thủ · hồi máu / giáp ảo (al) lên đồng đội ─────
   [MÁY CHỦ KIỂM] Không còn chuyển nguyên tin giữa 2 máy: pk3Relay (worker.js) kiểm trận đang diễn ra, đúng đội, còn sống, miễn nhiễm, đúng phái + hồi chiêu, kẹp lượng theo chỉ số thật,
   rồi trả về danh sách {người nhận, nội dung đã chuẩn hoá}. Máy nhận vẫn tự kiểm thêm một lớp, nhưng sửa máy gửi hay máy nhận đều không còn đổi được kết quả. */
function relayDirect(from, text) {
  if (text.length > 600 || !from.nick || !from.uid) return;
  let m; try { m = JSON.parse(text); } catch (e) { return; }
  if (!m || !['cc', 'al'].includes(m.k)) return;
  if (!directOk(from)) return;   // trọng tài nhẹ: chặn máy gửi dồn dập (sửa client) — người chơi thật không bao giờ chạm mức này
  from.rl = from.rl || {};
  pk3Relay(env, from.uid, m, from.rl).then((items) => {
    if (!items || !items.length) return;
    for (const it of items) {
      const out = JSON.stringify(Object.assign({}, it.msg, { n: from.nick }));
      for (const ws of sockets) if (ws !== from && ws.readyState === 1 && ws.uid === it.uid) { try { ws.send(out); } catch (e) {} }
    }
  }).catch((e) => console.error('[relay]', e && e.message));
}

/* ───── [KIỂU GAME LỚN] MÁY CHỦ TỰ CANH PHIÊN ─────
   Trước đây mỗi máy gọi /ping 5 giây/lần để biết mình có bị đăng nhập nơi khác không. Giờ máy chủ tự kiểm tra 1 truy vấn / 5 giây cho TẤT CẢ máy đang nối;
   phiên nào không còn (bị đá / hết hạn) thì đẩy { k:'kick' } xuống, máy khách gọi /ping 1 lần để chạy đúng luồng "bị đăng nhập nơi khác" như cũ. */
setInterval(async () => {
  try {
    if (!sockets.size) return;
    const list = [];
    for (const ws of sockets) { if (ws.readyState !== 1 || !ws.tok) continue; if (!ws.th) ws.th = crypto.createHash('sha256').update(String(ws.tok)).digest('hex'); list.push(ws); }
    for (let i = 0; i < list.length; i += 400) {
      const part = list.slice(i, i + 400), hs = [...new Set(part.map((w) => w.th))];
      const ok = new Set((await rows('SELECT token_hash FROM tk_sessions WHERE token_hash IN (' + hs.map(() => '?').join(',') + ')', ...hs)).map((r) => r.token_hash));
      for (const ws of part) if (!ok.has(ws.th) && !ws.kk) { ws.kk = 1; try { ws.send(JSON.stringify({ k: 'kick', t: Date.now() })); } catch (e) {} }
    }
  } catch (e) { /* lần sau thử lại */ }
}, 5000).unref();

/* ───── [BÁO ONLINE] bạn bè / thành viên cùng bang vừa online → đẩy { k:'on', n, f, g } cho họ (máy khách hiện chữ giữa màn hình 5 giây) ─────
   Chỉ báo khi người đó THỰC SỰ vừa online: chưa còn kết nối nào khác và đã offline > 60 giây (chớp mạng / đổi wifi / mở thêm tab không báo); 30 giây đầu sau khi máy chủ khởi động không báo (tránh báo hàng loạt lúc ai cũng nối lại). */
const lastOff = new Map(), BOOT_AT = Date.now();
async function announceOnline(uid, name) {
  try {
    if (!name || Date.now() - BOOT_AT < 30000) return;
    const gap = Date.now() - (lastOff.get(uid) || 0);
    if (gap < 60000) return;
    const fr = new Set((await rows('SELECT b FROM tk_fr WHERE a=? AND st=1', uid)).map((r) => r.b));
    let gm = new Set();
    try { gm = new Set((await rows('SELECT user_id FROM tk_gmem WHERE guild_id=(SELECT guild_id FROM tk_gmem WHERE user_id=?) AND user_id<>?', uid, uid)).map((r) => r.user_id)); } catch (e) { /* chưa có bảng bang */ }
    for (const ws of sockets) {
      if (ws.readyState !== 1 || ws.uid === uid) continue;
      const f = fr.has(ws.uid), g = gm.has(ws.uid);
      if (!f && !g) continue;
      try { ws.send(JSON.stringify({ k: 'on', n: name, f: f ? 1 : 0, g: g ? 1 : 0, t: Date.now() })); } catch (e) {}
    }
  } catch (e) { /* bảng bạn bè chưa có → bỏ qua */ }
}

/* ───── WebSocket /live ───── */
/* ───── [VẬN HÀNH 24/7] phiên bản giao thức · số liệu · thông báo ───── */
const PROTO_MIN = Number(process.env.PROTO_MIN || 0);   // 0 = không ép ai tải lại
env.PROTO_MIN = PROTO_MIN;
const STATS_KEY = String(process.env.STATS_KEY || '');
const lag = monitorEventLoopDelay({ resolution: 20 }); lag.enable();
let errCount = 0, msgCount = 0; const lastErrs = [];
const rawErr = console.error.bind(console);
console.error = (...a) => { errCount++; lastErrs.push(new Date().toISOString() + ' ' + a.map(String).join(' ').slice(0, 200)); if (lastErrs.length > 20) lastErrs.shift(); rawErr(...a); };
let snap = { msgPerSec: 0, lagP99ms: 0 };
setInterval(() => { snap = { msgPerSec: Math.round(msgCount / 60), lagP99ms: Math.round(lag.percentile(99) / 1e6) }; msgCount = 0; lag.reset();
  console.log(`[so-lieu] online=${new Set([...sockets].map((w) => w.uid)).size} msg/s=${snap.msgPerSec} trễ_p99=${snap.lagP99ms}ms RAM=${Math.round(process.memoryUsage().rss / 1048576)}MB lỗi=${errCount}`); }, 60000).unref();
const sysAll = (msg) => { const t = JSON.stringify({ k: 'sys', msg }); for (const w of sockets) { try { w.send(t); } catch (e) {} } };

const wss = new WebSocketServer({ noServer: true, maxPayload: 32768 });
server.on('upgrade', async (req, socket, head) => {
  try {
    const u = new URL(req.url, 'http://x');
    if (u.pathname !== '/live') return socket.destroy();
    { const al = String(process.env.ALLOWED_ORIGINS || '').split(',').map((x) => x.trim()).filter(Boolean), og = String(req.headers.origin || '');
      if (al.length && og && !al.includes(og)) { socket.write('HTTP/1.1 403 Forbidden\r\n\r\n'); return socket.destroy(); } }   // [GIỐNG GAME LỚN] trang lạ chép game không nối được /live (có Origin mà không nằm trong ALLOWED_ORIGINS)
    if (limited('ws ' + clientIp(req), Number(process.env.WS_PER_MIN ?? 120), 60000)) { socket.write('HTTP/1.1 429 Too Many Requests\r\n\r\n'); return socket.destroy(); }   // chống mở kết nối dồn dập từ 1 IP
    const sub = String(req.headers['sec-websocket-protocol'] || '').split(',').map((x) => x.trim()).find((x) => x.startsWith('t.'));
    const tok = sub ? sub.slice(2) : (u.searchParams.get('t') || '');   // máy mới gửi token trong header, máy cũ vẫn dùng ?t=
    const hash = crypto.createHash('sha256').update(tok).digest('hex');
    const row = tok ? (await db.prepare('SELECT user_id,created FROM tk_sessions WHERE token_hash=?').bind(hash).first()) : null;
    if (!row || Date.now() - row.created > 60 * 864e5) { socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n'); return socket.destroy(); }
    let name = '';
    try { const n = await db.prepare('SELECT COALESCE(r.name,a.username) AS n FROM tk_accounts a LEFT JOIN tk_rank r ON r.user_id=a.id WHERE a.id=?').bind(row.user_id).first(); name = n ? String(n.n) : ''; } catch (e) { console.error('[live] không lấy được tên', e.message); }
    wss.handleUpgrade(req, socket, head, (ws) => {
      if (Number(u.searchParams.get('v') || 1) < PROTO_MIN) { ws.on('error', () => {}); ws.send(JSON.stringify({ k: 'old' })); return ws.close(4001, 'old'); }
      { let n = 0, oldest = null; for (const o of sockets) if (o.uid === row.user_id) { n++; if (!oldest) oldest = o; } if (n >= 4 && oldest) { sockets.delete(oldest); try { oldest.terminate(); } catch (e) {} } }   // 1 tài khoản tối đa 4 kết nối (tránh mở hàng nghìn kết nối làm cạn máy chủ)
      const firstConn = !hasSocket(row.user_id);   // [BÁO ONLINE] trước khi thêm kết nối này, người đó chưa nối máy nào
      ws.joinAt = Date.now(); ws.uid = row.user_id; ws.wk = {}; ws.nick = name; ws.alive = true; ws.tok = tok; ws.ip = clientIp(req); ws.origin = String(req.headers.origin || ''); sockets.add(ws);
      ws.on('pong', () => { ws.alive = true; });
      ws.on('message', (m) => {
        const t = String(m); msgCount++;
        if (t === 'ping') { try { ws.send('pong'); } catch (e) {} return; }
        if (t.startsWith('{"k":"rpc"')) { runRpc(ws, t); return; }
        if (t.startsWith('{"k":"hit"')) { relayHit(ws, t); return; }
        if (t.startsWith('{"k":"hr"')) return;   // kết quả đòn do máy chủ báo, không nhận từ máy khách
        if (thBridge.onMessage(ws, t)) return;   // [TÀ HỒN · MÔ PHỎNG] máy khách báo sự kiện (tung skill / đòn trúng) — khoá k nằm cuối nên phải parse JSON
        if (t.startsWith('{"k":"cc"') || t.startsWith('{"k":"al"')) { relayDirect(ws, t); return; }
        if (t.startsWith('{"k":"ps"')) { relayPs(ws, t); return; }
        if (t.startsWith('{"k":"at"')) { relayAt(ws, t); return; }
        relayPos(ws, t);
      });
      ws.on('close', () => { leaveMap(ws); sockets.delete(ws); if (!hasSocket(ws.uid)) lastOff.set(ws.uid, Date.now()); thBridge.onClose(ws); dropPos(ws.uid); dropParty(ws.uid); }); ws.on('error', () => sockets.delete(ws));
      touchSeen([ws.uid]); ws.send(JSON.stringify({ k: 'hi', t: Date.now() }));
      if (firstConn) announceOnline(ws.uid, name);
      wbSendTo(ws);   // [BOSS THẾ GIỚI] gửi ngay trạng thái boss cho máy vừa nối
    });
  } catch (e) { socket.destroy(); }
});
setInterval(() => { for (const ws of sockets) { if (!ws.alive) { sockets.delete(ws); try { ws.terminate(); } catch (e) {} continue; } ws.alive = false; try { ws.ping(); } catch (e) {} } }, 30000).unref();

/* ───── Sao lưu CSDL định kỳ (VACUUM INTO) ───── */
const BK_H = Number(process.env.BACKUP_HOURS || 6), BK_KEEP = Number(process.env.BACKUP_KEEP || 8);
async function offsite(f) {   // chép bản sao lưu sang máy/kho khác
  const url = process.env.BACKUP_PUT_URL; if (!url) return;
  const gz = await gzipAsync(await fs.promises.readFile(f), { level: 1 });
  const h = { 'Content-Type': 'application/gzip' }; if (process.env.BACKUP_PUT_AUTH) h.Authorization = process.env.BACKUP_PUT_AUTH;
  const r = await fetch(url.replace(/\/$/, '') + '/' + path.basename(f) + '.gz', { method: 'PUT', headers: h, body: gz });
  if (!r.ok) throw new Error('chép ra ngoài lỗi HTTP ' + r.status);
}
function backup() {
  try {
    const dir = path.join(DATA, 'backup'); fs.mkdirSync(dir, { recursive: true });
    const d = new Date(), pad = (n) => String(n).padStart(2, '0');
    const f = path.join(dir, `game-${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}-${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}.db`);
    if (!fs.existsSync(f)) Promise.resolve(drv.backup(f)).then(() => offsite(f)).catch((e) => console.error('[backup]', e.message));
    const all = fs.readdirSync(dir).filter((x) => /^game-.*\.db$/.test(x)).sort();
    while (all.length > BK_KEEP) fs.unlinkSync(path.join(dir, all.shift()));
  } catch (e) { console.error('[backup]', e.message); }
}
if (BK_H > 0) setInterval(backup, BK_H * 3600e3).unref();

server.listen(PORT, '0.0.0.0', () => console.log(`[game] chạy cổng ${PORT} · CSDL ${drv.name} · dữ liệu ${DATA}`));
let closing = false;
const bye = () => {
  if (closing) return; closing = true; console.log('[game] đang tắt...'); sysAll('Máy chủ đang cập nhật, sẽ tự nối lại sau ít giây'); server.close();
  setTimeout(() => process.exit(0), 4000).unref();   // chốt chặn: dù ghi sổ mô phỏng bị kẹt vẫn thoát
  // ghi nốt sổ sát thương Tà Hồn của các phiên đang chạy TRƯỚC khi đóng CSDL (không mất tối đa ~1,2 giây dữ liệu)
  Promise.allSettled([...sockets].map((ws) => thBridge.onClose(ws))).then(() => { try { drv.close(); } catch (e) {} setTimeout(() => process.exit(0), 300); });
};
process.on('SIGTERM', bye); process.on('SIGINT', bye);
process.on('uncaughtException', (e) => console.error('[uncaught]', e && e.stack || e));   // một lỗi lẻ không được làm cả game sập
process.on('unhandledRejection', (e) => console.error('[unhandled]', e && e.stack || e));
