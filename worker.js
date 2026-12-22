// Worker game-tk-api: tài khoản bằng TÊN TÀI KHOẢN + mật khẩu, liên kết Gmail (không bắt buộc) để lấy lại mật khẩu.
// Cần: D1 binding tên DB (tạo bảng bằng d1_schema.sql); secret RESEND_KEY; secret MAIL_FROM (địa chỉ gửi đi).
// MỚI (trang quản trị): R2 binding tên MEDIA (chứa video/nhạc/cấu hình) + biến ADMIN_USERS = tên tài khoản quản trị, cách nhau dấu phẩy (vd: vietkim,admin2).
const MAX_SAVE = 900000, SESSION_DAYS = 60, CODE_MIN = 10, RESEND_SEC = 60, MAX_TRIES = 5;

const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET, HEAD, POST, PUT, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type, Authorization, Range, X-Dev', 'Access-Control-Expose-Headers': 'Content-Range, Accept-Ranges, Content-Length' };
const J = (o, st = 200) => new Response(JSON.stringify(o), { status: st, headers: { 'Content-Type': 'application/json', ...cors } });
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const rnd = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
const NAME = /^[a-z0-9_]{3,20}$/;
const EMAIL = /^[a-z0-9._%+\-]{1,64}@[a-z0-9.\-]{1,190}\.[a-z]{2,}$/;
const okPw = (p) => typeof p === 'string' && p.length >= 6 && p.length <= 64;

async function pbkdf2(pw, saltHex) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  const salt = new Uint8Array(saltHex.match(/../g).map((h) => parseInt(h, 16)));
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, key, 256));
}
async function sha(t) { return hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t))); }
function same(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
const code6 = () => String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0');

async function sendMail(env, to, subject, text) {
  const key = env.RESEND_KEY || env.RESEND_API_KEY;   // chấp nhận cả 2 tên secret
  if (!key || !env.MAIL_FROM) return false;
  const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' }, body: JSON.stringify({ from: env.MAIL_FROM, to: [to], subject, text }) });
  return r.ok;
}
let kickReady = null;
function ensureKick(env) { if (!kickReady) kickReady = env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_kicked(token_hash TEXT PRIMARY KEY,t INTEGER NOT NULL)').run().catch((e) => { kickReady = null; throw e; }); return kickReady; }
async function newSession(env, uid) {
  /* [1 TÀI KHOẢN = 1 PHIÊN] có người đăng nhập mới → các phiên đang online của tài khoản này bị ngắt ngay (máy cũ nhận 401 + kicked ở lần gọi/ping kế tiếp, tối đa ~5 giây) */
  try {
    await ensureKick(env);
    const old = (await env.DB.prepare('SELECT token_hash FROM tk_sessions WHERE user_id=?').bind(uid).all()).results || [];
    if (old.length) {
      const now0 = Date.now();
      await env.DB.batch(old.map((o) => env.DB.prepare('INSERT OR REPLACE INTO tk_kicked(token_hash,t) VALUES(?,?)').bind(o.token_hash, now0)).concat([env.DB.prepare('DELETE FROM tk_sessions WHERE user_id=?').bind(uid)]));
    }
    if (Math.random() < 0.05) await env.DB.prepare('DELETE FROM tk_kicked WHERE t<?').bind(Date.now() - 7 * 864e5).run();
  } catch (e) { await env.DB.prepare('DELETE FROM tk_sessions WHERE user_id=?').bind(uid).run(); }
  const token = rnd(32);
  await env.DB.prepare('INSERT INTO tk_sessions(token_hash,user_id,created) VALUES(?,?,?)').bind(await sha(token), uid, Date.now()).run();
  return token;
}
async function userOf(req, env) {
  const t = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '');
  if (!t) return null;
  const r = await env.DB.prepare('SELECT user_id,created FROM tk_sessions WHERE token_hash=?').bind(await sha(t)).first();
  if (!r || Date.now() - r.created > SESSION_DAYS * 864e5) return null;
  return { id: r.user_id, th: await sha(t) };
}

/* ───────── PHẦN MỚI: cấu hình + video/nhạc (R2) + quản trị ───────── */
const MEDIA_KEY = /^(a|v)\/[A-Za-z0-9._-]{1,120}$/;          // file nằm trong thư mục a/ của R2
const MEDIA_PATH = /^\/media\/a\/[A-Za-z0-9._-]{1,120}$/;  // đường dẫn game dùng: /media/a/<tên file>
const EXT = { mp4: 'video/mp4', webm: 'video/webm', mp3: 'audio/mpeg', ogg: 'audio/ogg', m4a: 'audio/mp4', jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp' };
const MAX_UP = 80 * 1024 * 1024;                           // tối đa 80MB mỗi file

async function adminName(req, env) {
  const me = await userOf(req, env);
  if (!me) return null;
  const r = await env.DB.prepare('SELECT username FROM tk_accounts WHERE id=?').bind(me.id).first();
  if (!r) return null;
  const list = String(env.ADMIN_USERS || '').toLowerCase().split(',').map((s) => s.trim()).filter(Boolean);
  return list.includes(r.username) ? r.username : null;
}
/* [QR NẠP] CHỈ SỬA ĐÚNG CHỖ ĐƯỢC YÊU CẦU, KHÔNG XOÁ/VIẾT LẠI/DỌN CODE KHÁC (thêm khoá payQr) */
/* [ẢNH NỀN CHỌN NHÂN VẬT] thêm khoá clsBg: nhận chuỗi đường dẫn, mảng đường dẫn, hoặc object {khoá: đường dẫn}; chỉ giữ đường dẫn media hợp lệ */
function cleanClsBg(v, p) {
  if (Array.isArray(v)) return v.map((x) => p(String(x).trim())).filter(Boolean).slice(0, 12);
  if (v && typeof v === 'object') {
    const o = {};
    for (const k of Object.keys(v).slice(0, 30)) { if (/^[A-Za-z0-9_-]{1,32}$/.test(k)) { const x = p(typeof v[k] === 'string' ? v[k].trim() : ''); if (x) o[k] = x; } }
    return o;
  }
  return p(typeof v === 'string' ? v.trim() : '');
}
function cleanConfig(c) {
  c = c && typeof c === 'object' ? c : {};
  const p = (v) => (typeof v === 'string' && (v === '' || MEDIA_PATH.test(v)) ? v : '');
  return { loginVideo: p(c.loginVideo), loginPoster: p(c.loginPoster), musicLogin: p(c.musicLogin), musicGame: p(c.musicGame), payQr: p(c.payQr), clsBg: cleanClsBg(c.clsBg, p), loadImgs: (Array.isArray(c.loadImgs) ? c.loadImgs : String(c.loadImgs || '').split('|')).map((x) => p(String(x).trim())).filter(Boolean).slice(0, 12).join('|'), notice: String(c.notice || '').slice(0, 500), updated: Date.now() };
}
/* [THÔNG BÁO CHẠY] CHỈ THÊM MỚI, KHÔNG SỬA/XOÁ CODE KHÁC. Thông báo lưu trong config.json khoá "ann": [{id,text,marks:[phút...],t0}]. Mỗi mốc hiện 2 phút trên màn hình game. */
function cleanAnn(v) {
  const now = Date.now();
  return (Array.isArray(v) ? v : []).slice(0, 10).map((x) => {
    x = x && typeof x === 'object' ? x : {};
    const marks = [...new Set((Array.isArray(x.marks) ? x.marks : []).map((m) => Math.floor(Number(m))).filter((m) => m >= 0 && m <= 1440))].sort((a, b) => a - b).slice(0, 12);
    let t0 = Math.floor(Number(x.t0)) || now; if (t0 > now) t0 = now;
    return { id: String(x.id || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 24) || ('a' + now.toString(36)), text: String(x.text || '').trim().slice(0, 200), marks, t0 };
  }).filter((x) => x.text && x.marks.length);
}
/* ===== [RESET ALPHA] CHỈ THÊM MỚI, KHÔNG SỬA/XOÁ CODE KHÁC =====
   Đến giờ hẹn (admin đặt ở trang quản trị): sao lưu CSDL → xoá dữ liệu nhân vật của MỌI tài khoản TRỪ tài khoản trong ADMIN_USERS (giữ tài khoản/mật khẩu/Gmail/phiên đăng nhập).
   Tăng "epoch" trong config.json → máy khách thấy epoch đổi thì tự xoá bản lưu trong điện thoại rồi tải lại (nếu không sẽ tự đẩy nhân vật cũ lên lại). Quét lần 2 sau 90 giây để dọn bản lưu của máy chưa kịp nhận. */
const RESET_KEEP = new Set(['tk_accounts', 'tk_sessions', 'tk_kicked', 'tk_login_fail', 'tk_adminlog', 'tk_flags']);   // bảng KHÔNG bao giờ xoá
async function cfgRead(env) { try { const o = env.MEDIA && await env.MEDIA.get('config.json'); return o ? (JSON.parse(await o.text()) || {}) : {}; } catch (e) { return {}; } }
async function cfgWrite(env, c) { await env.MEDIA.put('config.json', JSON.stringify(c), { httpMetadata: { contentType: 'application/json' } }); }
async function adminPwOk(env, who, pw) {   // [RESET ALPHA] bắt nhập lại mật khẩu tài khoản admin cho thao tác nguy hiểm
  try { const u = await env.DB.prepare('SELECT salt,hash FROM tk_accounts WHERE username=?').bind(who).first(); if (!u) return false; return (await pbkdf2(String(pw || ''), u.salt)) === u.hash; } catch (e) { return false; }
}
async function alphaRestore(env, c) {   // chép lại từ bảng bk_* (chỉ cho những người có trong bản sao; người đăng ký MỚI sau reset giữ nguyên)
  const L = c.reset && c.reset.log, out = { restored: {}, errors: [] };
  for (const t of Object.keys((L && L.bak) || {})) {
    const col = L.bak[t];
    if (!/^tk_[a-z0-9_]+$/.test(t) || !/^[a-z_]+$/.test(col)) continue;
    try {
      await env.DB.prepare('DELETE FROM ' + t + ' WHERE ' + col + ' IN (SELECT DISTINCT ' + col + ' FROM bk_' + t + ')').run();
      const r = await env.DB.prepare('INSERT INTO ' + t + ' SELECT * FROM bk_' + t).run();
      out.restored[t] = (r && r.meta && r.meta.changes) || 0;
    } catch (e) { out.errors.push(t + ': ' + String(e && e.message || e).slice(0, 80)); }
  }
  if (L && L.bakG) { try { await env.DB.prepare('DELETE FROM tk_guilds WHERE id IN (SELECT id FROM bk_tk_guilds)').run(); await env.DB.prepare('INSERT INTO tk_guilds SELECT * FROM bk_tk_guilds').run(); } catch (e) { out.errors.push('tk_guilds: ' + String(e && e.message || e).slice(0, 80)); } }
  return out;
}
async function alphaWipe(env, backup) {   // backup=true (lần quét đầu): chép các dòng sắp xoá sang bảng bk_<tên> để có thể HOÀN TRẢ
  const log = { wiped: {}, skipped: [], errors: [], bak: {} };
  const adm = String(env.ADMIN_USERS || '').toLowerCase().split(',').map((x) => x.trim()).filter(Boolean), ids = [];
  for (const n of adm) { const r = await env.DB.prepare('SELECT id FROM tk_accounts WHERE username=?').bind(n).first(); if (r) ids.push(r.id); }
  const names = ((await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table'").all()).results || []).map((r) => String(r.name)).filter((n) => /^tk_[a-z0-9_]+$/.test(n));
  const nin = ids.length ? ' NOT IN (' + ids.map(() => '?').join(',') + ')' : ' IS NOT NULL';
  for (const t of names) {
    if (RESET_KEEP.has(t)) continue;
    try {
      const cols = ((await env.DB.prepare('PRAGMA table_info(' + t + ')').all()).results || []).map((r) => String(r.name));
      const col = cols.includes('user_id') ? 'user_id' : t === 'tk_mk' ? 'seller' : '';
      if (!col) { log.skipped.push(t); continue; }
      if (backup) { await env.DB.prepare('DROP TABLE IF EXISTS bk_' + t).run(); await env.DB.prepare('CREATE TABLE bk_' + t + ' AS SELECT * FROM ' + t + ' WHERE ' + col + nin).bind(...ids).run(); log.bak[t] = col; }
      const r = await env.DB.prepare('DELETE FROM ' + t + ' WHERE ' + col + nin).bind(...ids).run();
      log.wiped[t] = (r && r.meta && r.meta.changes) || 0;
    } catch (e) { log.errors.push(t + ': ' + String(e && e.message || e).slice(0, 80)); }
  }
  try { if (backup) { await env.DB.prepare('DROP TABLE IF EXISTS bk_tk_guilds').run(); await env.DB.prepare('CREATE TABLE bk_tk_guilds AS SELECT * FROM tk_guilds').run(); log.bakG = 1; } } catch (e) { log.errors.push('bk_tk_guilds: ' + String(e && e.message || e).slice(0, 80)); }
  try { await env.DB.prepare('DELETE FROM tk_guilds WHERE id NOT IN (SELECT guild_id FROM tk_gmem)').run(); } catch (e) { log.errors.push('tk_guilds: ' + String(e && e.message || e).slice(0, 80)); }
  return log;
}
let alphaBusy = false;
export async function alphaResetTick(env) {   // server.js gọi mỗi 30 giây
  if (alphaBusy) return; alphaBusy = true;
  try {
    const c = await cfgRead(env), r = c.reset;
    if (!r || !r.at) return;
    const now = Date.now();
    if (!r.done) {
      if (now < r.at) return;
      let bk = '';
      try { if (typeof env.BACKUP_NOW !== 'function') throw new Error('máy chủ không có chức năng sao lưu'); bk = String(env.BACKUP_NOW() || ''); }
      catch (e) { r.err = 'HUỶ reset vì không sao lưu được: ' + String(e && e.message || e); r.at = 0; c.reset = r; await cfgWrite(env, c); return; }
      r.done = now; r.pass2 = now + 90000; r.backup = bk; c.epoch = String(now); c.reset = r;
      await cfgWrite(env, c);   // ghi TRƯỚC khi xoá để không chạy lặp
      r.log = await alphaWipe(env, true); c.reset = r; await cfgWrite(env, c);
    } else if (r.pass2 && now >= r.pass2) {
      r.pass2 = 0; r.log2 = await alphaWipe(env, false); c.reset = r; await cfgWrite(env, c);
    }
  } catch (e) { console.error('[alpha-reset]', e && e.message); } finally { alphaBusy = false; }
}
async function getConfig(env) {
  let body = '{}';
  if (env.MEDIA) { const o = await env.MEDIA.get('config.json'); if (o) body = await o.text(); }
  try { const c = JSON.parse(body); c.nvTotal = svEnv(env, 'SV_NV_TOTAL', 4e10); body = JSON.stringify(c); } catch (e) { /* config lỗi → giữ nguyên */ }   // game lấy tổng Sức mạnh mở tỉnh từ đây
  return new Response(body, { headers: { 'Content-Type': 'application/json', ...cors, 'Cache-Control': 'public, max-age=60' } });
}
async function getMedia(req, env, key) {
  if (!env.MEDIA || !MEDIA_KEY.test(key)) return new Response('Not found', { status: 404, headers: cors });
  const base = { ...cors, 'Accept-Ranges': 'bytes', 'Cache-Control': 'public, max-age=31536000, immutable' };
  if (req.method === 'HEAD') {
    const h = await env.MEDIA.head(key);
    if (!h) return new Response(null, { status: 404, headers: cors });
    return new Response(null, { headers: { ...base, 'Content-Type': (h.httpMetadata && h.httpMetadata.contentType) || 'application/octet-stream', 'Content-Length': String(h.size) } });
  }
  const rg = req.headers.get('Range');
  const m = rg && /^bytes=(\d*)-(\d*)$/.exec(rg);
  let opt, st = 200, cr;
  if (m && (m[1] || m[2])) {
    const h = await env.MEDIA.head(key);
    if (!h) return new Response('Not found', { status: 404, headers: cors });
    const size = h.size;
    let s, e;
    if (m[1] === '') { s = Math.max(0, size - Number(m[2])); e = size - 1; }
    else { s = Number(m[1]); e = m[2] === '' ? size - 1 : Math.min(Number(m[2]), size - 1); }
    if (s > e || s >= size) return new Response(null, { status: 416, headers: { ...cors, 'Content-Range': 'bytes */' + size } });
    opt = { range: { offset: s, length: e - s + 1 } }; st = 206; cr = 'bytes ' + s + '-' + e + '/' + size;
  }
  const o = await env.MEDIA.get(key, opt);
  if (!o) return new Response('Not found', { status: 404, headers: cors });
  const len = st === 206 ? opt.range.length : o.size;
  const hd = { ...base, 'Content-Type': (o.httpMetadata && o.httpMetadata.contentType) || 'application/octet-stream', 'Content-Length': String(len) };
  if (cr) hd['Content-Range'] = cr;
  return new Response(o.body, { status: st, headers: hd });
}
async function adminUpload(req, env, url) {
  try {
    if (!(await adminName(req, env))) return J({ ok: false, err: 'Không có quyền quản trị' }, 403);
    const nm = String(url.searchParams.get('name') || '');
    const ext = (nm.split('.').pop() || '').toLowerCase();
    if (!EXT[ext]) return J({ ok: false, err: 'Chỉ nhận: ' + Object.keys(EXT).join(', ') });
    const len = Number(req.headers.get('Content-Length') || 0);
    if (!len || len > MAX_UP) return J({ ok: false, err: 'File trống hoặc quá lớn (tối đa 80MB)' }, 413);
    const safe = nm.replace(/\.[^.]*$/, '').replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 60) || 'file';
    const key = 'a/' + Date.now().toString(36) + '-' + safe + '.' + ext;
    await env.MEDIA.put(key, req.body, { httpMetadata: { contentType: EXT[ext] } });
    return J({ ok: true, key, path: '/media/' + key });
  } catch (e) { return J({ ok: false, err: 'Lỗi tải lên' }, 500); }
}
/* ── cộng ngọc/vàng cho người chơi: admin ghi 1 dòng, game của người đó tự nhận trong ~30 giây ── */
let credReady = null;
function ensureCredits(env) {
  if (!credReady) credReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_credits(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,kind TEXT NOT NULL,amount INTEGER NOT NULL,note TEXT,by_admin TEXT,created INTEGER NOT NULL,claimed INTEGER)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_credits_u ON tk_credits(user_id,claimed)').run();
  })().catch((e) => { credReady = null; throw e; });
  return credReady;
}
async function playerCredits(path, b, me, env) {
  await ensureCredits(env);
  await ensureAdminLog(env);
  if (path === '/credits') {
    const r = await env.DB.prepare('SELECT id,kind,amount,note FROM tk_credits WHERE user_id=? AND claimed IS NULL ORDER BY id LIMIT 20').bind(me.id).all();
    const rl = await env.DB.prepare('SELECT t FROM tk_reload WHERE user_id=?').bind(me.id).first();
    return J({ ok: true, items: r.results || [], reload: rl ? 1 : 0 });
  }
  if (b && b.rl) { await env.DB.prepare('DELETE FROM tk_reload WHERE user_id=?').bind(me.id).run(); return J({ ok: true }); }
  const ids = Array.isArray(b.ids) ? b.ids.slice(0, 20).map(Number).filter((n) => Number.isInteger(n) && n > 0) : [];
  const now = Date.now();
  if (ids.length) await env.DB.batch(ids.map((id) => env.DB.prepare('UPDATE tk_credits SET claimed=? WHERE id=? AND user_id=? AND claimed IS NULL').bind(now, id, me.id)));
  return J({ ok: true });
}

/* ═════ THƯ QUÀ (hộp thư game) ═════
   Admin gửi thư (tiêu đề, nội dung, kèm quà) cho 1 người, nhiều người hoặc toàn máy chủ. Người chơi mở hộp thư trong game và bấm Nhận.
   Quà do MÁY CHỦ cộng thẳng vào bản lưu (svEdit) nên không bị chống gian lận cắt; mỗi thư chỉ nhận được 1 lần (khóa bằng cột claimed).
   Loại quà: gold · gem · shop (bùa b_*, g_ufo, tui_1..12) · stone (đá theo bộ phận) · sao (1..10) · box (rương) · mount (thú cưỡi) · mtstone (đá nâng cấp thú cưỡi) · pet (thú cưng) · meat / leg (thịt nhỏ / đùi thú cưng). */
let mailReady = null;
function ensureMail(env) {
  if (!mailReady) mailReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_mail(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,title TEXT NOT NULL,body TEXT,items TEXT,by_admin TEXT,created INTEGER NOT NULL,expire INTEGER,read INTEGER,claimed INTEGER)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_mail_u ON tk_mail(user_id,id)').run();
  })().catch((e) => { mailReady = null; throw e; });
  return mailReady;
}
const MAIL_BUA = ['b_x2', 'b_x3', 'b_x4', 'b_tough', 'b_dmg', 'b_gold', 'b_stun', 'b_revive', 'b_speed', 'b_goldrate'];
const MAIL_SHOP = [...MAIL_BUA, 'g_ufo', 'tui_1', 'tui_2', 'tui_3', 'tui_4', 'tui_5', 'tui_6', 'tui_7', 'tui_8', 'tui_9', 'tui_10', 'tui_11', 'tui_12'];
const MAIL_STONE = ['ao', 'vuKhi', 'nhan', 'quan', 'lenhBai', 'giay', 'ngocBoi', 'gangTay', 'dayChuyen', 'hoPhu'];
const MAIL_BOX = ['chestBox', 'whiteBox', 'wheelBox'];
const MAIL_PET = { quylong: 'Tiểu Quỷ Long', cuuvi: 'Cửu Vĩ Tuyết Hồ', ngaclong: 'Ngạc Long Thủ Hộ', hoadiem: 'Hỏa Diệm Thần Thú', hungmieu: 'Hùng Miêu Âm Dương', kylan: 'Thiên Quang Kỳ Lân', tudiem: 'Tử Diễm Cửu Vĩ Hồ', tulan: 'Tử Lân Kim Giác', lamdiem: 'Lam Diễm Dực Miêu', kimlinh: 'Kim Linh Hỏa Miêu', hacngau: 'Hắc Kim Thần Ngưu', tegiac: 'Kim Giáp Tê Giác', hacsoi: 'Hắc Kim Lang Vương' };
const MAIL_MAX = { gold: 1e9, gem: 1e9, shop: 999, stone: 9999, sao: 9999, box: 999, mount: 1, mtstone: 99999, pet: 10, meat: 9999, leg: 9999 };
// kiểm tra + làm sạch danh sách quà admin gửi lên
function mailCleanItems(arr) {
  if (arr == null || arr === '') return { items: [] };
  if (!Array.isArray(arr) || arr.length > 20) return { err: 'Tối đa 20 món quà trong 1 thư' };
  const out = [];
  for (const x of arr) {
    const t = String(x && x.t || ''), k = String(x && x.k != null ? x.k : ''), n = Math.floor(Number(x && x.n));
    if (!(t in MAIL_MAX)) return { err: 'Loại quà không hợp lệ: ' + t };
    if (!Number.isInteger(n) || n < 1 || n > MAIL_MAX[t]) return { err: 'Số lượng không hợp lệ (' + t + ': 1 đến ' + MAIL_MAX[t] + ')' };
    if (t === 'shop' && !MAIL_SHOP.includes(k)) return { err: 'Vật phẩm không có: ' + k };
    if (t === 'stone' && !MAIL_STONE.includes(k)) return { err: 'Đá không có: ' + k };
    if (t === 'sao' && !/^(10|[1-9])$/.test(k)) return { err: 'Sao phải từ 1 đến 10' };
    if (t === 'box' && !MAIL_BOX.includes(k)) return { err: 'Rương không có: ' + k };
    if (t === 'mount' && !MT_K[k]) return { err: 'Thú cưỡi không có: ' + k };
    if (t === 'pet' && !MAIL_PET[k]) return { err: 'Thú cưng không có: ' + k };
    out.push({ t, k: ['shop', 'stone', 'sao', 'box', 'mount', 'pet'].includes(t) ? k : '', n });
  }
  return { items: out };
}
// cộng quà vào bản lưu bằng máy chủ. Trả về { ok, got:[...], skip:[...] } hoặc { err }
async function mailApply(env, uid, items, title) {
  let grantN, bx, meat, leg, cred, mtL, mtCid, got, skip;
  const r = await svEdit(env, uid, async (S, cid) => {
    grantN = 0; bx = [0, 0, 0]; meat = 0; leg = 0; cred = []; mtL = null; mtCid = cid; got = []; skip = [];   // svEdit có thể chạy lại fn → đặt lại bộ đếm
    for (const it of items) {
      const { t, k, n } = it;
      if (t === 'gold' || t === 'gem') { S[t] = svNum(S[t]) + n; cred.push([t, n]); got.push(it); }
      else if (t === 'shop') { if (!S.shopInv || typeof S.shopInv !== 'object') S.shopInv = {}; S.shopInv[k] = Math.floor(svNum(S.shopInv[k])) + n; got.push(it); }
      else if (t === 'stone') { if (!S.stones || typeof S.stones !== 'object') S.stones = {}; S.stones[k] = Math.floor(svNum(S.stones[k])) + n; grantN += n; got.push(it); }
      else if (t === 'sao') { if (!S.sao || typeof S.sao !== 'object') S.sao = {}; S.sao[k] = Math.floor(svNum(S.sao[k])) + n; grantN += n; got.push(it); }
      else if (t === 'box') { S[k] = Math.floor(svNum(S[k])) + n; bx[MAIL_BOX.indexOf(k)] += n; got.push(it); }
      else if (t === 'mount' || t === 'mtstone') {
        if (!mtL) mtL = await mtLoad(env, uid, cid, S);
        const m = mtL.m;
        if (t === 'mtstone') { m.itm = Math.max(0, Math.floor(svNum(m.itm))) + n; got.push(it); }
        else if (m.own.includes(k)) skip.push(it);   // đã có thú này → không tặng lại
        else { m.own.push(k); m.spd[k] = 15 + rwI(6); S.sm = svNum(S.sm) + MT_STAT[MT_K[k]].sm; got.push(it); }
      }
      else if (t === 'pet' || t === 'meat' || t === 'leg') {
        if (!S.pet || typeof S.pet !== 'object') S.pet = {};
        const p = S.pet;
        if (!Array.isArray(p.list)) p.list = [];
        if (!p.own || typeof p.own !== 'object') p.own = {};
        if (t === 'pet') {
          for (let i = 0; i < n; i++) {
            const u0 = Math.max(1, Math.floor(svNum(p.uid)) || 1);
            p.list.push({ u: u0, b: k, nm: MAIL_PET[k], lv: 1, xp: 0, star: SV_BREEDS[k] || 4, eq: [0, 0, 0, 0], skin: '', halo: '' });
            p.uid = u0 + 1;
            if (!p.bt || !p.list.find((q) => q && q.u === p.bt)) p.bt = u0;
          }
        } else if (t === 'meat') { p.meat = Math.floor(svNum(p.meat)) + n; meat += n; }
        else { p.leg = Math.floor(svNum(p.leg)) + n; leg += n; }
        got.push(it);
      }
    }
    if (mtL) { mtFixRoll(mtL.m); S.mt = mtL.m; }
    return {
      changed: true, ok: true, grant: grantN,
      after: async () => {
        if (mtL) { mtL.t = Date.now(); await mtSave(env, uid, mtCid, mtL); }
        if (bx[0] || bx[1] || bx[2]) await svBalAdd(env, uid, bx[0], bx[1], bx[2]);
        if (meat || leg) await svPetCredit(env, uid, meat, leg);
        for (const [kd, am] of cred) await rwCredit(env, uid, kd, am, 'Thư: ' + String(title).slice(0, 60));   // ghi vào hạn mức vàng/ngọc (đã nhận sẵn, máy khách không cộng lại)
      },
    };
  });
  if (!r || r.err) return { err: (r && r.err) || 'Lỗi máy chủ' };
  return { ok: true, got, skip };
}
async function mailRoute(path, b, me, env) {
  await ensureMail(env);
  const now = Date.now();
  if (path === '/mail/list') {
    const r = await env.DB.prepare('SELECT id,title,body,items,created,expire,read,claimed FROM tk_mail WHERE user_id=? AND (expire IS NULL OR expire>?) ORDER BY id DESC LIMIT 60').bind(me.id, now).all();
    const list = (r.results || []).map((x) => { let it = []; try { it = JSON.parse(x.items || '[]'); } catch (e) { it = []; } return { id: x.id, title: x.title, body: x.body || '', items: it, created: x.created, expire: x.expire || 0, read: x.read ? 1 : 0, claimed: x.claimed ? 1 : 0 }; });
    return J({ ok: true, mails: list, unread: list.filter((x) => !x.read || (x.items.length && !x.claimed)).length });
  }
  const id = Math.floor(Number(b && b.id));
  if (!Number.isInteger(id) || id < 1) return J({ ok: false, err: 'Thư không hợp lệ' });
  const row = await env.DB.prepare('SELECT id,title,items,expire,claimed FROM tk_mail WHERE id=? AND user_id=?').bind(id, me.id).first();
  if (!row) return J({ ok: false, err: 'Không tìm thấy thư' });
  if (path === '/mail/read') { await env.DB.prepare('UPDATE tk_mail SET read=? WHERE id=? AND user_id=? AND read IS NULL').bind(now, id, me.id).run(); return J({ ok: true }); }
  if (path === '/mail/del') {
    let it = []; try { it = JSON.parse(row.items || '[]'); } catch (e) { it = []; }
    if (it.length && !row.claimed) return J({ ok: false, err: 'Hãy nhận quà trước khi xóa thư' });
    await env.DB.prepare('DELETE FROM tk_mail WHERE id=? AND user_id=?').bind(id, me.id).run();
    return J({ ok: true });
  }
  if (path === '/mail/claim') {
    if (row.expire && row.expire <= now) return J({ ok: false, err: 'Thư đã hết hạn' });
    let items = []; try { items = JSON.parse(row.items || '[]'); } catch (e) { items = []; }
    if (!items.length) return J({ ok: false, err: 'Thư này không có quà' });
    const lock = await env.DB.prepare('UPDATE tk_mail SET claimed=?,read=COALESCE(read,?) WHERE id=? AND user_id=? AND claimed IS NULL').bind(now, now, id, me.id).run();   // khóa: mỗi thư nhận đúng 1 lần
    if (!(lock && lock.meta && lock.meta.changes > 0)) return J({ ok: false, err: 'Thư này đã nhận rồi' });
    let res;
    try { res = await mailApply(env, me.id, items, row.title); } catch (e) { res = { err: 'Lỗi máy chủ' }; }
    if (res.err) { await env.DB.prepare('UPDATE tk_mail SET claimed=NULL WHERE id=? AND user_id=?').bind(id, me.id).run(); return J({ ok: false, err: res.err }); }
    try { await ensureAdminLog(env); await env.DB.prepare('INSERT OR REPLACE INTO tk_reload(user_id,t) VALUES(?,?)').bind(me.id, now).run(); } catch (e) { /* bỏ qua */ }
    return J({ ok: true, got: res.got, skip: res.skip, reload: 1 });
  }
  return J({ ok: false, err: 'Không có đường dẫn này' }, 404);
}
// ── phía admin: gửi / xem / thu hồi thư ──
async function adminMail(path, b, who, env) {
  await ensureMail(env);
  if (path === '/admin/mail/send') {
    const title = String(b.title || '').trim().slice(0, 60), body = String(b.body || '').trim().slice(0, 1000);
    if (title.length < 2) return J({ ok: false, err: 'Nhập tiêu đề thư (ít nhất 2 ký tự)' });
    const ci = mailCleanItems(b.items);
    if (ci.err) return J({ ok: false, err: ci.err });
    if (!body && !ci.items.length) return J({ ok: false, err: 'Thư cần có nội dung hoặc quà' });
    const days = Math.floor(Number(b.days)), now = Date.now(), expire = days >= 1 ? now + Math.min(365, days) * 86400000 : null;
    const items = JSON.stringify(ci.items);
    let n = 0, label = '';
    if (b.all === true) {
      const r = await env.DB.prepare('INSERT INTO tk_mail(user_id,title,body,items,by_admin,created,expire) SELECT id,?,?,?,?,?,? FROM tk_accounts').bind(title, body, items, who, now, expire).run();
      n = (r && r.meta && r.meta.changes) || 0; label = '(toàn máy chủ)';
    } else {
      const names = [...new Set((Array.isArray(b.users) ? b.users : []).map((s) => String(s || '').trim().toLowerCase()).filter(Boolean))];
      if (!names.length) return J({ ok: false, err: 'Chưa chọn người nhận' });
      if (names.length > 50) return J({ ok: false, err: 'Tối đa 50 người mỗi lần (muốn gửi tất cả: chọn Toàn máy chủ)' });
      const rows = [];
      for (const nm of names) { const u = await adminUserByName(env, nm); if (!u) return J({ ok: false, err: 'Không có tài khoản: ' + nm }); rows.push(u); }
      await env.DB.batch(rows.map((u) => env.DB.prepare('INSERT INTO tk_mail(user_id,title,body,items,by_admin,created,expire) VALUES(?,?,?,?,?,?,?)').bind(u.id, title, body, items, who, now, expire)));
      n = rows.length; label = names.join(',');
    }
    await adminLog(env, who, null, 'mail', { to: label, n, title, items: ci.items }, '');
    return J({ ok: true, sent: n });
  }
  if (path === '/admin/mail/list') {
    const name = String(b.user || '').trim().toLowerCase();
    const sql = 'SELECT m.id,a.username,m.title,m.items,m.by_admin,m.created,m.expire,m.read,m.claimed FROM tk_mail m JOIN tk_accounts a ON a.id=m.user_id' + (name ? ' WHERE a.username=?' : '') + ' ORDER BY m.id DESC LIMIT 60';
    const st = env.DB.prepare(sql), r = await (name ? st.bind(name) : st).all();
    return J({ ok: true, items: r.results || [] });
  }
  if (path === '/admin/mail/recall') {   // chỉ thu hồi được thư CHƯA nhận quà
    const id = Math.floor(Number(b.id));
    const row = await env.DB.prepare('SELECT m.id,m.user_id,m.title,m.claimed,a.username FROM tk_mail m JOIN tk_accounts a ON a.id=m.user_id WHERE m.id=?').bind(id).first();
    if (!row) return J({ ok: false, err: 'Không có thư này' });
    if (row.claimed) return J({ ok: false, err: 'Người chơi đã nhận thư này (dùng Thu hồi túi đồ nếu cần)' });
    await env.DB.prepare('DELETE FROM tk_mail WHERE id=? AND claimed IS NULL').bind(id).run();
    await adminLog(env, who, { id: row.user_id, username: row.username }, 'mailrecall', { id, title: row.title }, '');
    return J({ ok: true });
  }
  return J({ ok: false, err: 'Không có đường dẫn này' }, 404);
}

/* ── QUẢN TRỊ: xem túi đồ · thu hồi · nhật ký thao tác admin · cờ "tải lại ngay" cho game ── */
let alogReady = null;
function ensureAdminLog(env) {
  if (!alogReady) alogReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_adminlog(id INTEGER PRIMARY KEY AUTOINCREMENT,admin TEXT NOT NULL,user_id INTEGER,username TEXT,act TEXT NOT NULL,detail TEXT,reason TEXT,created INTEGER NOT NULL)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_adminlog_u ON tk_adminlog(user_id,id)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_reload(user_id INTEGER PRIMARY KEY,t INTEGER NOT NULL)').run();
  })().catch((e) => { alogReady = null; throw e; });
  return alogReady;
}
async function adminLog(env, who, u, act, detail, reason) {
  try {
    await ensureAdminLog(env);
    await env.DB.prepare('INSERT INTO tk_adminlog(admin,user_id,username,act,detail,reason,created) VALUES(?,?,?,?,?,?,?)')
      .bind(who, u ? u.id : null, u ? u.username : null, act, JSON.stringify(detail || {}).slice(0, 2000), String(reason || '').slice(0, 200), Date.now()).run();
  } catch (e) { /* không chặn thao tác */ }
}
async function adminUserByName(env, name) {
  name = String(name || '').trim().toLowerCase();
  if (!NAME.test(name)) return null;
  return await env.DB.prepare('SELECT id,username FROM tk_accounts WHERE username=?').bind(name).first();
}
const stripN = (o) => { const r = {}; if (o && typeof o === 'object') for (const k of Object.keys(o)) { const v = Number(o[k]); if (v > 0) r[k] = v; } return r; };
async function adminInv(b, env) {
  const u = await adminUserByName(env, b.user);
  if (!u) return J({ ok: false, err: 'Không có tài khoản này' });
  const sv = await env.DB.prepare('SELECT data,updated FROM tk_saves WHERE user_id=?').bind(u.id).first();
  if (!sv) return J({ ok: false, err: 'Tài khoản này chưa có dữ liệu nhân vật' });
  let o, S;
  try { o = JSON.parse(await unpackSave(sv.data)); S = JSON.parse(o['chibi-rpg'] || 'null'); } catch (e) { return J({ ok: false, err: 'Dữ liệu nhân vật lỗi' }); }
  if (!S || typeof S !== 'object') return J({ ok: false, err: 'Chưa có nhân vật' });
  const pick = (m, c) => (m && typeof m === 'object' ? m[c] : undefined);
  const equip = [];
  for (const c of SV.cats) { const lv = svNum(pick(S.equip, c)); if (lv > 0) equip.push({ cat: c, lv, g: pick(S.equipG, c), q: pick(S.equipQ, c), u: svNum(pick(S.equipU, c)), r: pick(S.equipR, c) }); }
  const bag = (Array.isArray(S.forgeBag) ? S.forgeBag : []).map((x, i) => ({ i, ...(x && typeof x === 'object' ? x : {}) }));
  return J({
    ok: true, user: u.username, cid: svCid(o), updated: sv.updated, svV: svNum(S.svV), level: S.level || S.lv, sm: svNum(S.sm),
    gold: svNum(S.gold), gem: svNum(S.gem), equip, bag,
    boxes: { chestBox: svNum(S.chestBox), whiteBox: svNum(S.whiteBox), wheelBox: svNum(S.wheelBox) },
    stones: stripN(S.stones), sao: stripN(S.sao),
  });
}
async function adminRevoke(b, env, who) {
  const u = await adminUserByName(env, b.user);
  if (!u) return J({ ok: false, err: 'Không có tài khoản này' });
  const reason = String(b.reason || '').trim();
  if (reason.length < 3) return J({ ok: false, err: 'Bắt buộc nhập lý do (ít nhất 3 ký tự)' });
  const what = String(b.what || '');
  const amt = Math.floor(Number(b.amount));
  let detail = null, cidU = '', invNow = 0;
  const r = await svEdit(env, u.id, async (S, cid) => {
    cidU = cid;
    if (what === 'bag') {
      const i = Math.floor(Number(b.idx));
      const bag = Array.isArray(S.forgeBag) ? S.forgeBag : [];
      const it = bag[i], snap = b.snap && typeof b.snap === 'object' ? b.snap : null;
      if (!it || !snap || !trSame(it, snap)) return { err: 'Túi đồ đã thay đổi, hãy bấm tải lại rồi chọn lại món' };
      bag.splice(i, 1); S.forgeBag = bag;
      detail = { what, item: it };
    } else if (what === 'equip') {
      const c = String(b.cat || '');
      if (!SV.cats.includes(c) || !(svNum(S.equip && S.equip[c]) > 0)) return { err: 'Người chơi không đang mặc món này' };
      const old = { cat: c, lv: S.equip[c], g: S.equipG && S.equipG[c], q: S.equipQ && S.equipQ[c], u: S.equipU && S.equipU[c], r: S.equipR && S.equipR[c] };
      S.equip[c] = 0;
      for (const f of ['equipG', 'equipQ', 'equipU', 'equipR']) if (S[f] && typeof S[f] === 'object') delete S[f][c];
      detail = { what, item: old };
    } else if (what === 'box') {
      const k = String(b.key || '');
      if (!['chestBox', 'whiteBox', 'wheelBox'].includes(k)) return { err: 'Loại rương không hợp lệ' };
      if (!(amt >= 1)) return { err: 'Số lượng phải từ 1' };
      const have = Math.floor(svNum(S[k])), take = Math.min(have, amt);
      if (take < 1) return { err: 'Người chơi không có rương này' };
      S[k] = have - take; detail = { what, key: k, removed: take, before: have };
    } else if (what === 'stone' || what === 'sao') {
      const m = what === 'stone' ? S.stones : S.sao, k = String(b.key || '');
      if (!m || typeof m !== 'object' || !(k in m)) return { err: 'Không có vật phẩm này' };
      if (!(amt >= 1)) return { err: 'Số lượng phải từ 1' };
      const have = Math.floor(svNum(m[k])), take = Math.min(have, amt);
      if (take < 1) return { err: 'Người chơi không có vật phẩm này' };
      m[k] = have - take; detail = { what, key: k, removed: take, before: have };
    } else if (what === 'gold' || what === 'gem') {
      if (!(amt >= 1)) return { err: 'Số lượng phải từ 1' };
      const have = Math.floor(svNum(S[what])), take = Math.min(have, amt);
      if (take < 1) return { err: 'Người chơi không còn ' + (what === 'gem' ? 'ngọc' : 'vàng') };
      S[what] = have - take; detail = { what, removed: take, before: have };
    } else return { err: 'Loại thu hồi không hợp lệ' };
    invNow = svInv(S);
    return { changed: true, ok: true };
  });
  if (!r || r.err) return J({ ok: false, err: (r && r.err) || 'Lỗi máy chủ' });
  try {   // hạ mốc đá/sao để không coi phần vừa thu hồi là "đã có" khi kiểm tra tăng bất thường
    await env.DB.prepare('UPDATE tk_sv SET stn=? WHERE user_id=? AND cid=?').bind(invNow, u.id, cidU).run();
    await ensureAdminLog(env);
    await env.DB.prepare('INSERT OR REPLACE INTO tk_reload(user_id,t) VALUES(?,?)').bind(u.id, Date.now()).run();
  } catch (e) { /* bỏ qua */ }
  await adminLog(env, who, u, 'revoke', detail, reason);
  return J({ ok: true, detail });
}
async function adminLogList(b, env) {
  await ensureAdminLog(env);
  const name = String(b.user || '').trim().toLowerCase();
  const sql = 'SELECT id,admin,username,act,detail,reason,created FROM tk_adminlog' + (name ? ' WHERE username=?' : '') + ' ORDER BY id DESC LIMIT 60';
  const st = env.DB.prepare(sql);
  const r = await (name ? st.bind(name) : st).all();
  return J({ ok: true, items: r.results || [] });
}
async function adminJson(path, b, req, env) {
  const who = await adminName(req, env);
  if (!who) return J({ ok: false, err: 'Không có quyền quản trị' }, 403);
  if (path === '/admin/whoami') return J({ ok: true, admin: true, user: who });
  if (path === '/admin/list') {
    const l = await env.MEDIA.list({ prefix: 'a/', limit: 500 });
    return J({ ok: true, files: l.objects.map((o) => ({ key: o.key, path: '/media/' + o.key, size: o.size, uploaded: o.uploaded })) });
  }
  if (path === '/admin/delete') {
    const key = String(b.key || '');
    if (!MEDIA_KEY.test(key)) return J({ ok: false, err: 'Tên file sai' });
    await env.MEDIA.delete(key);
    return J({ ok: true });
  }
  if (path === '/admin/find') {
    const q = String(b.q || '').trim().toLowerCase();
    if (!/^[a-z0-9_]{1,20}$/.test(q)) return J({ ok: false, err: 'Nhập 1-20 ký tự tên tài khoản (chữ thường, số, _)' });
    const r = await env.DB.prepare('SELECT a.id,a.username,a.created,a.email,(SELECT MAX(created) FROM tk_sessions s WHERE s.user_id=a.id) AS last_login FROM tk_accounts a WHERE a.username LIKE ? ORDER BY a.username LIMIT 20').bind(q + '%').all();
    return J({ ok: true, users: r.results || [] });
  }
  if (path === '/admin/pk3flags') {          // danh sách tài khoản bị cảnh cáo / khóa PK vì chỉ số bất thường
    await ensurePk3(env);
    const r = await env.DB.prepare('SELECT a.username AS user,p.sk,p.skd,p.ban,p.mx,p.at,p.cr,p.ar,p.ev,p.ab,p.pr,p.bk,p.bb FROM tk_pk3p p JOIN tk_accounts a ON a.id=p.user_id WHERE p.sk>0 OR p.ban>? ORDER BY p.ban DESC,p.sk DESC LIMIT 100').bind(Date.now()).all();
    return J({ ok: true, list: r.results || [] });
  }
  if (path === '/admin/flags') {              // [CHỐNG HACK] cảnh báo gian lận gần đây: tổng hợp theo người + chi tiết (tk_flags: vàng/ngọc/sức mạnh · tk_ach: tiến độ tăng bất thường). {days?} mặc định 7 ngày
    await ensureFlags(env);
    const since = Date.now() - Math.max(1, Math.min(90, Number(b.days) || 7)) * 86400000, DB = env.DB;
    const sum = await DB.prepare('SELECT a.username AS user,f.kind AS kind,COUNT(*) AS n,MAX(f.created) AS t,MAX(f.after) AS mx,MAX(f.allowed) AS al FROM tk_flags f JOIN tk_accounts a ON a.id=f.user_id WHERE f.created>? GROUP BY f.user_id,f.kind ORDER BY n DESC,t DESC LIMIT 100').bind(since).all();
    const rec = await DB.prepare('SELECT a.username AS user,f.kind AS kind,f.before AS before,f.after AS after,f.allowed AS allowed,f.created AS t FROM tk_flags f JOIN tk_accounts a ON a.id=f.user_id WHERE f.created>? ORDER BY f.id DESC LIMIT 60').bind(since).all();
    let ach = [];
    try { ach = (await DB.prepare('SELECT a.username AS user,x.k AS k,x.what AS what,x.old AS old,x.nw AS nw,x.lim AS lim,x.t AS t FROM tk_ach x JOIN tk_accounts a ON a.id=x.user_id WHERE x.t>? ORDER BY x.t DESC LIMIT 60').bind(since).all()).results || []; } catch (e) { /* bảng tk_ach chưa có */ }
    return J({ ok: true, sum: sum.results || [], rec: rec.results || [], ach });
  }
  if (path === '/admin/pk3reset') {           // {user, act:'unban'|'ban', hours?}  · unban = xóa cảnh cáo + mở khóa · ban = khóa PK thủ công
    await ensurePk3(env);
    const name = String(b.user || '').trim().toLowerCase();
    const u = await env.DB.prepare('SELECT id FROM tk_accounts WHERE username=?').bind(name).first();
    if (!u) return J({ ok: false, err: 'Không có tài khoản này' });
    if (b.act === 'ban') await env.DB.prepare('INSERT INTO tk_pk3p(user_id,mx,at,cr,ar,ev,cs,ab,t,ban) VALUES(?,1,1,0,0,0,0,0,0,?) ON CONFLICT(user_id) DO UPDATE SET ban=excluded.ban').bind(u.id, Date.now() + Math.max(1, Math.min(24 * 365, Number(b.hours) || 24)) * 3600000).run();
    else await env.DB.prepare('UPDATE tk_pk3p SET sk=0,ban=0 WHERE user_id=?').bind(u.id).run();
    return J({ ok: true });
  }
  if (path === '/admin/resetpass') {   // {user, pass} · admin đặt lại mật khẩu cho người chơi
    const name = String(b.user || '').trim().toLowerCase();
    const pw = String(b.pass || '');
    if (!NAME.test(name)) return J({ ok: false, err: 'Tên người chơi sai' });
    if (!okPw(pw) || !/^[a-z0-9]+$/.test(pw)) return J({ ok: false, err: 'Mật khẩu 6-64 ký tự: chỉ chữ thường a-z và số' });
    const u = await env.DB.prepare('SELECT id FROM tk_accounts WHERE username=?').bind(name).first();
    if (!u) return J({ ok: false, err: 'Không có tài khoản này' });
    const salt = rnd(16), hash = await pbkdf2(pw, salt);
    await env.DB.prepare('UPDATE tk_accounts SET salt=?,hash=? WHERE id=?').bind(salt, hash, u.id).run();
    await env.DB.prepare('DELETE FROM tk_sessions WHERE user_id=?').bind(u.id).run();   // đăng xuất mọi máy
    await adminLog(env, who, { id: u.id, username: name }, 'resetpass', {}, '');
    return J({ ok: true });
  }
  if (path === '/admin/credit') {
    await ensureCredits(env);
    const name = String(b.user || '').trim().toLowerCase();
    const kind = b.kind === 'gem' || b.kind === 'gold' ? b.kind : '';
    const amount = Number(b.amount);
    if (!NAME.test(name)) return J({ ok: false, err: 'Tên người chơi sai' });
    if (!kind) return J({ ok: false, err: 'Loại phải là ngọc hoặc vàng' });
    if (!Number.isInteger(amount) || amount < 1 || amount > 1000000000) return J({ ok: false, err: 'Số lượng phải là số nguyên từ 1 đến 1.000.000.000' });
    const u = await env.DB.prepare('SELECT id FROM tk_accounts WHERE username=?').bind(name).first();
    if (!u) return J({ ok: false, err: 'Không có tài khoản này' });
    await env.DB.prepare('INSERT INTO tk_credits(user_id,kind,amount,note,by_admin,created) VALUES(?,?,?,?,?,?)').bind(u.id, kind, amount, String(b.note || '').slice(0, 100), who, Date.now()).run();
    await adminLog(env, who, { id: u.id, username: name }, 'credit', { kind, amount }, b.note);
    return J({ ok: true });
  }
  if (path === '/admin/credits') {
    await ensureCredits(env);
    const name = String(b.user || '').trim().toLowerCase();
    const sql = 'SELECT c.id,a.username,c.kind,c.amount,c.note,c.by_admin,c.created,c.claimed FROM tk_credits c JOIN tk_accounts a ON a.id=c.user_id' + (name ? ' WHERE a.username=?' : '') + ' ORDER BY c.id DESC LIMIT 50';
    const st = env.DB.prepare(sql);
    const r = await (name ? st.bind(name) : st).all();
    return J({ ok: true, items: r.results || [] });
  }
  if (path.startsWith('/admin/mail/')) return adminMail(path, b, who, env);
  if (path === '/admin/config') {
    const c = cleanConfig(b.config);
    try { const o0 = await env.MEDIA.get('config.json'); if (o0) { const old = JSON.parse(await o0.text()); if (old && Array.isArray(old.ann)) c.ann = old.ann; if (old && old.reset) c.reset = old.reset; if (old && old.epoch) c.epoch = old.epoch; } } catch (e) { /* giữ nguyên thông báo đang chạy khi lưu cấu hình khác */ }
    await env.MEDIA.put('config.json', JSON.stringify(c), { httpMetadata: { contentType: 'application/json' } });
    return J({ ok: true, config: c });
  }
  if (path === '/admin/announce') {   // [THÔNG BÁO CHẠY] ghi danh sách thông báo (không đụng các khoá cấu hình khác)
    let old = {};
    try { const o = await env.MEDIA.get('config.json'); if (o) old = JSON.parse(await o.text()) || {}; } catch (e) { old = {}; }
    old.ann = cleanAnn(b.ann); old.updated = Date.now();
    await env.MEDIA.put('config.json', JSON.stringify(old), { httpMetadata: { contentType: 'application/json' } });
    return J({ ok: true, ann: old.ann });
  }
  if (path === '/admin/reset') {   // [RESET ALPHA] act: status | set (at) | cancel
    const c = await cfgRead(env), act = String(b.act || 'status');
    if (act === 'set' || act === 'restore') { if (!(await adminPwOk(env, who, b.pw))) return J({ ok: false, err: 'Sai mật khẩu tài khoản quản trị' }); }
    if (act === 'restore') {   // HOÀN TRẢ nhân vật từ bản sao tạo lúc reset (1 lần)
      const r0 = c.reset;
      if (!r0 || !r0.done || !r0.log || !r0.log.bak) return J({ ok: false, err: 'Chưa có lần reset nào để hoàn trả' });
      if (r0.restored) return J({ ok: false, err: 'Đã hoàn trả rồi' });
      r0.restored = Date.now(); r0.restoreLog = await alphaRestore(env, c); r0.pass2 = 0;   // pass2 = 0: không quét lại sau khi hoàn trả
      c.epoch = String(Date.now()); c.reset = r0; await cfgWrite(env, c);   // epoch mới → máy khách xoá bản lưu cũ trong máy và tải nhân vật đã hoàn trả
    } else if (act === 'set') {
      const at = Math.floor(Number(b.at)) || 0;
      if (at < Date.now() + 60000 || at > Date.now() + 90 * 864e5) return J({ ok: false, err: 'Giờ reset phải từ 1 phút tới 90 ngày nữa' });
      c.reset = { at, by: who, set: Date.now(), done: 0 }; await cfgWrite(env, c);
    } else if (act === 'cancel') {
      if (c.reset && c.reset.done) return J({ ok: false, err: 'Đã reset rồi, không hủy được' });
      c.reset = null; await cfgWrite(env, c);
    }
    return J({ ok: true, reset: c.reset || null, epoch: c.epoch || '' });
  }
  if (path === '/admin/chatdel') {   // xoá 1 tin chat theo id
    await ensureChat(env);
    await env.DB.prepare('DELETE FROM tk_chat WHERE id=?').bind(Math.floor(Number(b.id) || 0)).run();
    return J({ ok: true });
  }
  if (path === '/admin/inv') return adminInv(b, env);
  if (path === '/admin/revoke') return adminRevoke(b, env, who);
  if (path === '/admin/log') return adminLogList(b, env);
  return J({ ok: false, err: 'Không có đường dẫn này' }, 404);
}

/* ── KHÓA PHÁI 9 (xanh lá): chỉ tài khoản admin (ADMIN_USERS) thấy và chọn được. Khớp game: /class/status và /class/claim ── */
const ADMIN_ONLY = ['phai-9'];
async function classRoutes(path, b, me, env, req) {
  const isAdmin = !!(await adminName(req, env));
  if (path === '/class/status') {
    const locked = {};
    ADMIN_ONLY.forEach((k) => { locked[k] = { taken: true, mine: isAdmin }; });
    return J({ ok: true, locked });
  }
  const cls = String(b.cls || '');
  if (ADMIN_ONLY.includes(cls) && !isAdmin) return J({ ok: false, taken: true });
  return J({ ok: true, mine: true });
}

/* ═════ CHẶN HACK NGỌC/VÀNG (chan_hack) ═════ */
// Mức tăng tối đa hợp lệ giữa 2 lần lưu. CHỈNH theo kinh tế game của bạn.
const ECO = { goldPerSec: 3000, goldBurst: 300000, gemPerSec: 2, gemBurst: 500, maxElapsedSec: 7 * 86400,
  relBurst: 0.5,   // cú nhảy một lần cho phép thêm tới 50% số đang có
  hardX: 10,
  relRefillMs: 3600e3 };   // [VÁ] mức tăng theo % chỉ là NGÂN SÁCH dùng chung: dùng hết thì chỉ hồi dần đầy lại trong relRefillMs (1 giờ), không còn "mỗi lần lưu lại được +50%"     // tăng vượt MỨC CHO PHÉP hơn hardX lần = gian lận rõ ràng → luôn ép về mức cho phép (kể cả khi HACK_MODE=log); mức vượt nhẹ hơn chỉ ghi cờ

async function unpackSave(z) {
  if (typeof z !== 'string') return null;
  try {
    if (z.startsWith('gz:')) {
      const bin = atob(z.slice(3)), u = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
      return await new Response(new Blob([u]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
    }
    if (z.startsWith('js:')) return z.slice(3);
  } catch (e) {}
  return null;
}
async function packSave(t) {
  const buf = new Uint8Array(await new Response(new Blob([t]).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer());
  let bin = '';
  for (let i = 0; i < buf.length; i += 32768) bin += String.fromCharCode.apply(null, buf.subarray(i, i + 32768));
  return 'gz:' + btoa(bin);
}
// Lấy {gem, gold} từ gói save (khoá 'chibi-rpg' = JSON.stringify(S) của game)
function walletOf(outer) {
  try {
    const s = JSON.parse(JSON.parse(outer)['chibi-rpg'] || 'null');
    if (!s || typeof s !== 'object') return null;
    return { gem: Math.max(0, Math.floor(Number(s.gem) || 0)), gold: Math.max(0, Math.floor(Number(s.gold) || 0)) };
  } catch (e) { return null; }
}
let rbReady = null;
function ensureRb(env) { if (!rbReady) rbReady = env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_rb(user_id INTEGER PRIMARY KEY,g REAL NOT NULL DEFAULT 0,m REAL NOT NULL DEFAULT 0,t INTEGER NOT NULL DEFAULT 0)').run().catch((e) => { rbReady = null; throw e; }); return rbReady; }
let flagReady = null;
function ensureFlags(env) {
  if (!flagReady) flagReady = env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_flags(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,kind TEXT,before INTEGER,after INTEGER,allowed INTEGER,created INTEGER NOT NULL)').run().catch((e) => { flagReady = null; throw e; });
  return flagReady;
}
// Trả về chuỗi save đã kiểm tra (có thể đã ép số), hoặc chuỗi gốc nếu hợp lệ
async function checkSave(env, uid, packed) {
  if (AC_OFF) return packed;                                 // không kiểm vàng/ngọc nữa
  const mode = String(env.HACK_MODE || 'clamp');   // [v35] mặc định chỉ ghi log (tk_flags), không âm thầm trừ vàng/ngọc của người chơi; muốn ép về mức cho phép thì đặt HACK_MODE=clamp
  const nowT = await unpackSave(packed), now = nowT && walletOf(nowT);
  if (!now) return packed;                                   // không đọc được → bỏ qua kiểm tra
  const prevRow = await env.DB.prepare('SELECT data,updated FROM tk_saves WHERE user_id=?').bind(uid).first();
  if (!prevRow) return packed;                               // lần lưu đầu: chưa có mốc so sánh
  const prevT = await unpackSave(prevRow.data), prev = prevT && walletOf(prevT);
  if (!prev) return packed;
  await ensureCredits(env);
  const sec = Math.min(ECO.maxElapsedSec, Math.max(0, (Date.now() - prevRow.updated) / 1000));
  const gift = async (kind) => {
    const r = await env.DB.prepare('SELECT COALESCE(SUM(amount),0) AS s FROM tk_credits WHERE user_id=? AND kind=? AND (claimed IS NULL OR claimed>?)').bind(uid, kind, prevRow.updated).first();
    return Number(r && r.s) || 0;
  };
  // [VÁ] ngân sách tăng theo % (relBurst) dùng chung giữa các lần lưu: trước đây mỗi lần lưu đều được +50% số đang có nên lưu liên tục sẽ tăng theo cấp số nhân
  await ensureRb(env);
  const nowMs = Date.now();
  const rb = await env.DB.prepare('SELECT g,m,t FROM tk_rb WHERE user_id=?').bind(uid).first();
  const refill = (rem, full) => { if (!rb) return full; const f = Math.min(1, Math.max(0, (nowMs - rb.t) / ECO.relRefillMs)); return Math.min(full, rem + full * f); };
  const gGem = await gift('gem'), gGold = await gift('gold');
  const relRem = {
    gem: refill(rb ? rb.m : 0, Math.floor(prev.gem * ECO.relBurst)),
    gold: refill(rb ? rb.g : 0, Math.floor(prev.gold * ECO.relBurst)),
  };
  const cap = {
    // mức cho phép TĂNG: quà máy chủ + mức cố định (hoặc phần ngân sách % còn lại, lấy cái lớn hơn) + mức theo thời gian
    gem: prev.gem + gGem + Math.max(ECO.gemBurst, Math.floor(relRem.gem)) + Math.floor(sec * ECO.gemPerSec),
    gold: prev.gold + gGold + Math.max(ECO.goldBurst, Math.floor(relRem.gold)) + Math.floor(sec * ECO.goldPerSec),
  };
  try {   // trừ ngân sách theo phần tăng vượt mức theo-thời-gian và vượt mức cố định
    const used = (k, g, perSec, abs) => Math.min(relRem[k], Math.max(0, (now[k] - prev[k]) - g - Math.floor(sec * perSec) - abs));
    const left = { gem: relRem.gem - used('gem', gGem, ECO.gemPerSec, ECO.gemBurst), gold: relRem.gold - used('gold', gGold, ECO.goldPerSec, ECO.goldBurst) };
    await env.DB.prepare('INSERT INTO tk_rb(user_id,g,m,t) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET g=excluded.g,m=excluded.m,t=excluded.t').bind(uid, Math.max(0, left.gold), Math.max(0, left.gem), nowMs).run();
  } catch (e) { /* không chặn việc lưu */ }
  let bad = false;
  for (const k of ['gem', 'gold']) {
    if (now[k] > cap[k]) {
      bad = true;
      await ensureFlags(env);
      await env.DB.prepare('INSERT INTO tk_flags(user_id,kind,before,after,allowed,created) VALUES(?,?,?,?,?,?)').bind(uid, k, prev[k], now[k], cap[k], Date.now()).run();
    }
  }
  // tầng nặng: tăng vượt mức cho phép > hardX lần → ép luôn (giữ phần hợp lệ, không khóa tài khoản)
  const fix = {};
  for (const k of ['gem', 'gold']) {
    const allow = Math.max(1, cap[k] - prev[k]);
    if (now[k] - prev[k] > ECO.hardX * allow) { fix[k] = 1; await ensureFlags(env); await env.DB.prepare('INSERT INTO tk_flags(user_id,kind,before,after,allowed,created) VALUES(?,?,?,?,?,?)').bind(uid, k + '_hard', prev[k], now[k], cap[k], Date.now()).run(); }
    else if (mode === 'clamp' && now[k] > cap[k]) fix[k] = 1;
  }
  if (!bad || !(fix.gem || fix.gold)) return packed;
  // ép về mức cho phép rồi nén lại
  const outer = JSON.parse(nowT), s = JSON.parse(outer['chibi-rpg']);
  if (fix.gem) s.gem = Math.min(Number(s.gem) || 0, cap.gem);
  if (fix.gold) s.gold = Math.min(Number(s.gold) || 0, cap.gold);
  outer['chibi-rpg'] = JSON.stringify(s);
  return await packSave(JSON.stringify(outer));
}

/* ═════ BẢNG XẾP HẠNG (bxh) ═════ */
// Giới hạn tăng sức mạnh hợp lệ giữa 2 lần lưu. CHỈNH theo game của bạn.
const RK = { smBurst: 20000000, smPerSec: 5000, maxElapsedSec: 7 * 86400, top: 50 };
const CLS_OK = /^[a-z0-9-]{1,20}$/;

let rankReady = null;
function ensureRank(env) {
  if (!rankReady) rankReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_rank(user_id INTEGER PRIMARY KEY,name TEXT NOT NULL,cls TEXT,sm INTEGER NOT NULL,updated INTEGER NOT NULL)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_rank_sm ON tk_rank(sm DESC)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_rank_cls ON tk_rank(cls,sm DESC)').run();
    // [BOSS THẾ GIỚI] lưu thêm tấn công gốc trong gói lưu để chặn gửi tấn công ảo (chỉ sửa đúng chỗ này, KHÔNG xoá/viết lại code khác)
    try { await env.DB.prepare('ALTER TABLE tk_rank ADD COLUMN atk REAL DEFAULT 0').run(); } catch (e) {}
    try { await env.DB.prepare('ALTER TABLE tk_rank ADD COLUMN hpm REAL DEFAULT 0').run(); } catch (e) {}   // máu tối đa trong gói lưu (thách đấu PvP dùng để máy chủ tự tính sát thương)
  })().catch((e) => { rankReady = null; throw e; });
  return rankReady;
}
// Gọi sau mỗi lần /save: đọc tên, phái, sức mạnh từ gói lưu rồi cập nhật bảng xếp hạng
async function updateRank(env, uid, packed) {
  try {
    const t = await unpackSave(packed);
    if (!t) return;
    const s = JSON.parse(JSON.parse(t)['chibi-rpg'] || 'null');
    if (!s || typeof s !== 'object') return;
    let sm = Math.max(0, Math.floor(Number(s.sm) || 0));
    if (!Number.isFinite(sm)) return;
    let name = String(s.name || '').replace(/[<>&"]/g, '').trim().slice(0, 20);
    if (!name) { const a = await env.DB.prepare('SELECT username FROM tk_accounts WHERE id=?').bind(uid).first(); name = a ? a.username : '?'; }
    const cls = CLS_OK.test(String(s.cls || '')) ? String(s.cls) : '';
    await ensureRank(env);
    const now = Date.now();
    const prev = await env.DB.prepare('SELECT sm,updated FROM tk_rank WHERE user_id=?').bind(uid).first();
    if (prev) {
      const sec = Math.min(RK.maxElapsedSec, Math.max(0, (now - prev.updated) / 1000));
      const cap = prev.sm + Math.max(RK.smBurst, Math.floor(prev.sm * 0.5)) + Math.floor(sec * RK.smPerSec);   // nhảy tương đối theo sức mạnh đang có
      if (sm > cap && !AC_OFF) {
        await ensureFlags(env);
        await env.DB.prepare('INSERT INTO tk_flags(user_id,kind,before,after,allowed,created) VALUES(?,?,?,?,?,?)').bind(uid, 'sm', prev.sm, sm, cap, now).run();
        if (envFlag(env, 'AC_ENFORCE', AC_ENFORCE)) sm = cap;   // chỉ ép số trên bảng xếp hạng (khi chặn thật), không đụng dữ liệu lưu của người chơi
      }
    }
    await env.DB.prepare('INSERT INTO tk_rank(user_id,name,cls,sm,updated) VALUES(?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET name=excluded.name,cls=excluded.cls,sm=excluded.sm,updated=excluded.updated').bind(uid, name, cls, sm, now).run();
  } catch (e) {}
  try {   // [BOSS THẾ GIỚI] ghi tấn công gốc của gói lưu (tách riêng, lỗi cũng không ảnh hưởng bảng xếp hạng)
    const t2 = await unpackSave(packed), s2 = t2 && JSON.parse(JSON.parse(t2)['chibi-rpg'] || 'null');
    const at = s2 ? Math.max(0, Math.min(1e12, Number(s2.atk) || 0)) : 0;
    if (at > 0) await env.DB.prepare('UPDATE tk_rank SET atk=? WHERE user_id=?').bind(at, uid).run();
    const hpv = s2 ? Math.max(0, Math.min(1e12, Number(s2.hp) || 0)) : 0;
    if (hpv > 0) await env.DB.prepare('UPDATE tk_rank SET hpm=? WHERE user_id=?').bind(hpv, uid).run();
  } catch (e) {}
}
async function rankPower(b, me, env) {
  await ensureRank(env);
  const c = CLS_OK.test(String(b.cls || '')) ? String(b.cls) : '';
  const st = env.DB.prepare('SELECT user_id,name,cls,sm FROM tk_rank' + (c ? ' WHERE cls=?' : '') + ' ORDER BY sm DESC,updated ASC LIMIT ' + RK.top);
  const r = await (c ? st.bind(c) : st).all();
  const rows = (r.results || []).map((x) => ({ n: x.name, c: x.cls, s: x.sm, me: x.user_id === me.id }));
  if (!rows.some((x) => x.me)) {   // không nằm trong top → thêm dòng của mình kèm hạng thật
    const m = await env.DB.prepare('SELECT name,cls,sm FROM tk_rank WHERE user_id=?').bind(me.id).first();
    if (m && (!c || m.cls === c)) {
      const q = env.DB.prepare('SELECT COUNT(*) AS n FROM tk_rank WHERE sm>?' + (c ? ' AND cls=?' : ''));
      const k = await (c ? q.bind(m.sm, c) : q.bind(m.sm)).first();
      rows.push({ n: m.name, c: m.cls, s: m.sm, me: true, rank: (k ? k.n : 0) + 1 });
    }
  }
  return J({ ok: true, rows });
}

/* ═════ CHỐNG HACK PHẦN 1 ═════ */
/* [ĐÃ BẬT CHẶN THẬT TOÀN BỘ] AC_ENFORCE / AC2_ENFORCE / AC3_SOFT_ENFORCE = 1, HACK_MODE=clamp, SV_MODE=block, SV2_MODE=block, SV_GOLD_ENFORCE=1, SV_GEM_ENFORCE=1. Muốn nới lại 1 lớp: đặt biến môi trường cùng tên = 0 (hoặc 'log') trên Cloudflare, không cần sửa code. */
// [BẬT CHẶN THẬT TỪNG LỚP] đọc cờ từ biến môi trường (Cloudflare → Settings → Variables); không đặt biến thì giữ mặc định trong code (đang chỉ ghi log).
// Đặt AC_ENFORCE=1 / AC2_ENFORCE=1 / AC3_SOFT_ENFORCE=1 để chặn thật; đặt lại 0 hoặc xoá biến để quay về chỉ ghi log.
const envFlag = (env, name, def) => { const v = env && env[name]; if (v === undefined || v === null || v === '') return !!def; const t = String(v).toLowerCase(); return t === '1' || t === 'true' || t === 'on'; };
const AC_OFF = false;                 // true = TẮT HOÀN TOÀN chống gian lận. Đang BẬT ở chế độ CHỈ GHI LOG (xem AC_ENFORCE)
const AC_ENFORCE = 1;                 // 1 = chặn thật; 0 = chỉ ghi log vào tk_flags / tk_ach (đang 0: chạy thử, chưa chặn ai). Xem log vài ngày, chỉnh ngưỡng rồi mới đặt 1
const AC_GOLD_BASE = 2e7, AC_GOLD_RATE = 3e4;   // vàng được tăng tối đa: BASE + RATE × số giây từ lần lưu trước
const AC_GEM_BASE = 3000, AC_GEM_RATE = 3;      // ngọc: tương tự
const AC_MAX_DT = 172800;             // tính tối đa 2 ngày (treo máy lâu cũng không vượt)
const AC_MAX_VAL = 1e13;              // giá trị tối đa tuyệt đối
const AC_SOFT_MULT = 3;               // [v35] vượt hạn mức nhưng không quá 3 lần: cho qua, chỉ ghi log (người chơi thật hay vướng khi lưu dồn / nhận quà lớn)
const AC_SOFT_MAX = 3, AC_SOFT_WIN = 3600e3;   // [v35] ...nhưng vượt mềm quá 3 lần trong 1 giờ thì mới chặn
const AC_SKIP_USERS = [];             // id người dùng được miễn kiểm tra, ví dụ [1]
let acReady = null;
function ensureAc(env) {
  if (!acReady) acReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_ac(user_id INTEGER,k TEXT,gold REAL,gem REAL,t INTEGER,PRIMARY KEY(user_id,k))').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_ach(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER,k TEXT,t INTEGER,what TEXT,old REAL,nw REAL,lim REAL)').run();
  })().catch((e) => { acReady = null; throw e; });
  return acReady;
}
async function acUnpack(z) {
  z = String(z || '');
  if (z.slice(0, 3) === 'js:') return z.slice(3);
  if (z.slice(0, 3) !== 'gz:') return null;
  const bin = atob(z.slice(3)), u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return await new Response(new Blob([u]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
}
// Trả về Response (từ chối) hoặc null (cho qua, code /save cũ chạy tiếp). Lỗi bất ngờ → cho qua, không làm hỏng game.
async function acGuard(b, me, env) {
  /* [v35] Chặn mềm, ít báo nhầm:
     · Quà máy chủ cấp (tk_credits: nạp tiền, quà admin, thưởng boss/tiêu...) được CỘNG vào hạn mức.
     · Nếu máy chủ đã cộng vàng/ngọc thẳng vào bản lưu (rương PK, chợ, giao dịch...) sau lần lưu gần nhất của máy khách → lấy bản lưu máy chủ làm mốc.
     · Vượt hạn mức ≤ AC_SOFT_MULT lần: cho qua + ghi log (*_soft). Chỉ chặn khi vượt xa (> AC_SOFT_MULT lần) hoặc cứ vượt mềm liên tục (> AC_SOFT_MAX lần/giờ). */
  try {
    if (!me || AC_SKIP_USERS.includes(me.id) || !b || typeof b.data !== 'string') return null;
    await ensureAc(env);
    const txt = await acUnpack(b.data); if (!txt) return null;
    const o = JSON.parse(txt), now = Date.now(), upd = [], bad = [], soft = [];
    const num = (v) => (typeof v === 'number' ? v : Number(v) || 0);
    let srvUpd, srvObj = null, credReady = false;
    const credSum = async (kind, since) => {
      try { if (!credReady) { await ensureCredits(env); credReady = true; }
        const r = await env.DB.prepare('SELECT COALESCE(SUM(amount),0) AS s FROM tk_credits WHERE user_id=? AND kind=? AND (claimed IS NULL OR claimed>?)').bind(me.id, kind, since).first();
        return Number(r && r.s) || 0; } catch (e) { return 0; }
    };
    let n = 0;
    for (const k of Object.keys(o)) {
      if (!(k === 'chibi-rpg' || k.indexOf('chibi-rpg:') === 0) || typeof o[k] !== 'string' || ++n > 20) continue;
      let S; try { S = JSON.parse(o[k]); } catch (e) { continue; }
      if (!S || typeof S !== 'object') continue;
      const gold = num(S.gold), gem = num(S.gem);
      if (!Number.isFinite(gold) || !Number.isFinite(gem) || gold < 0 || gem < 0 || gold > AC_MAX_VAL || gem > AC_MAX_VAL) { bad.push([k, 'invalid', 0, gold, 0]); continue; }
      const row = await env.DB.prepare('SELECT gold,gem,t FROM tk_ac WHERE user_id=? AND k=?').bind(me.id, k).first();
      if (row) {
        const dt = Math.min(AC_MAX_DT, Math.max(1, (now - row.t) / 1000));
        let bG = row.gold, bM = row.gem;
        if (srvUpd === undefined) { const sr = await env.DB.prepare('SELECT updated FROM tk_saves WHERE user_id=?').bind(me.id).first(); srvUpd = sr ? Number(sr.updated) || 0 : 0; }
        if (srvUpd > row.t + 5000) {          // máy chủ đã sửa bản lưu sau lần lưu của máy khách
          if (srvObj === null) { srvObj = {}; try { const sr = await env.DB.prepare('SELECT data FROM tk_saves WHERE user_id=?').bind(me.id).first(); const t = sr && (await acUnpack(sr.data)); if (t) srvObj = JSON.parse(t) || {}; } catch (e) { srvObj = {}; } }
          try { const SS = JSON.parse(srvObj[k] || 'null'); if (SS) { bG = Math.max(bG, num(SS.gold)); bM = Math.max(bM, num(SS.gem)); } } catch (e) {}
        }
        const lg = AC_GOLD_BASE + AC_GOLD_RATE * dt + (await credSum('gold', row.t));
        const lm = AC_GEM_BASE + AC_GEM_RATE * dt + (await credSum('gem', row.t));
        const test = (what, gain, lim, old, val) => { if (gain > lim) (gain > lim * AC_SOFT_MULT ? bad : soft).push([k, gain > lim * AC_SOFT_MULT ? what : what + '_soft', old, val, lim]); };
        test('gold', gold - bG, lg, row.gold, gold);
        test('gem', gem - bM, lm, row.gem, gem);
      }
      upd.push([k, gold, gem]);
    }
    const logs = bad.concat(soft);
    if (logs.length) await env.DB.batch(logs.map((x) => env.DB.prepare('INSERT INTO tk_ach(user_id,k,t,what,old,nw,lim) VALUES(?,?,?,?,?,?,?)').bind(me.id, x[0], now, x[1], x[2], x[3], x[4])));
    if (bad.length && envFlag(env, 'AC_ENFORCE', AC_ENFORCE)) return J({ ok: false, hack: true });
    if (soft.length && envFlag(env, 'AC_ENFORCE', AC_ENFORCE)) {
      const c = await env.DB.prepare("SELECT COUNT(*) AS n FROM tk_ach WHERE user_id=? AND t>? AND (what='gold_soft' OR what='gem_soft')").bind(me.id, now - AC_SOFT_WIN).first();
      if (c && Number(c.n) > AC_SOFT_MAX) return J({ ok: false, hack: true });
    }
    if (upd.length) await env.DB.batch(upd.map((x) => env.DB.prepare('INSERT INTO tk_ac(user_id,k,gold,gem,t) VALUES(?,?,?,?,?) ON CONFLICT(user_id,k) DO UPDATE SET gold=excluded.gold,gem=excluded.gem,t=excluded.t').bind(me.id, x[0], x[1], x[2], now)));
  } catch (e) { /* lỗi kiểm tra → không chặn người chơi */ }
  return null;
}

/* ═════ CHỐNG HACK PHẦN 2 ═════ */
const AC2_ENFORCE = 1;                         // 1 = chặn thật; 0 = chỉ ghi log (đang 0: chỉ số HP/tấn công/sức mạnh chỉ ghi vào tk_ach, không từ chối lưu)
const AC2_SM_BASE = 5e7, AC2_SM_RATE = 2e4;    // sm tăng tối đa = BASE + RATE × giây
const AC2_STONE_BASE = 300, AC2_STONE_RATE = 0.3; // tổng đá nâng cấp tăng tối đa
const AC2_SLACK = 1.5;                         // hệ số nới cho chỉ số (phòng nguồn cộng khác ngoài mốc)
let ac2Ready = null;
function ensureAc2(env) {
  if (!ac2Ready) ac2Ready = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_ac2(user_id INTEGER,k TEXT,sm REAL,st REAL,t INTEGER,PRIMARY KEY(user_id,k))').run();
    await ensureAc(env); // bảng tk_ach của phần 1
  })().catch((e) => { ac2Ready = null; throw e; });
  return ac2Ready;
}
async function acGuard2(b, me, env) {
  try {
    if (!me || AC_SKIP_USERS.includes(me.id) || !b || typeof b.data !== 'string') return null;
    await ensureAc2(env);
    const txt = await acUnpack(b.data); if (!txt) return null;
    const o = JSON.parse(txt), now = Date.now(), upd = [], bad = [];
    const nm = (v) => { v = Number(v); return Number.isFinite(v) ? v : 0; };
    let n = 0;
    for (const k of Object.keys(o)) {
      if (!(k === 'chibi-rpg' || k.indexOf('chibi-rpg:') === 0) || typeof o[k] !== 'string' || ++n > 20) continue;
      let S; try { S = JSON.parse(o[k]); } catch (e) { continue; }
      if (!S || typeof S !== 'object') continue;
      const sm = nm(S.sm), ms = Math.floor(Math.max(0, sm) / 1e7), sl = AC2_SLACK;
      const chk = (what, val, lim) => { if (val > lim) bad.push([k, what, lim, val, lim]); };
      if (sm < 0 || sm > 1e15) bad.push([k, 'sm_invalid', 0, sm, 0]);
      if (S.smMilestones != null) chk('smMilestones', nm(S.smMilestones), ms + 1);
      /* [SV] hp/mp/atk/điểm cộng nay do máy chủ tính; kiểm tra công thức cũ đã lỗi thời (gây cảnh báo giả) nên bỏ */
      let st = 0;
      if (S.stones && typeof S.stones === 'object') for (const id of Object.keys(S.stones)) st += Math.max(0, nm(S.stones[id]));
      const row = await env.DB.prepare('SELECT sm,st,t FROM tk_ac2 WHERE user_id=? AND k=?').bind(me.id, k).first();
      if (row) {
        const dt = Math.min(AC_MAX_DT, Math.max(1, (now - row.t) / 1000));
        if (sm - row.sm > AC2_SM_BASE + AC2_SM_RATE * dt) bad.push([k, 'sm', row.sm, sm, AC2_SM_BASE + AC2_SM_RATE * dt]);
        /* [SV] đá/sao nay do máy chủ cấp (túi, vòng quay, rơi đồ) nên mốc đá cũ gây cảnh báo giả; svGuard đã kiểm tra thay (có tính phần máy chủ cấp) */
      }
      upd.push([k, sm, st]);
    }
    if (bad.length) {
      await env.DB.batch(bad.map((x) => env.DB.prepare('INSERT INTO tk_ach(user_id,k,t,what,old,nw,lim) VALUES(?,?,?,?,?,?,?)').bind(me.id, x[0], now, x[1], x[2], x[3], x[4])));
      if (envFlag(env, 'AC2_ENFORCE', AC2_ENFORCE) && !AC_OFF) return J({ ok: false, hack: true });
    }
    if (upd.length) await env.DB.batch(upd.map((x) => env.DB.prepare('INSERT INTO tk_ac2(user_id,k,sm,st,t) VALUES(?,?,?,?,?) ON CONFLICT(user_id,k) DO UPDATE SET sm=excluded.sm,st=excluded.st,t=excluded.t').bind(me.id, x[0], x[1], x[2], now)));
  } catch (e) { /* lỗi kiểm tra → không chặn người chơi */ }
  return null;
}

/* ═════ CHỐNG HACK PHẦN 3 ═════ */
const AC3_SOFT_ENFORCE = 1;                         // 0 = kiểm tra mềm chỉ ghi log; 1 = chặn luôn (đang 0)
const AC3_LV_BASE = 20, AC3_LV_RATE = 0.02;         // cấp độ tăng tối đa = BASE + RATE × giây
const AC3_KILL_BASE = 2000, AC3_KILL_RATE = 15;     // số quái giết
const AC3_TN_BASE = 5000, AC3_TN_RATE = 10;         // tiềm năng (S.tn)
const AC3_SAO_BASE = 200, AC3_SAO_RATE = 0.3;       // tổng sao
const AC3_PET_BASE = 300, AC3_PET_RATE = 0.3;       // tổng thú cưng (S.pet)
const AC3_UPG_MAX = 10;                             // cấp nâng trang bị tối đa của game (UPG_MAX)
let ac3Ready = null;
function ensureAc3(env) {
  if (!ac3Ready) ac3Ready = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_ac3(user_id INTEGER,k TEXT,lv REAL,kills REAL,tn REAL,sao REAL,pet REAL,t INTEGER,PRIMARY KEY(user_id,k))').run();
    await ensureAc(env);
  })().catch((e) => { ac3Ready = null; throw e; });
  return ac3Ready;
}
async function acGuard3(b, me, env) {
  try {
    if (!me || AC_SKIP_USERS.includes(me.id) || !b || typeof b.data !== 'string') return null;
    await ensureAc3(env);
    const txt = await acUnpack(b.data); if (!txt) return null;
    const o = JSON.parse(txt), now = Date.now(), upd = [], hard = [], soft = [];
    const nm = (v) => { v = Number(v); return Number.isFinite(v) ? v : 0; };
    const sumObj = (x) => { let s = 0; if (x && typeof x === 'object') for (const i of Object.keys(x)) s += Math.max(0, nm(x[i])); return s; };
    let n = 0;
    for (const k of Object.keys(o)) {
      if (!(k === 'chibi-rpg' || k.indexOf('chibi-rpg:') === 0) || typeof o[k] !== 'string' || ++n > 20) continue;
      let S; try { S = JSON.parse(o[k]); } catch (e) { continue; }
      if (!S || typeof S !== 'object') continue;
      const H = (what, old, val, lim) => hard.push([k, what, old, val, lim]);
      // ── kiểm tra CỨNG ──
      const sm = Math.max(0, nm(S.sm)), smax = 1000 + 100 * Math.floor(sm / 2e6);
      // staMax/sta phụ thuộc sức mạnh (ước lượng) nên chỉ ghi log, không chặn
      if (S.staMax != null && nm(S.staMax) > smax) soft.push([k, 'soft_staMax', smax, nm(S.staMax), smax]);
      if (S.sta != null && nm(S.sta) > smax + 1) soft.push([k, 'soft_sta', smax, nm(S.sta), smax]);
      if (S.equip && typeof S.equip === 'object') for (const id of Object.keys(S.equip)) { const v = nm(S.equip[id]); if (v < 0 || v > AC3_UPG_MAX) H('equip_' + id.slice(0, 12), 0, v, AC3_UPG_MAX); }
      if (S.sao && typeof S.sao === 'object') for (const i of Object.keys(S.sao)) { const q = nm(S.sao[i]), idx = Number(i); if (!(idx >= 1 && idx <= 10) || q < 0 || q > 1e6) H('sao_' + String(i).slice(0, 8), 0, q, 1e6); }
      // ── kiểm tra MỀM (theo tốc độ) ──
      const lv = nm(S.lv), kills = nm(S.kills), tn = nm(S.tn), sao = sumObj(S.sao), pet = sumObj(S.pet);
      const row = await env.DB.prepare('SELECT lv,kills,tn,sao,pet,t FROM tk_ac3 WHERE user_id=? AND k=?').bind(me.id, k).first();
      if (row) {
        const dt = Math.min(AC_MAX_DT, Math.max(1, (now - row.t) / 1000));
        const S3 = (what, old, val, base, rate) => { const lim = base + rate * dt; if (val - old > lim) soft.push([k, 'soft_' + what, old, val, lim]); };
        S3('lv', row.lv, lv, AC3_LV_BASE, AC3_LV_RATE); S3('kills', row.kills, kills, AC3_KILL_BASE, AC3_KILL_RATE);
        S3('tn', row.tn, tn, AC3_TN_BASE, AC3_TN_RATE); S3('sao', row.sao, sao, AC3_SAO_BASE, AC3_SAO_RATE);
        S3('pet', row.pet, pet, AC3_PET_BASE, AC3_PET_RATE);
      }
      upd.push([k, lv, kills, tn, sao, pet]);
    }
    const all = hard.concat(soft);
    if (all.length) await env.DB.batch(all.map((x) => env.DB.prepare('INSERT INTO tk_ach(user_id,k,t,what,old,nw,lim) VALUES(?,?,?,?,?,?,?)').bind(me.id, x[0], now, x[1], x[2], x[3], x[4])));
    if (!AC_OFF && ((hard.length && envFlag(env, 'AC_ENFORCE', AC_ENFORCE)) || (soft.length && envFlag(env, 'AC3_SOFT_ENFORCE', AC3_SOFT_ENFORCE)))) return J({ ok: false, hack: true });
    if (upd.length) await env.DB.batch(upd.map((x) => env.DB.prepare('INSERT INTO tk_ac3(user_id,k,lv,kills,tn,sao,pet,t) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(user_id,k) DO UPDATE SET lv=excluded.lv,kills=excluded.kills,tn=excluded.tn,sao=excluded.sao,pet=excluded.pet,t=excluded.t').bind(me.id, x[0], x[1], x[2], x[3], x[4], x[5], now)));
  } catch (e) { /* lỗi kiểm tra → không chặn người chơi */ }
  return null;
}

/* ═════ CHAT + LÃNH ĐỊA (chat_bang) ═════ */
const GICON = { flag: 10, fruit: 14, weapon: 8, animal: 10 };   // số icon mỗi loại (khớp game)
const GCAP = 200;                                                   // tối đa thành viên mỗi bang
const CHAT_GAP_MS = 1200;
const CHAT_NEAR = { range: 700, ttlMs: 120000, seenMs: 30000 };   // kênh Gần: cùng bản đồ, trong 700px, tin còn hiệu lực 2 phút                                          // chống spam: tối thiểu giữa 2 tin
const gnorm = (s) => String(s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[đĐ]/g, 'd').toLowerCase().replace(/\s+/g, ' ').trim();

let chatReady = null;
function ensureChat(env) {
  if (!chatReady) chatReady = (async () => {
    const q = (s) => env.DB.prepare(s).run();
    await q('CREATE TABLE IF NOT EXISTS tk_chat(id INTEGER PRIMARY KEY AUTOINCREMENT,ch TEXT NOT NULL,user_id INTEGER NOT NULL,to_user INTEGER,gid INTEGER,cls TEXT,name TEXT NOT NULL,lv INTEGER,gname TEXT,text TEXT NOT NULL,created INTEGER NOT NULL)');
    await q('CREATE INDEX IF NOT EXISTS tk_chat_ch ON tk_chat(ch,id)');
    await q('CREATE INDEX IF NOT EXISTS tk_chat_u ON tk_chat(user_id,id)');
    for (const c of ['px REAL', 'py REAL', 'pmap TEXT']) { try { await q('ALTER TABLE tk_chat ADD COLUMN ' + c); } catch (e) { /* đã có cột */ } }   // vị trí người gửi (kênh Gần)
    await q('CREATE TABLE IF NOT EXISTS tk_guilds(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,norm TEXT NOT NULL UNIQUE,icon_k TEXT,icon_i INTEGER,leader INTEGER NOT NULL,created INTEGER NOT NULL)');
    await q('CREATE TABLE IF NOT EXISTS tk_gmem(user_id INTEGER PRIMARY KEY,guild_id INTEGER NOT NULL,role TEXT NOT NULL,joined INTEGER NOT NULL)');
    await q('CREATE INDEX IF NOT EXISTS tk_gmem_g ON tk_gmem(guild_id)');
    await ensureRank(env);
  })().catch((e) => { chatReady = null; throw e; });
  return chatReady;
}
async function guildOf(env, uid) {
  const r = await env.DB.prepare('SELECT g.id,g.name,g.icon_k,g.icon_i,m.role,(SELECT COUNT(*) FROM tk_gmem x WHERE x.guild_id=g.id) AS cnt FROM tk_gmem m JOIN tk_guilds g ON g.id=m.guild_id WHERE m.user_id=?').bind(uid).first();
  return r ? { id: r.id, name: r.name, icon: { k: r.icon_k, i: r.icon_i }, role: r.role, count: r.cnt } : null;
}
async function chatSend(b, me, env) {
  await ensureChat(env);
  const ch = String(b.ch || '');
  if (!['tg', 'bang', 'phai', 'rieng', 'doi', 'gan'].includes(ch)) return J({ ok: false, err: 'Kênh này chưa online' });
  if (b._v && !(/^[A-Za-z0-9]{1,32}\.(m4a|ogg|webm)$/.test(String(b._v.key)) && Number.isFinite(Number(b._v.dur)))) return J({ ok: false, err: 'Tin thoại lỗi' });
  const text = b._v ? '\u0001V|' + b._v.key + '|' + Math.floor(Number(b._v.dur)) : String(b.text || '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 100);
  if (!text) return J({ ok: false, err: 'Tin nhắn trống' });
  const now = Date.now();
  const last = await env.DB.prepare('SELECT created FROM tk_chat WHERE user_id=? ORDER BY id DESC LIMIT 1').bind(me.id).first();
  if (last && now - last.created < CHAT_GAP_MS) return J({ ok: false, err: 'Gửi chậm lại một chút' });
  const rk = await env.DB.prepare('SELECT name,cls FROM tk_rank WHERE user_id=?').bind(me.id).first();
  let name = rk && rk.name;
  if (!name) { const a = await env.DB.prepare('SELECT username FROM tk_accounts WHERE id=?').bind(me.id).first(); name = a ? a.username : '?'; }
  const gm = await guildOf(env, me.id);
  let gid = null, cls = null, to = null, px = null, py = null, pmap = null;
  if (ch === 'doi') {
    await ensureSoc(env);
    const pm = await env.DB.prepare('SELECT pid FROM tk_ptm WHERE user_id=?').bind(me.id).first();
    if (!pm) return J({ ok: false, err: 'Bạn chưa có đội' });
    gid = pm.pid;
  }
  if (ch === 'gan') {
    await ensurePos(env);
    const ps = await env.DB.prepare('SELECT x,y,seen,map FROM tk_pos WHERE user_id=?').bind(me.id).first();
    if (!ps || !ps.map || ps.seen < now - CHAT_NEAR.seenMs) return J({ ok: false, err: 'Chỉ chat Gần được khi đang ở bản đồ có người chơi khác (map chính, map hoạt động)' });
    px = ps.x; py = ps.y; pmap = ps.map;   // chat Gần chỉ hiện cho người cùng map
  }
  if (ch === 'bang') { if (!gm) return J({ ok: false, err: 'Bạn chưa vào lãnh địa online' }); gid = gm.id; }
  if (ch === 'phai') { cls = rk && rk.cls; if (!cls) return J({ ok: false, err: 'Chưa xác định môn phái, hãy đợi lần lưu kế tiếp' }); }
  else { cls = (/^phai-\d{1,3}$/.test(String(b.c || '')) ? String(b.c) : (rk && rk.cls) || null); }   /* [ICON CHAT] lưu phái người gửi cho mọi kênh để máy khác vẽ đúng icon (lọc kênh phái chỉ xét ch='phai' nên không ảnh hưởng) */
  if (ch === 'rieng') {
    const tn = String(b.to || '').trim().slice(0, 30);
    let t = tn ? await env.DB.prepare('SELECT user_id FROM tk_rank WHERE name=? ORDER BY updated DESC LIMIT 1').bind(tn).first() : null;
    if (!t && tn) t = await env.DB.prepare('SELECT id AS user_id FROM tk_accounts WHERE username=?').bind(tn.toLowerCase()).first();
    if (!t) return J({ ok: false, err: 'Không tìm thấy người chơi này' });
    if (t.user_id === me.id) return J({ ok: false, err: 'Không thể nhắn cho chính mình' });
    to = t.user_id;
  }
  const lv = Math.min(9999, Math.max(1, Math.floor(Number(b.lv) || 1)));
  const r = await env.DB.prepare('INSERT INTO tk_chat(ch,user_id,to_user,gid,cls,name,lv,gname,text,created,px,py,pmap) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(ch, me.id, to, gid, cls, name, lv, gm ? gm.name : '', text, now, px, py, pmap).run();
  const id = r.meta && r.meta.last_row_id;
  if (id && id % 100 === 0) await env.DB.prepare('DELETE FROM tk_chat WHERE id<?').bind(id - 3000).run();   // giữ ~3000 tin gần nhất
  return J({ ok: true, id });
}

/* ───────── TIN THOẠI + MÍC TRỰC TIẾP (MỚI) ───────── */
const VOICE_MIME = { webm: 'audio/webm', ogg: 'audio/ogg', m4a: 'audio/mp4' };
async function voiceSend(b, me, env) {   // tin thoại ghi âm: lưu file vào R2 (thư mục v/), tin chat mang mã file
  if (!env.MEDIA) return J({ ok: false, err: 'Máy chủ chưa gắn kho R2 tên MEDIA' });
  const ch = String(b.ch || '');
  if (!['tg', 'bang', 'phai', 'rieng', 'doi', 'gan'].includes(ch)) return J({ ok: false, err: 'Kênh này chưa online' });
  const dur = Math.min(60, Math.max(1, Math.floor(Number(b.dur) || 1)));
  const raw = String(b.data || '');
  if (!raw || raw.length > 1700000) return J({ ok: false, err: 'Tin thoại quá lớn' });
  let bin; try { bin = Uint8Array.from(atob(raw), (c) => c.charCodeAt(0)); } catch (e) { return J({ ok: false, err: 'Tin thoại lỗi' }); }
  const mime = String(b.mime || '');
  const ext = /mp4|m4a|aac/.test(mime) ? 'm4a' : /ogg/.test(mime) ? 'ogg' : 'webm';
  const key = 'v/' + rnd(12) + '.' + ext;
  await env.MEDIA.put(key, bin, { httpMetadata: { contentType: VOICE_MIME[ext] } });
  const res = await chatSend({ ch, to: b.to, lv: b.lv, _v: { key: key.slice(2), dur } }, me, env);
  let r = null; try { r = await res.clone().json(); } catch (e) { /* bỏ qua */ }
  if (!r || !r.ok) { try { await env.MEDIA.delete(key); } catch (e) { /* bỏ qua */ } }
  if (Math.random() < 0.1) {   // thỉnh thoảng dọn file tin thoại quá 1 ngày
    try {
      const ls = await env.MEDIA.list({ prefix: 'v/', limit: 100 }), old = Date.now() - 86400000;
      const dead = (ls.objects || []).filter((o) => o.uploaded && new Date(o.uploaded).getTime() < old).map((o) => o.key);
      if (dead.length) await env.MEDIA.delete(dead);
    } catch (e) { /* bỏ qua */ }
  }
  return res;
}
const RTC_MAX = 6;   // tối đa 6 người trong 1 phòng míc (gọi trực tiếp kiểu lưới: mỗi người nối với mọi người)
let rtcReady = null;
function ensureRtc(env) {
  if (!rtcReady) rtcReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_rtc_peer(user_id INTEGER PRIMARY KEY,room TEXT NOT NULL,name TEXT NOT NULL,seen INTEGER NOT NULL)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_rtc_peer_r ON tk_rtc_peer(room,seen)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_rtc_sig(id INTEGER PRIMARY KEY AUTOINCREMENT,room TEXT NOT NULL,from_user INTEGER NOT NULL,from_name TEXT NOT NULL,to_user INTEGER NOT NULL,type TEXT NOT NULL,data TEXT NOT NULL,created INTEGER NOT NULL)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_rtc_sig_t ON tk_rtc_sig(to_user,id)').run();
  })().catch((e) => { rtcReady = null; throw e; });
  return rtcReady;
}
async function liveRoom(env, me, ch) {   // phòng míc: CHỈ kênh Lãnh địa và Đội
  await ensureChat(env);
  if (ch === 'bang') { const gm = await guildOf(env, me.id); return gm ? { room: 'b' + gm.id } : { err: 'Bạn chưa vào lãnh địa online' }; }
  if (ch === 'doi') {
    await ensureSoc(env);
    const pm = await env.DB.prepare('SELECT pid FROM tk_ptm WHERE user_id=?').bind(me.id).first();
    return pm ? { room: 'd' + pm.pid } : { err: 'Bạn chưa có đội' };
  }
  return { err: 'Míc chỉ dùng ở kênh Lãnh địa và Đội' };
}
async function rtcIce(env) {   // máy chủ trung chuyển TURN của Cloudflare (cần secret TURN_KEY_ID + TURN_API_TOKEN); không có thì chỉ dùng STUN
  const stun = [{ urls: 'stun:stun.l.google.com:19302' }];
  if (!env.TURN_KEY_ID || !env.TURN_API_TOKEN) return { servers: stun, turn: false };
  try {
    const r = await fetch('https://rtc.live.cloudflare.com/v1/turn/keys/' + env.TURN_KEY_ID + '/credentials/generate-ice-servers', { method: 'POST', headers: { Authorization: 'Bearer ' + env.TURN_API_TOKEN, 'Content-Type': 'application/json' }, body: JSON.stringify({ ttl: 14400 }) });
    const j = await r.json();
    const s = [].concat(j.iceServers || []).map((x) => ({ ...x, urls: [].concat(x.urls || []).filter((u) => !/:53(\?|$)/.test(u)) })).filter((x) => x.urls.length);   // cổng 53 trình duyệt chặn, bỏ đi cho khỏi chờ
    if (s.length) return { servers: s, turn: true };
  } catch (e) { /* dùng STUN */ }
  return { servers: stun, turn: false };
}
async function rtcName(env, uid) {
  const rk = await env.DB.prepare('SELECT name FROM tk_rank WHERE user_id=?').bind(uid).first();
  if (rk && rk.name) return rk.name;
  const a = await env.DB.prepare('SELECT username FROM tk_accounts WHERE id=?').bind(uid).first();
  return a ? a.username : '?';
}
async function rtcJoin(b, me, env) {
  await ensureRtc(env);
  const lr = await liveRoom(env, me, String(b.ch || ''));
  if (lr.err) return J({ ok: false, err: lr.err });
  const now = Date.now();
  const ps = ((await env.DB.prepare('SELECT user_id,name FROM tk_rtc_peer WHERE room=? AND seen>? AND user_id!=? ORDER BY seen DESC LIMIT 20').bind(lr.room, now - 15000, me.id).all()).results) || [];
  if (ps.length >= RTC_MAX - 1) return J({ ok: false, err: 'Phòng míc đã đầy (tối đa ' + RTC_MAX + ' người)' });
  const name = await rtcName(env, me.id);
  await env.DB.prepare('INSERT INTO tk_rtc_peer(user_id,room,name,seen) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET room=excluded.room,name=excluded.name,seen=excluded.seen').bind(me.id, lr.room, name, now).run();
  await env.DB.prepare('DELETE FROM tk_rtc_sig WHERE to_user=? OR created<?').bind(me.id, now - 60000).run();
  if (Math.random() < 0.1) await env.DB.prepare('DELETE FROM tk_rtc_peer WHERE seen<?').bind(now - 3600000).run();
  const ice = await rtcIce(env);
  return J({ ok: true, me: me.id, peers: ps.map((x) => ({ u: x.user_id, n: x.name })), ice: ice.servers, turn: ice.turn });
}
async function rtcSignal(b, me, env) {   // chuyển thông tin kết nối (offer/answer/ice) giữa 2 người cùng phòng
  await ensureRtc(env);
  const lr = await liveRoom(env, me, String(b.ch || ''));
  if (lr.err) return J({ ok: false, err: lr.err });
  const type = String(b.type || ''), data = String(b.data || ''), to = Math.floor(Number(b.to) || 0), now = Date.now();
  if (!['offer', 'answer', 'ice'].includes(type) || !data || data.length > 12000 || !to) return J({ ok: false, err: 'Tín hiệu sai' });
  const mp = await env.DB.prepare('SELECT name FROM tk_rtc_peer WHERE user_id=? AND room=?').bind(me.id, lr.room).first();
  const tp = await env.DB.prepare('SELECT user_id FROM tk_rtc_peer WHERE user_id=? AND room=? AND seen>?').bind(to, lr.room, now - 30000).first();
  if (!mp || !tp) return J({ ok: false, err: 'Người kia đã rời phòng míc' });
  await env.DB.prepare('INSERT INTO tk_rtc_sig(room,from_user,from_name,to_user,type,data,created) VALUES(?,?,?,?,?,?,?)').bind(lr.room, me.id, mp.name, to, type, data, now).run();
  return J({ ok: true });
}
async function rtcPoll(b, me, env) {
  await ensureRtc(env);
  const lr = await liveRoom(env, me, String(b.ch || ''));
  if (lr.err) return J({ ok: false, err: lr.err });
  const after = Math.max(0, Math.floor(Number(b.after) || 0)), now = Date.now();
  const u = await env.DB.prepare('UPDATE tk_rtc_peer SET seen=? WHERE user_id=? AND room=?').bind(now, me.id, lr.room).run();
  if (!u.meta || !u.meta.changes) return J({ ok: false, err: 'Mất kết nối phòng míc, hãy bật lại' });
  const ps = ((await env.DB.prepare('SELECT user_id,name FROM tk_rtc_peer WHERE room=? AND seen>? AND user_id!=?').bind(lr.room, now - 15000, me.id).all()).results) || [];
  const sg = ((await env.DB.prepare('SELECT id,from_user,from_name,type,data FROM tk_rtc_sig WHERE to_user=? AND id>? AND created>? ORDER BY id LIMIT 60').bind(me.id, after, now - 60000).all()).results) || [];
  return J({ ok: true, last: sg.length ? sg[sg.length - 1].id : after, peers: ps.map((x) => ({ u: x.user_id, n: x.name })), sigs: sg.map((x) => ({ id: x.id, f: x.from_user, n: x.from_name, t: x.type, d: x.data })) });
}
async function rtcLeave(b, me, env) {
  await ensureRtc(env);
  await env.DB.prepare('DELETE FROM tk_rtc_peer WHERE user_id=?').bind(me.id).run();
  await env.DB.prepare('DELETE FROM tk_rtc_sig WHERE to_user=?').bind(me.id).run();
  return J({ ok: true });
}
async function chatPoll(b, me, env) {
  await ensureChat(env); await ensureSoc(env); await ensurePos(env);
  const after = Math.max(0, Math.floor(Number(b.after) || 0)), now = Date.now();
  const gm = await env.DB.prepare('SELECT guild_id FROM tk_gmem WHERE user_id=?').bind(me.id).first();
  const rk = await env.DB.prepare('SELECT cls FROM tk_rank WHERE user_id=?').bind(me.id).first();
  const pm = await env.DB.prepare('SELECT pid FROM tk_ptm WHERE user_id=?').bind(me.id).first();
  const ps = await env.DB.prepare('SELECT x,y,seen,map FROM tk_pos WHERE user_id=?').bind(me.id).first();
  const near = ps && ps.map && ps.seen > now - CHAT_NEAR.seenMs ? ps : null;   // kênh Gần: chỉ nhận tin cùng map
  const r = await env.DB.prepare("SELECT id,ch,user_id,name,lv,gname,text,created,cls FROM tk_chat WHERE id>?1 AND (ch='tg' OR (ch='bang' AND gid=?2) OR (ch='phai' AND cls=?3) OR (ch='rieng' AND to_user=?4) OR (ch='doi' AND gid=?5) OR (ch='gan' AND ?6=1 AND created>?7 AND pmap=?8)) ORDER BY id DESC LIMIT 40")
    .bind(after, gm ? gm.guild_id : -1, rk && rk.cls ? rk.cls : '\u0000', me.id, pm ? pm.pid : -1, near ? 1 : 0, now - CHAT_NEAR.ttlMs, near ? near.map : '').all();
  const rows = (r.results || []).reverse();
  return J({ ok: true, last: rows.length ? rows[rows.length - 1].id : after, msgs: rows.map((x) => ({ id: x.id, ch: x.ch, n: x.name, lv: x.lv, g: x.ch === 'tg' ? x.gname || '' : '', t: x.text, ts: x.created, c: x.cls || '', me: x.user_id === me.id ? 1 : 0 })) });
}
async function uidByNameW(env, name) {
  const n = String(name || '').slice(0, 40);
  if (!n) return 0;
  const u = await env.DB.prepare('SELECT a.id AS id FROM tk_accounts a LEFT JOIN tk_rank r ON r.user_id=a.id WHERE COALESCE(r.name,a.username)=? LIMIT 1').bind(n).first();
  return u ? u.id : 0;
}
async function guildRoute(path, b, me, env) {
  await ensureChat(env);
  const now = Date.now();
  if (path === '/guild/me') {
    const g = await guildOf(env, me.id);
    if (!g) return J({ ok: true, guild: null });
    const m = await env.DB.prepare("SELECT m.user_id,m.role,COALESCE(r.name,a.username) AS n FROM tk_gmem m JOIN tk_accounts a ON a.id=m.user_id LEFT JOIN tk_rank r ON r.user_id=m.user_id WHERE m.guild_id=? ORDER BY CASE m.role WHEN 'chu' THEN 0 ELSE 1 END,m.joined LIMIT 30").bind(g.id).all();
    return J({ ok: true, guild: g, members: (m.results || []).map((x) => ({ n: x.n, r: x.role, me: x.user_id === me.id })) });
  }
  if (path === '/guild/search') {
    const raw = String(b.q || '').trim().slice(0, 30);
    const nq = gnorm(raw).replace(/[%_]/g, ''), idq = raw.replace(/^#/, '').trim();
    const r = await env.DB.prepare("SELECT g.id,g.name,g.icon_k,g.icon_i,(SELECT COUNT(*) FROM tk_gmem m WHERE m.guild_id=g.id) AS cnt FROM tk_guilds g WHERE (?1='' OR g.norm LIKE '%'||?1||'%' OR CAST(g.id AS TEXT)=?2) ORDER BY cnt DESC,g.id LIMIT 15").bind(nq, idq).all();
    return J({ ok: true, list: (r.results || []).map((x) => ({ id: x.id, name: x.name, icon: { k: x.icon_k, i: x.icon_i }, count: x.cnt })) });
  }
  if (path === '/guild/create') {
    if (await guildOf(env, me.id)) return J({ ok: false, err: 'Bạn đã có lãnh địa' });
    const name = String(b.name || '').replace(/\s+/g, ' ').trim();
    if (name.length < 3 || name.length > 30 || !/^[\p{L}\p{N} ]+$/u.test(name)) return J({ ok: false, err: 'Tên bang 3-30 ký tự (chữ, số, khoảng trắng)' });   /* [SỬA] tối đa 30 ký tự (trước 16) */
    const ic = b.icon || {};
    if (!GICON[ic.k] || !Number.isInteger(ic.i) || ic.i < 0 || ic.i >= GICON[ic.k]) return J({ ok: false, err: 'Icon không hợp lệ' });
    let paid = null;
    const [pcur, price] = G_CREATE[ic.k];
    if (b.sv) { paid = await svMoney(env, me.id, pcur, -price); if (paid.err) return J({ ok: false, err: paid.err }); }
    else if (sv2Block(env)) return J({ ok: false, err: 'Hãy tải lại trang để cập nhật game' });
    const back = async (err) => { let svV; if (paid) svV = (await svMoney(env, me.id, pcur, price)).svV; return J({ ok: false, err, svV }); };
    let gid;
    try {
      const r = await env.DB.prepare('INSERT INTO tk_guilds(name,norm,icon_k,icon_i,leader,created) VALUES(?,?,?,?,?,?)').bind(name, gnorm(name), ic.k, ic.i, me.id, now).run();
      gid = r.meta.last_row_id;
    } catch (e) { return back('Tên bang đã có người dùng'); }
    try { await env.DB.prepare("INSERT INTO tk_gmem(user_id,guild_id,role,joined) VALUES(?,?,'chu',?)").bind(me.id, gid, now).run(); }
    catch (e) { await env.DB.prepare('DELETE FROM tk_guilds WHERE id=?').bind(gid).run(); return back('Bạn đã có lãnh địa'); }
    return J({ ok: true, guild: await guildOf(env, me.id), svV: paid ? paid.svV : undefined });
  }
  if (path === '/guild/join') {
    if (await guildOf(env, me.id)) return J({ ok: false, err: 'Hãy rời bang hiện tại trước' });
    const id = Math.floor(Number(b.id) || 0);
    const g = await env.DB.prepare('SELECT id,(SELECT COUNT(*) FROM tk_gmem m WHERE m.guild_id=tk_guilds.id) AS cnt FROM tk_guilds WHERE id=?').bind(id).first();
    if (!g) return J({ ok: false, err: 'Lãnh địa không tồn tại' });
    if (g.cnt >= GCAP) return J({ ok: false, err: 'Bang đã đầy thành viên' });
    try { await env.DB.prepare("INSERT INTO tk_gmem(user_id,guild_id,role,joined) VALUES(?,?,'tv',?)").bind(me.id, id, now).run(); }
    catch (e) { return J({ ok: false, err: 'Bạn đã có lãnh địa' }); }
    return J({ ok: true, guild: await guildOf(env, me.id) });
  }
  if (path === '/guild/transfer') {   // [SỬA] nhượng chức Giáo Chủ: client đã gọi nhưng máy chủ chưa có đường này
    const m = await env.DB.prepare('SELECT guild_id,role FROM tk_gmem WHERE user_id=?').bind(me.id).first();
    if (!m || m.role !== 'chu') return J({ ok: false, err: 'Chỉ Giáo Chủ mới nhượng chức được' });
    const tid = await uidByNameW(env, b.to);
    if (!tid || tid === me.id) return J({ ok: false, err: 'Không tìm thấy người nhận' });
    const t = await env.DB.prepare('SELECT guild_id FROM tk_gmem WHERE user_id=?').bind(tid).first();
    if (!t || t.guild_id !== m.guild_id) return J({ ok: false, err: 'Người nhận phải ở cùng bang' });
    await env.DB.batch([
      env.DB.prepare("UPDATE tk_gmem SET role='chu' WHERE user_id=? AND guild_id=?").bind(tid, m.guild_id),
      env.DB.prepare("UPDATE tk_gmem SET role='tv' WHERE user_id=? AND guild_id=?").bind(me.id, m.guild_id),
      env.DB.prepare('UPDATE tk_guilds SET leader=? WHERE id=?').bind(tid, m.guild_id),
    ]);
    return J({ ok: true });
  }
  if (path === '/guild/leave') {
    const m = await env.DB.prepare('SELECT guild_id,role FROM tk_gmem WHERE user_id=?').bind(me.id).first();
    if (!m) return J({ ok: true });
    await env.DB.prepare('DELETE FROM tk_gmem WHERE user_id=?').bind(me.id).run();
    if (m.role === 'chu') {   // giáo chủ rời: chuyển cho người vào bang sớm nhất; hết người thì giải tán
      const nx = await env.DB.prepare('SELECT user_id FROM tk_gmem WHERE guild_id=? ORDER BY joined LIMIT 1').bind(m.guild_id).first();
      if (nx) {
        await env.DB.prepare("UPDATE tk_gmem SET role='chu' WHERE user_id=?").bind(nx.user_id).run();
        await env.DB.prepare('UPDATE tk_guilds SET leader=? WHERE id=?').bind(nx.user_id, m.guild_id).run();
      } else await env.DB.prepare('DELETE FROM tk_guilds WHERE id=?').bind(m.guild_id).run();
    }
    return J({ ok: true });
  }
  return J({ ok: false, err: 'Không có đường dẫn này' }, 404);
}

/* ═════ LÃNH ĐỊA ONLINE 2 ═════ */
const SYNC_LIM = { bank: 3e8, xu: 3e5, pres: 1e7, mine: 3e5 };   // mức tăng tối đa mỗi lần đồng bộ
const num = (v) => { v = Number(v); return Number.isFinite(v) ? v : 0; };
const newGState = () => ({ bank: 0, xu: 0, pres: 0, sver: 0, shared: null, log: [], lx: [], lxv: 0, gw: [], gwv: 0 });
const lvlOf = (st) => { const c = Math.floor(num(st && st.shared && st.shared.b && st.shared.b.cd)); return c >= 1 && c <= 10 ? c : 1; };

let guild2Ready = null;
function ensureGuild2(env) {
  if (!guild2Ready) guild2Ready = (async () => {
    await ensureChat(env);
    for (const s of ['ALTER TABLE tk_guilds ADD COLUMN state TEXT', 'ALTER TABLE tk_guilds ADD COLUMN rev INTEGER DEFAULT 0', 'ALTER TABLE tk_guilds ADD COLUMN pres INTEGER DEFAULT 0', 'ALTER TABLE tk_guilds ADD COLUMN lvl INTEGER DEFAULT 1',
      'ALTER TABLE tk_gmem ADD COLUMN contrib INTEGER DEFAULT 0', 'ALTER TABLE tk_gmem ADD COLUMN seen INTEGER DEFAULT 0', 'ALTER TABLE tk_gmem ADD COLUMN lv INTEGER DEFAULT 1']) {
      try { await env.DB.prepare(s).run(); } catch (e) { /* cột đã có */ }
    }
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_ggift(id INTEGER PRIMARY KEY AUTOINCREMENT,guild_id INTEGER NOT NULL,user_id INTEGER NOT NULL,item TEXT NOT NULL,by_name TEXT,created INTEGER NOT NULL,claimed INTEGER)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_ggift_u ON tk_ggift(user_id,claimed)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_guilds_pres ON tk_guilds(pres DESC)').run();
  })().catch((e) => { guild2Ready = null; throw e; });
  return guild2Ready;
}
async function nameOfUser(env, uid) {
  const r = await env.DB.prepare('SELECT COALESCE(r.name,a.username) AS n FROM tk_accounts a LEFT JOIN tk_rank r ON r.user_id=a.id WHERE a.id=?').bind(uid).first();
  return r ? r.n : '?';
}
// Hàm thuần (không đụng DB): áp yêu cầu đồng bộ của 1 thành viên lên trạng thái dùng chung của bang
function applySync(st, b, isLeader, name, now) {
  const out = { mineAdd: 0, pushed: false, flags: [] };
  const cur = b.cur || {}, base = b.base || {};
  for (const k of ['bank', 'xu', 'pres']) {
    let d = Math.trunc(num(cur[k]) - num(base[k]));
    if (k === 'pres' && !isLeader && d > 0) d = 0;                       // uy danh chỉ tăng khi giáo chủ chi tiêu
    if (d > SYNC_LIM[k]) { out.flags.push(k); d = 0; }
    st[k] = Math.max(0, Math.floor(num(st[k]) + d));
  }
  const dm = Math.trunc(num(cur.mine) - num(base.mine));
  if (dm > 0) out.mineAdd = Math.min(dm, SYNC_LIM.mine);
  if (isLeader && b.sh && typeof b.sh === 'object' && JSON.stringify(b.sh).length <= 60000) { st.shared = b.sh; st.sver = (st.sver || 0) + 1; out.pushed = true; }
  if (Array.isArray(b.log)) b.log.slice(0, 10).forEach((x) => { st.log.unshift(String(x).split('Bạn').join(name).slice(0, 140)); });
  st.log = st.log.slice(0, 30);
  // lì xì: gộp theo id, lượt mở gộp theo tên
  const fix = (s) => String(s == null ? '' : s).split('Bạn').join(name).slice(0, 40);
  const cap = (v, m) => Math.min(m, Math.max(0, Math.floor(num(v))));
  let lxCh = false;
  if (Array.isArray(b.lx)) b.lx.slice(0, 60).forEach((e) => {
    if (!e || typeof e.id !== 'string' || e.id.length > 40) return;
    const got = (Array.isArray(e.got) ? e.got : []).slice(0, 20).map((x) => ({ n: fix(x && x.n), a: cap(x && x.a, 1e6), t: num(x && x.t) }));
    const ex = st.lx.find((y) => y.id === e.id);
    if (!ex) {
      const amts = (Array.isArray(e.amts) ? e.amts : []).slice(0, 20).map((a) => cap(a, 1e6));
      if (!amts.length || amts.reduce((s, a) => s + a, 0) > 2e5) return;
      st.lx.push({ id: e.id, by: fix(e.by), src: fix(e.src), t: Math.min(now, num(e.t)) || now, amts, got });
      lxCh = true;
    } else got.forEach((x) => { if (ex.got.length < 20 && !ex.got.some((y) => y.n === x.n)) { ex.got.push(x); lxCh = true; } });
  });
  const keep = st.lx.filter((e) => now - e.t < 864e5).sort((a, b2) => b2.t - a.t).slice(0, 60);
  if (keep.length !== st.lx.length) lxCh = true;
  st.lx = keep;
  if (lxCh) st.lxv = (st.lxv || 0) + 1;
  // kho quà: ai cũng thêm được, chỉ giáo chủ xoá được
  let gwCh = false;
  // kho quà: chỉ nhận đúng 3 nguồn (Săn Boss / Vận Tiêu / Hạng N tuần), mỗi nguồn đúng loại + số lượng tối đa, và có ngân sách theo ngày/tuần của cả bang
  const q = st.gwq && typeof st.gwq === 'object' ? st.gwq : (st.gwq = { d: 0, gold: 0, cnt: 0, wk: 0, rk: 0 });
  const dayK = Math.floor((now + 25200000) / 864e5), wkK = Math.floor((dayK - 4) / 7);
  if (q.d !== dayK) { q.d = dayK; q.gold = 0; q.cnt = 0; }
  if (q.wk !== wkK) { q.wk = wkK; q.rk = 0; }
  if (Array.isArray(b.gwAdd)) b.gwAdd.slice(0, 50).forEach((it) => {
    if (!it || typeof it.uid !== 'string' || it.uid.length > 80 || st.gw.length >= 300 || st.gw.some((y) => y.uid === it.uid)) return;
    if (!['gold', 'stone', 'sao'].includes(it.t)) return;
    const src = String(it.src || '').slice(0, 40), rank = /^Hạng [123] tuần$/.test(src);
      if (src === 'Vận Tiêu') return;   // máy chủ tự bỏ vào kho (vtPay)
    if (!(rank || (src === 'Săn Boss' && it.t === 'stone') || (src === 'Vận Tiêu' && it.t === 'gold'))) { out.flags.push('gw'); return; }
    if (rank && (!isLeader || q.rk >= 12)) { out.flags.push('gw'); return; }
    const lim = it.t === 'gold' ? (rank ? 1e6 : 2e6) : (src === 'Săn Boss' ? 2 : 5);
    const n = Math.max(1, cap(it.n, lim));
    if (it.t === 'gold') { if (q.gold + n > 1e8) { out.flags.push('gw'); return; } q.gold += n; }
    else { if (q.cnt + n > 400) { out.flags.push('gw'); return; } q.cnt += n; }
    if (rank) q.rk++;
    st.gw.push({ uid: it.uid, t: it.t, id: typeof it.id === 'number' ? it.id : String(it.id == null ? '' : it.id).slice(0, 30), n, src, ts: num(it.ts) || now });
    gwCh = true;
  });
  if (isLeader && Array.isArray(b.gwDel) && b.gwDel.length) {
    const del = new Set(b.gwDel.slice(0, 100).map(String)), n0 = st.gw.length;
    st.gw = st.gw.filter((y) => !del.has(y.uid));
    if (st.gw.length !== n0) gwCh = true;
  }
  if (gwCh) st.gwv = (st.gwv || 0) + 1;
  return out;
}
async function guildSync(b, me, env) {
  const now = Date.now();
  for (let tries = 0; tries < 3; tries++) {
    const m = await env.DB.prepare('SELECT guild_id,role FROM tk_gmem WHERE user_id=?').bind(me.id).first();
    if (!m) return J({ ok: true, guild: null });
    const g = await env.DB.prepare('SELECT id,name,icon_k,icon_i,state,COALESCE(rev,0) AS rev FROM tk_guilds WHERE id=?').bind(m.guild_id).first();
    if (!g) return J({ ok: true, guild: null });
    let st; try { st = Object.assign(newGState(), JSON.parse(g.state || '{}')); } catch (e) { st = newGState(); }
    ['log', 'lx', 'gw'].forEach((k) => { if (!Array.isArray(st[k])) st[k] = []; });
    const name = await nameOfUser(env, me.id);
    // [NHÓM 2] tăng quỹ / đồng tím / uy danh / cống hiến / cấp chỉ đi qua /guild/spend
    const cheat = [], cur = Object.assign({}, b.cur), base = sv2Obj(b.base);
    for (const k of ['bank', 'pres']) if (num(cur[k]) > num(base[k])) { cheat.push(k); if (sv2Block(env)) cur[k] = base[k]; }
    // đồng tím + cống hiến còn được cộng từ hoạt động (vận tiêu, boss, PK...) → cho phép tới G_ACT_DAY mỗi người mỗi ngày
    const day = Math.floor((now + 25200000) / 864e5);
    if (!st.actq || st.actq.d !== day) st.actq = { d: day, u: {} };
    const used = st.actq.u[me.id] || (st.actq.u[me.id] = [0, 0]);
    ['xu', 'mine'].forEach((k, i) => {
      const up = Math.trunc(num(cur[k]) - num(base[k]));
      if (up <= 0) return;
      const ok = Math.max(0, Math.min(up, G_ACT_DAY - used[i]));
      used[i] += ok;
      if (ok < up) { cheat.push(k); if (sv2Block(env)) cur[k] = num(base[k]) + ok; }
    });
    let sh = b.sh;
    if (m.role === 'chu' && sh && typeof sh === 'object') {
      sh = JSON.parse(JSON.stringify(sh));
      const fl = guildClampShared(st.shared, sh);
      if (fl.length) { cheat.push(...fl); if (!sv2Block(env)) sh = b.sh; }
    }
    const out = applySync(st, Object.assign({}, b, { cur, sh }), m.role === 'chu', name, now);
    out.flags.push(...cheat);
    if (cheat.length && sv2Block(env) && sh !== b.sh) out.pushed = false;   // trả bản đúng về cho máy giáo chủ
    const lvl = lvlOf(st);
    const u = await env.DB.prepare('UPDATE tk_guilds SET state=?,pres=?,lvl=?,rev=COALESCE(rev,0)+1 WHERE id=? AND COALESCE(rev,0)=?').bind(JSON.stringify(st), st.pres, lvl, g.id, g.rev).run();
    if (!u.meta || u.meta.changes !== 1) continue;   // có người vừa ghi cùng lúc → đọc lại và làm lại
    if (out.flags.length) { await ensureFlags(env); for (const k of out.flags) await env.DB.prepare('INSERT INTO tk_flags(user_id,kind,before,after,allowed,created) VALUES(?,?,?,?,?,?)').bind(me.id, 'g_' + k, 0, 0, 0, now).run(); }
    const lv = Math.min(9999, Math.max(1, Math.floor(num(b.lv)) || 1));
    await env.DB.prepare('UPDATE tk_gmem SET contrib=COALESCE(contrib,0)+?,seen=?,lv=? WHERE user_id=?').bind(out.mineAdd, now, lv, me.id).run();
    const mem = await env.DB.prepare("SELECT m.user_id,m.role,COALESCE(m.contrib,0) AS c,COALESCE(m.seen,0) AS seen,COALESCE(m.lv,1) AS lv,COALESCE(r.name,a.username) AS n FROM tk_gmem m JOIN tk_accounts a ON a.id=m.user_id LEFT JOIN tk_rank r ON r.user_id=m.user_id WHERE m.guild_id=? ORDER BY CASE m.role WHEN 'chu' THEN 0 ELSE 1 END,m.joined LIMIT 100").bind(g.id).all();
    const members = (mem.results || []).map((x) => ({ n: x.n, r: x.role, c: x.c, lv: x.lv, on: now - x.seen < 150000 ? 1 : 0, ago: Math.max(1, Math.floor((now - x.seen) / 60000)), me: x.user_id === me.id }));
    const mine = (members.find((x) => x.me) || {}).c || 0;
    const gf = await env.DB.prepare('SELECT id,item FROM tk_ggift WHERE user_id=? AND claimed IS NULL ORDER BY id LIMIT 10').bind(me.id).all();
    const gifts = [];
    for (const x of gf.results || []) { try { gifts.push(JSON.parse(x.item)); } catch (e) {} }
    if ((gf.results || []).length) { const ids = gf.results.map((x) => x.id); await env.DB.prepare('UPDATE tk_ggift SET claimed=? WHERE id IN (' + ids.map(() => '?').join(',') + ')').bind(now, ...ids).run();
      // [BƯỚC 3] quà bang giao cho máy khách tự cộng → ghi sổ hợp lệ để /save không cắt oan (vàng: sổ vàng · đá/sao: sổ đá-sao máy chủ đã cấp)
      try { await ensureCredits(env); await ensureSv(env); for (const it of gifts) { const n = Math.max(0, Math.min(1e9, Math.floor(Number(it && it.n) || 0))); if (!n) continue; if (it.t === 'gold') await rwCredit(env, me.id, 'gold', n, 'guildgift'); else if (it.t === 'stone' || it.t === 'sao') await svGrant(env, me.id, n); } } catch (e) { /* không chặn nhận quà */ }
    }
    const rk = await env.DB.prepare('SELECT COUNT(*)+1 AS n FROM tk_guilds WHERE COALESCE(pres,0)>?').bind(st.pres).first();
    const resp = { ok: true, me: name, role: m.role, guild: { id: g.id, name: g.name, icon: { k: g.icon_k, i: g.icon_i }, count: members.length, lvl, cap: 40 + 10 * lvl },
      bank: st.bank, xu: st.xu, pres: st.pres, mine, sver: st.sver, log: st.log, rank: rk ? rk.n : 0, members, gifts, lxv: st.lxv, gwv: st.gwv };
    if (st.shared && st.sver !== num(b.shv) && !out.pushed) resp.shared = st.shared;
    if (st.lxv !== num(b.lxv)) resp.lx = st.lx;
    if (st.gwv !== num(b.gwv)) resp.gw = st.gw;
    return J(resp);
  }
  return J({ ok: false, err: 'Máy chủ bận, thử lại' });
}
async function guildGift(b, me, env) {
  const m = await env.DB.prepare('SELECT guild_id,role FROM tk_gmem WHERE user_id=?').bind(me.id).first();
  if (!m || m.role !== 'chu') return J({ ok: false, err: 'Chỉ Giáo Chủ mới được phát quà' });
  const to = String(b.to || '').trim().slice(0, 30), it = b.item || {};
  if (!to || !['gold', 'stone', 'sao'].includes(it.t)) return J({ ok: false, err: 'Quà không hợp lệ' });
  const t = await env.DB.prepare('SELECT m2.user_id FROM tk_gmem m2 JOIN tk_accounts a ON a.id=m2.user_id LEFT JOIN tk_rank r ON r.user_id=m2.user_id WHERE m2.guild_id=? AND COALESCE(r.name,a.username)=? LIMIT 1').bind(m.guild_id, to).first();
  if (!t) return J({ ok: false, err: 'Người này không ở trong bang' });
  const day = await env.DB.prepare('SELECT COUNT(*) AS n FROM tk_ggift WHERE guild_id=? AND created>?').bind(m.guild_id, Date.now() - 864e5).first();
  if (day && day.n >= 60) return J({ ok: false, err: 'Hôm nay bang đã phát quá nhiều quà' });
  const item = { t: it.t, id: typeof it.id === 'number' ? it.id : String(it.id == null ? '' : it.id).slice(0, 30), n: Math.max(1, Math.min(it.t === 'gold' ? 2e6 : 50, Math.floor(num(it.n)))) };
  // quà phải có THẬT trong kho bang trên máy chủ: trừ khỏi kho rồi mới phát (không tự bịa quà)
  let taken = false;
  for (let tries = 0; tries < 3 && !taken; tries++) {
    const g = await env.DB.prepare('SELECT state,COALESCE(rev,0) AS rev FROM tk_guilds WHERE id=?').bind(m.guild_id).first();
    if (!g) return J({ ok: false, err: 'Không tìm thấy bang' });
    let st; try { st = Object.assign(newGState(), JSON.parse(g.state || '{}')); } catch (e) { st = newGState(); }
    if (!Array.isArray(st.gw)) st.gw = [];
    const ix = st.gw.findIndex((y) => y.t === item.t && String(y.id) === String(item.id) && num(y.n) >= item.n);
    if (ix < 0) return J({ ok: false, err: 'Quà chưa đồng bộ lên máy chủ, hãy thử lại sau vài giây' });
    if (num(st.gw[ix].n) === item.n) st.gw.splice(ix, 1); else st.gw[ix].n = num(st.gw[ix].n) - item.n;
    st.gwv = (st.gwv || 0) + 1;
    const u = await env.DB.prepare('UPDATE tk_guilds SET state=?,rev=COALESCE(rev,0)+1 WHERE id=? AND COALESCE(rev,0)=?').bind(JSON.stringify(st), m.guild_id, g.rev).run();
    if (u.meta && u.meta.changes === 1) taken = true;
  }
  if (!taken) return J({ ok: false, err: 'Máy chủ bận, thử lại' });
  await env.DB.prepare('INSERT INTO tk_ggift(guild_id,user_id,item,by_name,created) VALUES(?,?,?,?,?)').bind(m.guild_id, t.user_id, JSON.stringify(item), await nameOfUser(env, me.id), Date.now()).run();
  return J({ ok: true });
}
async function guildTop(me, env) {
  const r = await env.DB.prepare('SELECT g.id,g.name,g.icon_k,g.icon_i,COALESCE(g.pres,0) AS p,COALESCE(g.lvl,1) AS lvl FROM tk_guilds g ORDER BY p DESC,g.id LIMIT 50').all();
  const mm = await env.DB.prepare('SELECT guild_id FROM tk_gmem WHERE user_id=?').bind(me.id).first();
  const mid = mm ? mm.guild_id : -1;
  const list = (r.results || []).map((x) => ({ id: x.id, n: x.name, icon: { k: x.icon_k, i: x.icon_i }, lv: x.lvl, p: x.p, me: x.id === mid }));
  if (mid > 0 && !list.some((x) => x.me)) {
    const g = await env.DB.prepare('SELECT id,name,icon_k,icon_i,COALESCE(pres,0) AS p,COALESCE(lvl,1) AS lvl FROM tk_guilds WHERE id=?').bind(mid).first();
    if (g) { const k = await env.DB.prepare('SELECT COUNT(*)+1 AS n FROM tk_guilds WHERE COALESCE(pres,0)>?').bind(g.p).first(); list.push({ id: g.id, n: g.name, icon: { k: g.icon_k, i: g.icon_i }, lv: g.lvl, p: g.p, me: true, rank: k ? k.n : 0 }); }
  }
  return J({ ok: true, list });
}
async function guildSearch2(b, env) {
  const raw = String(b.q || '').trim().slice(0, 30);
  const nq = gnorm(raw).replace(/[%_]/g, ''), idq = raw.replace(/^#/, '').trim();
  const r = await env.DB.prepare("SELECT g.id,g.name,g.icon_k,g.icon_i,COALESCE(g.lvl,1) AS lvl,(SELECT COUNT(*) FROM tk_gmem m WHERE m.guild_id=g.id) AS cnt FROM tk_guilds g WHERE (?1='' OR g.norm LIKE '%'||?1||'%' OR CAST(g.id AS TEXT)=?2) ORDER BY cnt DESC,g.id LIMIT 15").bind(nq, idq).all();
  return J({ ok: true, list: (r.results || []).map((x) => ({ id: x.id, name: x.name, icon: { k: x.icon_k, i: x.icon_i }, count: x.cnt, cap: 40 + 10 * x.lvl })) });
}
async function guildRoute2(path, b, me, env) {
  await ensureGuild2(env);
  if (path === '/guild/sync') return guildSync(b, me, env);
  if (path === '/guild/spend') return guildSpend(b, me, env);
  if (path === '/guild/gift') return guildGift(b, me, env);
  if (path === '/guild/top') return guildTop(me, env);
  if (path === '/guild/search') return guildSearch2(b, env);
  if (path === '/guild/join') {   // sức chứa theo cấp bang: 40 + 10 × cấp
    const g = await env.DB.prepare('SELECT COALESCE(lvl,1) AS lvl,(SELECT COUNT(*) FROM tk_gmem m WHERE m.guild_id=tk_guilds.id) AS cnt FROM tk_guilds WHERE id=?').bind(Math.floor(num(b.id))).first();
    if (g && g.cnt >= 40 + 10 * g.lvl) return J({ ok: false, err: 'Bang đã đầy thành viên' });
  }
  return guildRoute(path, b, me, env);
}

/* ═════ NGƯỜI CHƠI TRÊN BẢN ĐỒ ═════ */
let posReady = null;
function ensurePos(env) {
  if (!posReady) posReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_pos(user_id INTEGER PRIMARY KEY,map TEXT,x REAL,y REAL,lv INTEGER,cls TEXT,seen INTEGER)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_pos_m ON tk_pos(map,seen)').run();
    // [BOSS THẾ GIỚI] thêm cột tấn công để tính "người mạnh nhất map" (chỉ sửa đúng chỗ này, KHÔNG xoá/viết lại code khác)
    try { await env.DB.prepare('ALTER TABLE tk_pos ADD COLUMN atk REAL DEFAULT 0').run(); } catch (e) {}
  })().catch((e) => { posReady = null; throw e; });
  return posReady;
}
const SHARED_MAP = /^(main|mp:act-[a-z0-9]{1,8})$/;   // [MỤC 7] map có hiện người chơi khác: map chính + các map hoạt động (Trường Sa, Hoàng Sa ...). Muốn thêm map: sửa biểu thức này VÀ SHARED_MAP trong server.js + SHARED trong index.html
async function mapSync(b, me, env) {
  await ensurePos(env);
  const now = Date.now(), m = String(b.m || '').slice(0, 20);
  if (!m) { await env.DB.prepare('DELETE FROM tk_pos WHERE user_id=?').bind(me.id).run(); return J({ ok: true, list: [], top: 0 }); }
  if (!SHARED_MAP.test(m)) return J({ ok: true, list: [], top: 0 });         // chỉ các map trong SHARED_MAP
  const nn = (v) => { v = Number(v); return Number.isFinite(v) ? v : 0; };
  const POS_MAX = 2e5;   // [SỬA] trần toạ độ: bản đồ game rộng hơn nhiều so với 1e4 cũ (làng ở khoảng x14500,y75050) nên trước đây mọi người bị kẹp về cùng 1 điểm và không thấy nhau
  const x = Math.max(0, Math.min(POS_MAX, nn(b.x))), y = Math.max(0, Math.min(POS_MAX, nn(b.y)));
  const lv = Math.min(9999, Math.max(1, Math.floor(nn(b.lv)) || 1));
  const cls = String(b.c || '').replace(/[^a-z0-9-]/g, '').slice(0, 12);
  // [BOSS THẾ GIỚI] tấn công người chơi gửi lên (b.a); ép không vượt WB_ATK_MULT × tấn công gốc trong gói lưu (nếu có) để chặn gửi số ảo
  const WB_ATK_MULT = 50;
  let atk = Math.max(0, Math.min(1e12, nn(b.a)));
  try { await ensureRank(env); const rk = await env.DB.prepare('SELECT atk FROM tk_rank WHERE user_id=?').bind(me.id).first(); const sa = rk ? Number(rk.atk) || 0 : 0; if (sa > 0 && !AC_OFF) atk = Math.min(atk, sa * WB_ATK_MULT); } catch (e) {}
  await env.DB.prepare('INSERT INTO tk_pos(user_id,map,x,y,lv,cls,seen,atk) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET map=excluded.map,x=excluded.x,y=excluded.y,lv=excluded.lv,cls=excluded.cls,seen=excluded.seen,atk=excluded.atk').bind(me.id, m, x, y, lv, cls, now, atk).run();
  // [ĐỒNG BỘ NGOẠI HÌNH · đường dự phòng] thú cưỡi (rd), thú cưng (pt), da thú cưng (pk)
  if (!env.__posLook) { for (const col of ['rd', 'pt', 'pk']) { try { await env.DB.prepare('ALTER TABLE tk_pos ADD COLUMN ' + col + ' TEXT').run(); } catch (e) { /* đã có cột */ } } env.__posLook = 1; }
  if (!b.nl) { const id = (v) => String(v || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 24); await env.DB.prepare('UPDATE tk_pos SET rd=?,pt=?,pk=? WHERE user_id=?').bind(id(b.rd), id(b.pt), id(b.pk), me.id).run(); }
  if (Math.random() < 0.02) await env.DB.prepare('DELETE FROM tk_pos WHERE seen<?').bind(now - 6e5).run();   // dọn người đã thoát
  if (b.nl) {   /* [MÁY CHỦ ĐẨY VỊ TRÍ] server.js tự ghi vị trí thay máy khách và đã đẩy danh sách qua /live → chỉ cần tấn công cao nhất map */
    let top0 = 0;
    try { const tr = await env.DB.prepare('SELECT MAX(atk) AS a FROM tk_pos WHERE map=? AND seen>?').bind(m, now - 20000).first(); top0 = tr ? Math.round(Number(tr.a) || 0) : 0; } catch (e) {}
    return J({ ok: true, top: top0 });
  }
  const r = await env.DB.prepare('SELECT p.x,p.y,p.lv,p.cls,p.rd,p.pt,p.pk,COALESCE(r.name,a.username) AS n,(SELECT g.name FROM tk_gmem gm JOIN tk_guilds g ON g.id=gm.guild_id WHERE gm.user_id=p.user_id) AS g,(SELECT g.icon_k||char(58)||g.icon_i FROM tk_gmem gm JOIN tk_guilds g ON g.id=gm.guild_id WHERE gm.user_id=p.user_id) AS gi FROM tk_pos p JOIN tk_accounts a ON a.id=p.user_id LEFT JOIN tk_rank r ON r.user_id=p.user_id WHERE p.map=? AND p.seen>? AND p.user_id<>? ORDER BY (p.x-?)*(p.x-?)+(p.y-?)*(p.y-?) LIMIT 500').bind(m, now - 45000, me.id, x, x, y, y).all();   /* [GIẢM GỌI] 45 giây (trước 9): máy ở nền chỉ báo 20 giây/lần; ai rớt mạng thì server.js xoá khỏi bản đồ ngay */   // mọi người cùng map (trần an toàn 500, sắp theo khoảng cách thật cả x lẫn y)
  // [BOSS THẾ GIỚI] tấn công CAO NHẤT trong mọi người đang ở map chính (kể cả mình, đã đồng bộ trong 20 giây) → client tính boss = 80% số này
  let top = 0;
  try { const tr = await env.DB.prepare('SELECT MAX(atk) AS a FROM tk_pos WHERE map=? AND seen>?').bind(m, now - 20000).first(); top = tr ? Math.round(Number(tr.a) || 0) : 0; } catch (e) {}
  return J({ ok: true, top, list: (r.results || []).map((o) => ({ n: o.n, x: o.x, y: o.y, lv: o.lv, c: o.cls, g: o.g || '', gi: o.gi || '', rd: o.rd || '', pt: o.pt || '', pk: o.pk || '' })) });
}

/* ═════ LÔI ĐÀI ONLINE ═════ */
/* ═════ LƯỢT LÔI ĐÀI + LƯỢT PK 3v3 (máy chủ giữ số lượt, tính theo ngày/tháng giờ Việt Nam) ═════
   Số liệu khớp với game: PK 3v3 = LIM_D 10 trận/ngày · LIM_M 300 trận/tháng · Lôi đài = mỗi ngày 1 lượt vượt đủ BAC 5 ải theo thứ tự, có LIVES 2 mạng (thua 1 lần được đánh lại 1 lần, thua lần 2 là hết; vượt đủ 5 ải là hết lượt hôm nay).
   Muốn đổi: sửa các số trong LIM rồi deploy lại worker (nhớ sửa LIM_D / LIM_M / MAXRUN / LIVES trong game cho cùng số để hiển thị đúng). */
const LIM = { pkDay: 10, pkMonth: 1e9, pkMinMs: 15000, ldRuns: 1, ldLives: 2, ldBac: 5, ldMinMs: 4000, ldMaxMs: 15 * 60000 };
let limReady = null;
function ensureLim(env) {
  if (!limReady) limReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_pkl(user_id INTEGER PRIMARY KEY,d TEXT,u INTEGER NOT NULL DEFAULT 0,m TEXT,mu INTEGER NOT NULL DEFAULT 0,t INTEGER NOT NULL DEFAULT 0,pt TEXT)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_ldp(user_id INTEGER PRIMARY KEY,d TEXT,runs INTEGER NOT NULL DEFAULT 0,b INTEGER NOT NULL DEFAULT 0,bk INTEGER NOT NULL DEFAULT 0,bt INTEGER NOT NULL DEFAULT 0,lost INTEGER NOT NULL DEFAULT 0)').run();
    try { await env.DB.prepare('ALTER TABLE tk_ldp ADD COLUMN lost INTEGER NOT NULL DEFAULT 0').run(); } catch (e) { /* cột đã có */ }
  })().catch((e) => { limReady = null; throw e; });
  return limReady;
}
function limDay(now) { return new Date(now + 7 * 3600000).toISOString().slice(0, 10); }
async function ldRow(env, uid, day) {
  const r = await env.DB.prepare('SELECT d,runs,b,bk,bt,lost FROM tk_ldp WHERE user_id=?').bind(uid).first();
  if (!r || r.d !== day) return { d: day, runs: 0, b: 0, bk: 0, bt: 0, lost: 0 };   // sang ngày mới → làm lại từ đầu
  return r;
}
async function pkRow(env, uid, day) {
  const r = await env.DB.prepare('SELECT d,u,m,mu,t,pt FROM tk_pkl WHERE user_id=?').bind(uid).first() || { d: '', u: 0, m: '', mu: 0, t: 0, pt: '' };
  return { d: day, u: r.d === day ? r.u : 0, m: day.slice(0, 7), mu: r.m === day.slice(0, 7) ? r.mu : 0, t: r.t, pt: r.pt || '' };
}
// Lôi đài: mỗi ngày 1 lượt 5 ải, có 2 mạng. /ld/begin (vào ải k: còn mạng, chưa xong lượt, đúng thứ tự) → /ld/win (thắng ải k) hoặc /ld/lose (thua / hết giờ: mất 1 mạng).
// Vào ải mới khi ải trước chưa báo kết quả (thoát giữa chừng) = tính thua, mất 1 mạng.
async function ldRun(path, b, me, env) {
  await ensureLim(env);
  const now = Date.now(), day = limDay(now), uid = me.id;
  const k = rwInt(b.k, 1, LIM.ldBac), r = await ldRow(env, uid, day);
  const st = (x) => ({ runs: x.runs, b: x.b, lost: x.lost, lives: LIM.ldLives, max: LIM.ldRuns });
  const save = (x) => env.DB.prepare('INSERT INTO tk_ldp(user_id,d,runs,b,bk,bt,lost) VALUES(?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET d=excluded.d,runs=excluded.runs,b=excluded.b,bk=excluded.bk,bt=excluded.bt,lost=excluded.lost').bind(uid, day, x.runs, x.b, x.bk, x.bt, x.lost).run();
  if (path === '/ld/begin') {
    let x = { ...r };
    if (x.bk && x.runs < LIM.ldRuns && x.lost < LIM.ldLives) { x.lost++; x.bk = 0; }   // bỏ dở ải trước → mất 1 mạng
    if (x.runs >= LIM.ldRuns) { await save(x); return J({ ok: false, err: 'Hôm nay bạn đã hoàn thành Lôi Đài, mai quay lại nhé', ...st(x) }); }
    if (x.lost >= LIM.ldLives) { await save(x); return J({ ok: false, err: 'Bạn đã hết mạng Lôi Đài hôm nay (0/' + LIM.ldLives + ')', ...st(x) }); }
    if (k !== x.b + 1) { await save(x); return J({ ok: false, err: 'Hãy vượt các ải theo thứ tự từ dưới lên (ải ' + (x.b + 1) + ')', ...st(x) }); }
    x.bk = k; x.bt = now; await save(x);
    return J({ ok: true, ...st(x) });
  }
  if (path === '/ld/lose') {
    if (r.bk !== k) return J({ ok: true, ...st(r) });   // không có ải đang đánh → không trừ gì
    const u = await env.DB.prepare('UPDATE tk_ldp SET lost=lost+1,bk=0 WHERE user_id=? AND d=? AND bk=?').bind(uid, day, k).run();
    const x = { ...r, lost: r.lost + ((u.meta && u.meta.changes === 1) ? 1 : 0), bk: 0 };
    return J({ ok: true, ...st(x) });
  }
  // /ld/win
  if (r.bk !== k || r.runs >= LIM.ldRuns || r.lost >= LIM.ldLives || k !== r.b + 1) return J({ ok: false, err: 'Máy chủ chưa ghi nhận bạn vào ải này', ...st(r) });
  const el = now - r.bt;
  if (el < LIM.ldMinMs) return J({ ok: false, err: 'Thắng ải quá nhanh, không hợp lệ', ...st(r) });
  if (el > LIM.ldMaxMs) return J({ ok: false, err: 'Ải đã hết hạn, hãy vào lại', ...st(r) });
  const done = k >= LIM.ldBac, nb = done ? 0 : k, nr = r.runs + (done ? 1 : 0);
  const u = await env.DB.prepare('UPDATE tk_ldp SET b=?,runs=?,bk=0 WHERE user_id=? AND d=? AND bk=?').bind(nb, nr, uid, day, k).run();
  if (!u.meta || u.meta.changes !== 1) return J({ ok: false, err: 'Ải này đã được ghi nhận rồi', ...st(r) });   // gọi trùng → không thưởng 2 lần
  if (done) await hdAdd(env, uid, 10, 'ld', 2);   // [NĂNG ĐỘNG] xong 1 lượt Lôi Đài (máy chủ xác nhận) +10, tối đa 2 lần / ngày
  // [LÔI ĐÀI · MÁY CHỦ TỰ TÍNH] rương ải k: vàng + đá thú cưỡi do máy chủ ghi sổ hợp lệ (khớp GOLD_STEP / STONE_STEP trong game). Muốn đổi: sửa RW_LD ở đây VÀ trong game.
  const ldGold = RW_LD.gold * k, ldStone = RW_LD.stone * k;
  await rwCredit(env, uid, 'gold', ldGold, 'loidai');
  await mtGrant(env, uid, ldStone, 0);
  return J({ ok: true, ...st({ ...r, runs: nr, b: nb }), done: done ? 1 : 0, gold: ldGold, stone: ldStone });
}
async function limRoute(path, b, me, env) {
  await ensureLim(env);
  const now = Date.now(), day = limDay(now), uid = me.id;
  if (path === '/lim/status') {
    const p = await pkRow(env, uid, day), l = await ldRow(env, uid, day);
    return J({ ok: true, day, pk: { u: p.u, mu: p.mu, dMax: LIM.pkDay, mMax: LIM.pkMonth }, ld: { runs: l.runs, b: l.b, lost: l.lost, lives: LIM.ldLives, max: LIM.ldRuns } });
  }
  if (path === '/pk/end') {   // báo hết 1 trận PK 3v3 → máy chủ tự cộng lượt ngày + tháng (chống báo dồn: cách nhau tối thiểu pkMinMs)
    const p = await pkRow(env, uid, day);
    if (p.u >= LIM.pkDay || p.mu >= LIM.pkMonth) return J({ ok: false, err: p.u >= LIM.pkDay ? 'Hôm nay đã hết lượt thi đấu' : 'Tháng này đã hết lượt thi đấu', u: p.u, mu: p.mu });
    if (now - p.t < LIM.pkMinMs) return J({ ok: false, err: 'Báo kết quả quá nhanh', u: p.u, mu: p.mu });
    const first = p.pt !== day ? 1 : 0, u = p.u + 1, mu = p.mu + 1;
    await env.DB.prepare('INSERT INTO tk_pkl(user_id,d,u,m,mu,t,pt) VALUES(?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET d=excluded.d,u=excluded.u,m=excluded.m,mu=excluded.mu,t=excluded.t,pt=excluded.pt').bind(uid, day, u, day.slice(0, 7), mu, now, day).run();
    if (first) await hdAdd(env, uid, 10, 'pk', 1);   // [NĂNG ĐỘNG] PK 3v3 +10, 1 lần / ngày
    return J({ ok: true, u, mu, first });
  }
  return J({ ok: false, err: 'Không có đường dẫn này' }, 404);
}

let ldReady = null;
function ensureLd(env) {
  if (!ldReady) ldReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_ld(user_id INTEGER PRIMARY KEY,pow REAL,seen INTEGER)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_ld_p ON tk_ld(pow)').run();
  })().catch((e) => { ldReady = null; throw e; });
  return ldReady;
}
async function ldRoute(path, b, me, env) {
  await ensureLd(env);
  if (path === '/ld/begin' || path === '/ld/win' || path === '/ld/lose') return ldRun(path, b, me, env);
  if (path !== '/ld/opps') return J({ ok: false });
  const now = Date.now(), nn = (v) => { v = Number(v); return Number.isFinite(v) ? v : 0; };
  const pow = Math.max(0, Math.min(1e12, nn(b.pow)));
  await env.DB.prepare('INSERT INTO tk_ld(user_id,pow,seen) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET pow=excluded.pow,seen=excluded.seen').bind(me.id, pow, now).run();
  // người chơi thật có sức mạnh sát nhất, hoạt động trong 14 ngày; xáo trộn nhẹ bằng cách lấy 12 người rồi chọn ngẫu nhiên 5
  const r = await env.DB.prepare('SELECT COALESCE(r.name,a.username) AS n,l.pow AS pow,r.cls AS cls FROM tk_ld l JOIN tk_accounts a ON a.id=l.user_id LEFT JOIN tk_rank r ON r.user_id=l.user_id WHERE l.user_id<>? AND l.pow>0 AND l.seen>? ORDER BY ABS(l.pow-?) LIMIT 12').bind(me.id, now - 12096e5, pow).all();
  const a = (r.results || []).map((o) => ({ n: o.n, pow: o.pow, id: o.n, c: o.cls || '' }));
  for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; }
  return J({ ok: true, opps: a.slice(0, 5) });
}

/* ═════ THÁCH ĐẤU PK ═════ */
let duelReady = null;
function ensureDuel(env) {
  if (!duelReady) duelReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_duel(id INTEGER PRIMARY KEY AUTOINCREMENT,a INTEGER,b INTEGER,bet INTEGER,st TEXT,win INTEGER,t0 INTEGER,t1 INTEGER)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_duel_b ON tk_duel(b,st)').run();
    // PvP thật: máu 2 bên (tỉ lệ 0..1) + vị trí/đòn đánh mới nhất của mỗi bên (giống cừu sát)
    for (const col of ['ha REAL DEFAULT 1', 'hb REAL DEFAULT 1', 'sa TEXT', 'sb TEXT', 'ta INTEGER DEFAULT 0', 'tb INTEGER DEFAULT 0', 'ma REAL DEFAULT 0', 'mb REAL DEFAULT 0', 'pa INTEGER DEFAULT 0', 'pb INTEGER DEFAULT 0', 'ca INTEGER DEFAULT 0', 'cb INTEGER DEFAULT 0']) {
      try { await env.DB.prepare('ALTER TABLE tk_duel ADD COLUMN ' + col).run(); } catch (e) { /* đã có cột */ }
    }
  })().catch((e) => { duelReady = null; throw e; });
  return duelReady;
}
const duelRkCache = new Map();
async function duelRoute(path, b, me, env) {
  await ensureDuel(env); await ensurePos(env);
  const DB = env.DB, now = Date.now(), did = Math.floor(Number(b.did)) || 0;
  const mine = () => DB.prepare('SELECT * FROM tk_duel WHERE id=? AND (a=? OR b=?)').bind(did, me.id, me.id).first();

  if (path === '/duel/stake') return duelStake(env, me.id, did);
  if (path === '/duel/claim') return duelClaim(env, me.id, did);
  if ((path === '/duel/challenge' || path === '/duel/accept') && !b.sv && sv2Block(env)) return J({ ok: false, err: 'Hãy tải lại trang để cập nhật game' });
  if (path === '/duel/challenge') {
    const to = String(b.to || '').slice(0, 40), bet = [1000, 10000, 100000].includes(Number(b.bet)) ? Number(b.bet) : 0;
    if (!to || !bet) return J({ ok: false, err: 'Dữ liệu không hợp lệ' });
    const u = await DB.prepare('SELECT a.id FROM tk_accounts a LEFT JOIN tk_rank r ON r.user_id=a.id WHERE COALESCE(r.name,a.username)=? LIMIT 1').bind(to).first();
    if (!u || u.id === me.id) return J({ ok: false, err: 'Không tìm thấy người chơi' });
    // [NHÂN VẬT MÁY] không có vàng → từ chối lời mời PK ngay
    if (await DB.prepare("SELECT id FROM tk_accounts WHERE id=? AND hash='!'").bind(u.id).first()) return J({ ok: false, err: to + ' không có vàng nên không chấp nhận PK' });
    const busy = await DB.prepare("SELECT id FROM tk_duel WHERE ((st='wait' AND t0>?) OR (st='fight' AND t1>?)) AND (a IN(?,?) OR b IN(?,?)) LIMIT 1").bind(now - 17000, now - 240000, me.id, u.id, me.id, u.id).first();
    if (busy) return J({ ok: false, err: 'Một trong hai người đang bận thách đấu' });
    const r = await DB.prepare("INSERT INTO tk_duel(a,b,bet,st,win,t0,t1) VALUES(?,?,?,'wait',0,?,?)").bind(me.id, u.id, bet, now, now).run();
    return J({ ok: true, did: r.meta.last_row_id });
  }
  if (path === '/duel/idle') {                       // lời mời đến
    const r = await DB.prepare("SELECT d.id,d.bet,COALESCE(rk.name,a.username) AS n,p.lv AS lv FROM tk_duel d JOIN tk_accounts a ON a.id=d.a LEFT JOIN tk_rank rk ON rk.user_id=d.a LEFT JOIN tk_pos p ON p.user_id=d.a WHERE d.b=? AND d.st='wait' AND d.t0>? ORDER BY d.id DESC LIMIT 1").bind(me.id, now - 13000).first();
    const c = await DB.prepare("SELECT id FROM tk_duel WHERE ((a=? AND pa=1 AND COALESCE(ca,0)=0) OR (b=? AND pb=1 AND COALESCE(cb,0)=0)) AND (st IN ('done','void','cancel','decline') OR (st='fight' AND t1<?)) LIMIT 1").bind(me.id, me.id, now - 240000).first();
    return J({ ok: true, inv: r ? { did: r.id, from: r.n, bet: r.bet, lv: r.lv || 1 } : null, claim: c ? 1 : 0 });
  }
  if (path === '/duel/accept') {
    const r = await DB.prepare("UPDATE tk_duel SET st='fight',t1=? WHERE id=? AND b=? AND st='wait' AND t0>?").bind(now, did, me.id, now - 16000).run();
    return J({ ok: !!(r.meta && r.meta.changes) });
  }
  if (path === '/duel/decline') {
    await DB.prepare("UPDATE tk_duel SET st='decline' WHERE id=? AND b=? AND st='wait'").bind(did, me.id).run();
    return J({ ok: true });
  }
  if (path === '/duel/cancel') {                      // người mời hủy / hết 15 giây (kể cả vừa kịp nhận → đối phương được hoàn cược)
    await DB.prepare("UPDATE tk_duel SET st='cancel',t1=? WHERE id=? AND a=? AND st IN('wait','fight')").bind(now, did, me.id).run();
    return J({ ok: true });
  }
  if (path === '/duel/poll') {
    let d = await mine(); if (!d) return J({ ok: false });
    if (d.st === 'wait' && d.t0 < now - 17000) { await DB.prepare("UPDATE tk_duel SET st='cancel' WHERE id=? AND st='wait'").bind(did).run(); d.st = 'cancel'; }
    if (d.st === 'fight' && d.t1 < now - 240000) { await DB.prepare("UPDATE tk_duel SET st='void' WHERE id=? AND st='fight'").bind(did).run(); d.st = 'void'; }
    return J({ ok: true, st: d.st, win: d.st === 'done' ? (d.win === me.id ? 1 : 0) : -1 });
  }
  if (path === '/duel/sync') {                        // PvP thật: đồng bộ vị trí + đòn đánh + sát thương (gọi ~4 lần/giây), máy chủ giữ máu 2 bên và tự quyết thắng/thua
    let d = await mine(); if (!d) return J({ ok: false });
    if (d.st === 'fight' && d.t1 < now - 240000) { await DB.prepare("UPDATE tk_duel SET st='void' WHERE id=? AND st='fight'").bind(did).run(); d.st = 'void'; }
    const isA = d.a === me.id, num = (v, lo, hi) => { v = Number(v); return Number.isFinite(v) ? Math.max(lo, Math.min(hi, v)) : 0; };
    // trận đặt cọc: đòn đánh chỉ được tính khi CẢ HAI đã đặt cọc; quá 15 giây mà một bên chưa đặt → hủy, hoàn cọc
    const waitStake = (d.pa || d.pb) && !(d.pa && d.pb);
    if (d.st === 'fight' && waitStake && d.t1 < now - 15000) { await DB.prepare("UPDATE tk_duel SET st='void' WHERE id=? AND st='fight'").bind(did).run(); d.st = 'void'; }
    if (d.st === 'fight' && !waitStake) {
      /* [MÁY CHỦ TỰ TÍNH · PK THÁCH ĐẤU] không còn nhận sát thương / máu do máy khách báo */
      const oid = isA ? d.b : d.a;
      const dmg = await pvpFrac(env, me.id, oid, b, now);
      const myMax = Math.max(1, (await pk3Stats(env, me.id, now)).mx);
      const st = [Math.round(num(b.x, -100, 200000)), Math.round(num(b.y, -100, 200000)), num(b.fl, 0, 1) ? 1 : 0, Math.floor(num(b.n, 0, 1e9))].join('|');
      const hp0 = (isA ? d.ha : d.hb) == null ? 1 : (isA ? d.ha : d.hb);
      const heal = await petHeal(env, me.id, hp0, now) + await bossHeal(env, me.id, b, hp0, now);
      if (heal) await DB.prepare('UPDATE tk_duel SET ' + (isA ? 'ha=MIN(1,COALESCE(ha,1)+?)' : 'hb=MIN(1,COALESCE(hb,1)+?)') + " WHERE id=? AND st='fight' AND " + (isA ? 'COALESCE(ha,1)' : 'COALESCE(hb,1)') + '>0').bind(heal, did).run();
      if (isA) await DB.prepare("UPDATE tk_duel SET hb=MAX(0,COALESCE(hb,1)-?),sa=?,ta=?,ma=? WHERE id=? AND st='fight'").bind(dmg, st, now, myMax, did).run();
      else await DB.prepare("UPDATE tk_duel SET ha=MAX(0,COALESCE(ha,1)-?),sb=?,tb=?,mb=? WHERE id=? AND st='fight'").bind(dmg, st, now, myMax, did).run();
      d = await mine();
      if (d.st === 'fight') {
        const oh0 = isA ? d.hb : d.ha, mh0 = isA ? d.ha : d.hb;
        if ((oh0 == null ? 1 : oh0) <= 0) { await DB.prepare("UPDATE tk_duel SET st='done',win=?,t1=? WHERE id=? AND st='fight'").bind(me.id, now, did).run(); d = await mine(); }
        else if ((mh0 == null ? 1 : mh0) <= 0) { const other = isA ? d.b : d.a; await DB.prepare("UPDATE tk_duel SET st='done',win=?,t1=? WHERE id=? AND st='fight'").bind(other, now, did).run(); d = await mine(); }
      }
    }
    const oh = isA ? d.hb : d.ha, mh = isA ? d.ha : d.hb, os = (isA ? d.sb : d.sa) || '';
    const p = os.split('|');
    const om = Number(isA ? d.mb : d.ma) || 0;
    return J({ ok: true, stun: stunLeft(me.id, now), st: d.st, win: d.st === 'done' ? (d.win === me.id ? 1 : 0) : -1, oh: oh == null ? 1 : oh, mh: mh == null ? 1 : mh, om,
      ox: p.length >= 4 ? +p[0] : null, oy: p.length >= 4 ? +p[1] : null, of: p.length >= 4 ? +p[2] : 0, on: p.length >= 4 ? +p[3] : null });
  }
  if (path === '/duel/end') {                         // trọng tài: ai báo trước thì chốt; gọi lại nhiều lần vẫn ra cùng kết quả
    let d = await mine(); if (!d) return J({ ok: false });
    if (d.st === 'fight') {
      const other = d.a === me.id ? d.b : d.a;
      const myPaid = !!(d.a === me.id ? d.pa : d.pb), staked = !!(d.pa || d.pb);
      // trận có đặt cọc: máy khách chỉ được TỰ NHẬN THUA; thắng phải do máy chủ thấy đối thủ hết máu (/duel/sync)
      if (b.out !== 'l' && ((b.out === 'v' && !myPaid) || staked || sv2Block(env))) {
        await DB.prepare("UPDATE tk_duel SET st='void',t1=? WHERE id=? AND st='fight'").bind(now, did).run();
      } else {
        const w = b.out === 'w' ? me.id : other;
        await DB.prepare("UPDATE tk_duel SET st='done',win=?,t1=? WHERE id=? AND st='fight'").bind(w, now, did).run();
      }
      d = await mine();
    }
    if (d.st === 'done') return J({ ok: true, win: d.win === me.id ? 1 : 0 });
    return J({ ok: true, win: -1 });                  // đã hủy/void → client hoàn cược
  }
  return J({ ok: false });
}

/* ═════ CỪU SÁT (v16) ═════
   Không cần đối phương đồng ý, không cược: người cừu sát (a) gọi /cs/start → hàng 'fight' trong tk_cs; người bị cừu sát (b) nhận qua /cs/idle (hỏi mỗi ~3 giây)
   và cũng lên tên đỏ. Phí 10.000 vàng: máy khách trừ, MÁY CHỦ KIỂM ĐỦ VÀNG trước khi cho bắt đầu (v17). v18: /cs/sync đồng bộ vị trí + đòn đánh, máy chủ giữ máu 2 bên và tự quyết thắng/thua. Máu 2 bên do MÁY CHỦ tự tính từ chỉ số thật (xem /cs/sync); /cs/end báo thắng chỉ nhận khi máu đối thủ đã cạn; bên kia /cs/poll thấy hết trận.
   Chống gian lận: trận quá 130 giây tự hủy · cùng cặp phải cách 15 giây · 1 người chỉ bị 1 trận tại 1 thời điểm. */
const CS_FEE = 10000;   // phải trùng CS_FEE trong game
let csReady = null;
function ensureCs(env) {
  if (!csReady) csReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_cs(id INTEGER PRIMARY KEY AUTOINCREMENT,a INTEGER,b INTEGER,st TEXT,win INTEGER,t0 INTEGER,t1 INTEGER)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_cs_b ON tk_cs(b,st)').run();
    // v18: máu 2 bên (tỉ lệ 0..1) + trạng thái vị trí/đòn đánh mới nhất của mỗi bên
    for (const col of ['ha REAL DEFAULT 1', 'hb REAL DEFAULT 1', 'sa TEXT', 'sb TEXT', 'ta INTEGER DEFAULT 0', 'tb INTEGER DEFAULT 0']) {
      try { await env.DB.prepare('ALTER TABLE tk_cs ADD COLUMN ' + col).run(); } catch (e) { /* đã có cột */ }
    }
  })().catch((e) => { csReady = null; throw e; });
  return csReady;
}
/* [NHÂN VẬT MÁY] server.js dùng 2 hàm này để máy đánh trả khi bị cừu sát */
export async function csBotFights(env) {
  await ensureCs(env);
  const r = await env.DB.prepare("SELECT d.id,d.a,d.b FROM tk_cs d JOIN tk_accounts c ON c.id=d.b WHERE c.hash='!' AND d.st='fight' AND d.t0>?").bind(Date.now() - 130000).all();
  return r.results || [];
}
export async function csBotSync(env, uid, b) { return (await csRoute('/cs/sync', b, { id: uid }, env)).json(); }
/* Khiên / Susano đang bật của từng người trong cừu sát (nhớ tạm, hết hạn sau 3 giây không báo) */
const csBuf = new Map();
function csTakeMul(uid, cls, now) {
  const f = csBuf.get(uid); if (!f || now - f.t > 3000) return 1;
  const sh = f.sh ? chieuOf(cls, 3) : null, su = f.su ? chieuOf(cls, 4) : null;
  return (su ? su.take : 1) / (1 + (sh ? sh.hp : 0) + (su ? su.hp : 0));   // máu cộng thêm = chịu được nhiều đòn hơn
}
async function csRoute(path, b, me, env) {
  await ensureCs(env); await ensureDuel(env); await ensurePos(env); await ensurePk3(env);
  const DB = env.DB, now = Date.now(), did = Math.floor(Number(b.did)) || 0, LIFE = 130000;
  const mine = () => DB.prepare('SELECT * FROM tk_cs WHERE id=? AND (a=? OR b=?)').bind(did, me.id, me.id).first();

  if (path === '/cs/start') {
    const to = String(b.to || '').slice(0, 40);
    if (!to) return J({ ok: false, err: 'Dữ liệu không hợp lệ' });
    const u = await DB.prepare('SELECT a.id FROM tk_accounts a LEFT JOIN tk_rank r ON r.user_id=a.id WHERE COALESCE(r.name,a.username)=? LIMIT 1').bind(to).first();
    if (!u) return J({ ok: false, err: 'Không tìm thấy người chơi' });
    if (u.id === me.id) return J({ ok: false, err: 'Không thể tự cừu sát chính mình' });
    const cd = await DB.prepare('SELECT id FROM tk_cs WHERE a=? AND b=? AND t1>? LIMIT 1').bind(me.id, u.id, now - 15000).first();
    if (cd) return J({ ok: false, err: 'Vừa cừu sát xong, hãy đợi vài giây' });
    const busy = await DB.prepare("SELECT id FROM tk_cs WHERE st='fight' AND t0>? AND (a IN(?,?) OR b IN(?,?)) LIMIT 1").bind(now - LIFE, me.id, u.id, me.id, u.id).first();
    if (busy) return J({ ok: false, err: 'Một trong hai người đang trong trận cừu sát' });
    const pk = await DB.prepare("SELECT id FROM tk_duel WHERE st='fight' AND t1>? AND (a IN(?,?) OR b IN(?,?)) LIMIT 1").bind(now - 240000, me.id, u.id, me.id, u.id).first();
    if (pk) return J({ ok: false, err: 'Một trong hai người đang PK thách đấu' });
    // v17: KIỂM ĐỦ PHÍ trên máy chủ: vàng trong bản save mới nhất − phí các trận cừu sát đã mở SAU lần lưu đó phải ≥ phí trận này
    let w = null, upd = 0;
    try {
      const sv = await DB.prepare('SELECT data,updated FROM tk_saves WHERE user_id=?').bind(me.id).first();
      if (sv) { upd = sv.updated || 0; const t = await unpackSave(sv.data); w = t && walletOf(t); }
    } catch (e) { w = null; }
    if (!w) return J({ ok: false, err: 'Chưa đọc được số dư của bạn trên máy chủ, thử lại sau vài giây' });
    const used = await DB.prepare('SELECT COUNT(*) AS n FROM tk_cs WHERE a=? AND t0>?').bind(me.id, upd).first();
    if (w.gold - (b.sv ? 0 : (Number(used && used.n) || 0) * CS_FEE) < CS_FEE) return J({ ok: false, err: 'Không đủ ' + CS_FEE.toLocaleString('en-US').replace(/,/g, '.') + ' vàng để cừu sát' });
    let fee = null;
    if (b.sv) { fee = await svMoney(env, me.id, 'gold', -CS_FEE); if (fee.err) return J({ ok: false, err: fee.err }); }
    else if (sv2Block(env)) return J({ ok: false, err: 'Hãy tải lại trang để cập nhật game' });
    const r = await DB.prepare("INSERT INTO tk_cs(a,b,st,win,t0,t1) VALUES(?,?,'fight',0,?,?)").bind(me.id, u.id, now, now).run();
    return J({ ok: true, did: r.meta.last_row_id, svV: fee ? fee.svV : undefined });
  }
  if (path === '/cs/idle') {                          // mình đang bị người khác cừu sát
    const r = await DB.prepare("SELECT d.id,COALESCE(rk.name,a.username) AS n,p.lv AS lv FROM tk_cs d JOIN tk_accounts a ON a.id=d.a LEFT JOIN tk_rank rk ON rk.user_id=d.a LEFT JOIN tk_pos p ON p.user_id=d.a WHERE d.b=? AND d.st='fight' AND d.t0>? ORDER BY d.id DESC LIMIT 1").bind(me.id, now - 60000).first();
    return J({ ok: true, inv: r ? { did: r.id, from: r.n, lv: r.lv || 1 } : null });
  }
  if (path === '/cs/poll') {
    const d = await mine(); if (!d) return J({ ok: false });
    if (d.st === 'fight' && d.t0 < now - LIFE) { await DB.prepare("UPDATE tk_cs SET st='void',t1=? WHERE id=? AND st='fight'").bind(now, did).run(); d.st = 'void'; }
    return J({ ok: true, st: d.st, win: d.st === 'done' ? (d.win === me.id ? 1 : 0) : -1 });
  }
  if (path === '/cs/sync') {                          // v18: đồng bộ vị trí + đòn đánh + sát thương (gọi ~4 lần/giây)
    let d = await mine(); if (!d) return J({ ok: false });
    if (d.st === 'fight' && d.t0 < now - LIFE) { await DB.prepare("UPDATE tk_cs SET st='void',t1=? WHERE id=? AND st='fight'").bind(now, did).run(); d.st = 'void'; }
    const isA = d.a === me.id, num = (v, lo, hi) => { v = Number(v); return Number.isFinite(v) ? Math.max(lo, Math.min(hi, v)) : 0; };
    if (d.st === 'fight') {
      const last = (isA ? d.ta : d.tb) || (now - 250), dt = Math.max(0.05, Math.min(2, (now - last) / 1000));
      /* [MÁY CHỦ TỰ TÍNH · CỪU SÁT] Máy khách chỉ báo HỆ SỐ ĐÒN đã đánh trong nhịp (hm: 1 = 1 đòn thường), KHÔNG báo sát thương.
         Sát thương = Sức đánh THẬT của người đánh (bản lưu, đã kẹp theo tốc độ tăng chỉ số hợp lệ) × hm × bạo kích/giáp/né/đỡ của đối thủ, rồi chia cho MÁU TỐI ĐA THẬT của đối thủ → tỉ lệ máu mất.
         hm mỗi nhịp bị kẹp theo THỜI GIAN THẬT trôi qua (CS_HM_SEC hệ số/giây, mặc định 12; người chơi thật bình thường ~3–7). Nếu người chơi thật thấy máu đối thủ tụt chậm hơn đòn đánh của mình → tăng biến môi trường CS_HM_SEC. Bản game cũ chỉ báo tỉ lệ (dmg) thì quy đổi ≈ dmg × 20 rồi qua cùng đường kẹp. */
      let dmg = 0;
      const otherId = isA ? d.b : d.a;
      /* [NHÂN VẬT MÁY] tài khoản máy (hash '!') không chạy game nên vẫn báo hm: mỗi đòn lấy ~CS_BOT_HIT (mặc định 5%) máu */
      const isBot = await DB.prepare("SELECT 1 AS x FROM tk_accounts WHERE id=? AND hash='!'").bind(me.id).first();
      if (isBot) dmg = Math.min(1, Math.min(num(b.hm, 0, 1e6), 12 * Math.max(0, Math.min(2, (now - last) / 1000))) * Number(env.CS_BOT_HIT || 0.05)) * csTakeMul(otherId, await pk3Cls(env, otherId), now);
      else dmg = await pvpFrac(env, me.id, otherId, b, now);
      const st = [Math.round(num(b.x, -100, 200000)), Math.round(num(b.y, -100, 200000)), num(b.fl, 0, 1) ? 1 : 0, Math.floor(num(b.n, 0, 1e9))].join('|');
      const hp0 = (isA ? d.ha : d.hb) == null ? 1 : (isA ? d.ha : d.hb);
      const heal = await petHeal(env, me.id, hp0, now) + await bossHeal(env, me.id, b, hp0, now);
      if (heal) await DB.prepare('UPDATE tk_cs SET ' + (isA ? 'ha=MIN(1,COALESCE(ha,1)+?)' : 'hb=MIN(1,COALESCE(hb,1)+?)') + " WHERE id=? AND st='fight' AND " + (isA ? 'COALESCE(ha,1)' : 'COALESCE(hb,1)') + '>0').bind(heal, did).run();
      if (isA) await DB.prepare("UPDATE tk_cs SET hb=MAX(0,COALESCE(hb,1)-?),sa=?,ta=? WHERE id=? AND st='fight'").bind(dmg, st, now, did).run();
      else await DB.prepare("UPDATE tk_cs SET ha=MAX(0,COALESCE(ha,1)-?),sb=?,tb=? WHERE id=? AND st='fight'").bind(dmg, st, now, did).run();
      d = await mine();
      if (d.st === 'fight') {
        const oh0 = isA ? d.hb : d.ha, mh0 = isA ? d.ha : d.hb;
        if ((oh0 == null ? 1 : oh0) <= 0) { await DB.prepare("UPDATE tk_cs SET st='done',win=?,t1=? WHERE id=? AND st='fight'").bind(me.id, now, did).run(); d = await mine(); }
        else if ((mh0 == null ? 1 : mh0) <= 0) { const other = isA ? d.b : d.a; await DB.prepare("UPDATE tk_cs SET st='done',win=?,t1=? WHERE id=? AND st='fight'").bind(other, now, did).run(); d = await mine(); }
      }
    }
    const oh = isA ? d.hb : d.ha, mh = isA ? d.ha : d.hb, os = (isA ? d.sb : d.sa) || '';
    const p = os.split('|');
    return J({ ok: true, stun: stunLeft(me.id, now), st: d.st, win: d.st === 'done' ? (d.win === me.id ? 1 : 0) : -1, oh: oh == null ? 1 : oh, mh: mh == null ? 1 : mh,
      ox: p.length >= 4 ? +p[0] : null, oy: p.length >= 4 ? +p[1] : null, of: p.length >= 4 ? +p[2] : 0, on: p.length >= 4 ? +p[3] : null });
  }
  if (path === '/cs/end') {                           // bên nào báo trước thì chốt; gọi lại vẫn ra cùng kết quả
    let d = await mine(); if (!d) return J({ ok: false });
    if (d.st === 'fight') {
      const other = d.a === me.id ? d.b : d.a;
      if (b.out === 'v') await DB.prepare("UPDATE tk_cs SET st='void',t1=? WHERE id=? AND st='fight'").bind(now, did).run();
      else {
        /* [CHỐNG GIAN LẬN] báo THẮNG chỉ được nhận khi máu đối thủ trong máy chủ đã về 0 (máu do máy chủ tính ở /cs/sync); báo 'l' = tự rời trận → đối thủ thắng */
        if (b.out === 'w') { const oh = d.a === me.id ? d.hb : d.ha; if ((oh == null ? 1 : oh) > 0.001) return J({ ok: true, win: -1 }); }
        const w = b.out === 'w' ? me.id : other;
        await DB.prepare("UPDATE tk_cs SET st='done',win=?,t1=? WHERE id=? AND st='fight'").bind(w, now, did).run();
      }
      d = await mine();
    }
    if (d.st === 'done') return J({ ok: true, win: d.win === me.id ? 1 : 0 });
    return J({ ok: true, win: -1 });
  }
  return J({ ok: false });
}

/* ═════ BOSS CHUNG ═════ */
let pbReady = null;
function ensurePb(env) {
  if (!pbReady) pbReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_pb(n INTEGER PRIMARY KEY,id TEXT,x REAL,y REAL,city TEXT,hp REAL,born INTEGER,nxt INTEGER,dead INTEGER DEFAULT 0)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_pbh(n INTEGER,user_id INTEGER,dmg REAL DEFAULT 0,t INTEGER DEFAULT 0,PRIMARY KEY(n,user_id))').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_pbc(n INTEGER,user_id INTEGER,win INTEGER,PRIMARY KEY(n,user_id))').run();
  })().catch((e) => { pbReady = null; throw e; });
  return pbReady;
}
async function pbRoute(path, b, me, env) {
  await ensurePb(env);
  if (path !== '/pb/state' && path !== '/pb/hit' && path !== '/pb/claim') return J({ ok: false });
  const PB_HP = 2e7, PB_MIN = 3 * 3600000, PB_WIN = 3600000, PB_RATE = 2e6; // máu boss; 3-4 giờ/lần; tối đa 2 triệu sát thương/giây/người
  const now = Date.now(), nn = (v) => { v = Number(v); return Number.isFinite(v) ? v : 0; };
  const getCur = () => env.DB.prepare('SELECT * FROM tk_pb ORDER BY n DESC LIMIT 1').first();
  let cur = await getCur();
  if (path === '/pb/claim') {
    // nhận thưởng khi boss chết: máy chủ tự quay 80% rơi thú; mỗi người chỉ nhận 1 lần/boss; phải gây >= 100.000 sát thương
    const n = nn(b.n);
    const h = await env.DB.prepare('SELECT dmg FROM tk_pbh WHERE n=? AND user_id=?').bind(n, me.id).first();
    const bo = await env.DB.prepare('SELECT hp,dead FROM tk_pb WHERE n=?').bind(n).first();
    if (!bo || !(bo.dead || bo.hp <= 0) || !h || h.dmg < 1e5) return J({ ok: true, win: false, dead: !!(bo && (bo.dead || bo.hp <= 0)) });
    const win = Math.random() < 0.8 ? 1 : 0;
    const ins = await env.DB.prepare('INSERT OR IGNORE INTO tk_pbc(n,user_id,win) VALUES(?,?,?)').bind(n, me.id, win).run();
    if (!(ins.meta && ins.meta.changes > 0)) return J({ ok: true, win: false, dead: true, again: true });
    await svNvAdd(env, me.id, 'pboss', 1);
    let extra = {};
    if (win) {   // [MÁY CHỦ CẤP] đã có thú cưng (chỉ giữ 1 con) → nhận vàng thay thế, do máy chủ tung và cộng thẳng vào bản lưu
      const er = await svEdit(env, me.id, async (S) => {
        if (!(S.pet && Array.isArray(S.pet.list) && S.pet.list.length >= 1)) return { changed: false };
        const g = 1000000 + rwI(2000001);
        S.gold = svNum(S.gold) + g;
        return { changed: true, ok: true, gold: g };
      });
      if (er && er.gold) extra = { gold: er.gold, st: er.st, svV: er.svV };
    }
    return J({ ok: true, win: !!win, dead: true, ...extra });
  }
  let hits = [];
  if (path === '/pb/state') {
    // client gửi sẵn 1 boss ứng viên; chỉ dùng khi chưa có boss hoặc đã tới giờ boss mới (ai gửi trước thì thắng)
    const c = b.cand;
    if (c && (!cur || now >= cur.nxt)) {
      const id = String(c.id || ''), x = nn(c.x), y = nn(c.y);
      if (/^[A-Za-z0-9_-]{1,24}$/.test(id) && x >= 0 && x <= 1e6 && y >= 0 && y <= 1e6) {
        await env.DB.prepare('INSERT OR IGNORE INTO tk_pb(n,id,x,y,city,hp,born,nxt,dead) VALUES(?,?,?,?,?,?,?,?,0)')
          .bind((cur ? cur.n : 0) + 1, id, x, y, String(c.city || '').slice(0, 40), PB_HP, now, now + PB_MIN + Math.floor(Math.random() * PB_WIN)).run();
        cur = await getCur();
      }
    }
  } else {
    const n = nn(b.n);
    let d = 0;
    if (cur && cur.n === n && cur.hp > 0 && !cur.dead) {
      const r = await bossDmg(env, me.id, 'pb' + n, b.ev, now);
      hits = r.hits; d = Math.floor(Math.min(r.total, cur.hp));
      await env.DB.batch([
        env.DB.prepare('UPDATE tk_pb SET hp=MAX(0,hp-?),dead=CASE WHEN hp-?<=0 THEN 1 ELSE 0 END WHERE n=? AND hp>0').bind(d, d, n),
        env.DB.prepare('INSERT INTO tk_pbh(n,user_id,dmg,t) VALUES(?,?,?,?) ON CONFLICT(n,user_id) DO UPDATE SET dmg=dmg+excluded.dmg,t=excluded.t').bind(n, me.id, d, now),
      ]);
      cur = await getCur();
    }
  }
  let mine = 0;
  if (cur) { const m = await env.DB.prepare('SELECT dmg FROM tk_pbh WHERE n=? AND user_id=?').bind(cur.n, me.id).first(); mine = m ? m.dmg : 0; }
  return J({ ok: true, now, mine, hits, boss: cur ? { n: cur.n, id: cur.id, x: cur.x, y: cur.y, city: cur.city, hp: cur.hp, max: PB_HP, dead: !!cur.dead || cur.hp <= 0, nxt: cur.nxt } : null });
}

/* ═════ BOSS THẾ GIỚI (RỒNG) + KỸ NĂNG BOSS — máy chủ giữ hết (/wb/* · /bsk/*) ═════
   [GHI NHỚ] Khối này THÊM MỚI; chỉ sửa đúng chỗ cần, KHÔNG xoá/viết lại code khác.
   • Lịch boss chung: máy chủ TỰ chọn 1 trong 3 boss (k 0=rồng đỏ · 1=kiếm xanh · 2=tím) VÀ tự chọn vị trí (wbTick, server.js gọi mỗi 2 giây rồi đẩy xuống máy khách qua /live {k:'wb'}), xuất hiện cách nhau 2–4 giờ (tính từ lúc boss biến mất / bị hạ), sống tối đa 1 giờ.
   • /wb/state : chỉ ĐỌC trạng thái boss + sát thương mình đã gây (máy khách không còn gọi định kỳ).
   • /wb/hit {n,dmg}   : báo sát thương lên boss chung (giới hạn WB.rate sát thương/giây/người).
   • /wb/claim {n}     : boss đã chết + mình gây >= WB.minDmg → máy chủ quay 80% rơi 1 mảnh skill cấp 1 (mỗi người 1 lần/boss).
   • /bsk/pick {n}     : nhặt mảnh skill rơi (1 lần/boss/người) → vào kho skill trên máy chủ.
   • /bsk/state · /bsk/merge {id,L} · /bsk/use {id,L} · /bsk/equip {id} (đổi skill chờ 10 phút) · /bsk/cast (hồi chiêu 30 giây do máy chủ giữ) · /bsk/sil {name} (câm lặng người chơi khác, chỉ sau khi vừa tung Phong Tỏa).
   Chỉnh nhanh: WB (hp, giờ, tốc độ sát thương, tỉ lệ rơi) · BSK (cấp tối đa, hồi chiêu, thời gian đổi skill). */
const WB = { hp: 5e8, minH: 2, maxH: 4, liveMs: 3600000, rate: 5e6, atkPerSec: 5, minDmg: 5e6, drop: 0.8 };
const BSK = { ids: ['heal', 'laser', 'lock'], bossSk: ['heal', 'lock', 'laser'], max: 11, cd: 30000, cdTol: 1500, swap: 600000 };
let wbReady = null;
function ensureWb(env) {
  if (!wbReady) wbReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_wb(n INTEGER PRIMARY KEY,k INTEGER,x REAL,y REAL,city TEXT,hp REAL,born INTEGER,endt INTEGER,nxt INTEGER,dead INTEGER DEFAULT 0)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_wbh(n INTEGER,user_id INTEGER,dmg REAL DEFAULT 0,t INTEGER DEFAULT 0,PRIMARY KEY(n,user_id))').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_wbc(n INTEGER,user_id INTEGER,win INTEGER,picked INTEGER DEFAULT 0,PRIMARY KEY(n,user_id))').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_bsk(user_id INTEGER PRIMARY KEY,data TEXT,ver INTEGER DEFAULT 0)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_sil(user_id INTEGER PRIMARY KEY,until INTEGER)').run();
  })().catch((e) => { wbReady = null; throw e; });
  return wbReady;
}
const bskPct = (id, L) => (id === 'lock' ? 150 + 65 * (L - 1) : 200 + 75 * (L - 1));
const bskLockSec = (L) => Math.round((1 + 0.3 * (L - 1)) * 10) / 10;
function bskNorm(d) {
  d = d && typeof d === 'object' ? d : {};
  d.pc = d.pc && typeof d.pc === 'object' ? d.pc : {}; d.lv = d.lv && typeof d.lv === 'object' ? d.lv : {};
  BSK.ids.forEach((id) => { if (!d.pc[id] || typeof d.pc[id] !== 'object') d.pc[id] = {}; if (!(d.lv[id] > 0)) d.lv[id] = 0; });
  if (typeof d.eq !== 'string') d.eq = ''; if (!(d.swapT >= 0)) d.swapT = 0; if (!(d.cdT >= 0)) d.cdT = 0;
  if (!d.lc || typeof d.lc !== 'object') d.lc = { id: '', lv: 0, t: 0, n: 0 };
  return d;
}
async function bskGet(env, uid) {
  const r = await env.DB.prepare('SELECT data,ver FROM tk_bsk WHERE user_id=?').bind(uid).first();
  let d = null; try { d = r ? JSON.parse(r.data) : null; } catch (e) {}
  return { d: bskNorm(d), ver: r ? r.ver : -1 };
}
async function bskPut(env, uid, d, ver) {   // true = ghi được; false = có yêu cầu khác ghi trước (thử lại)
  const txt = JSON.stringify(d);
  if (ver < 0) { const r = await env.DB.prepare('INSERT OR IGNORE INTO tk_bsk(user_id,data,ver) VALUES(?,?,0)').bind(uid, txt).run(); return !!(r.meta && r.meta.changes > 0); }
  const r = await env.DB.prepare('UPDATE tk_bsk SET data=?,ver=ver+1 WHERE user_id=? AND ver=?').bind(txt, uid, ver).run();
  return !!(r.meta && r.meta.changes > 0);
}
function bskOut(d, now, sil) {
  return { ok: true, now, pc: d.pc, lv: d.lv, eq: d.eq, swapT: d.swapT, cdT: d.cdT, sil: sil || 0 };
}
async function bskRoute(path, b, me, env) {
  const now = Date.now(), nn = (v) => { v = Number(v); return Number.isFinite(v) ? Math.floor(v) : 0; };
  const idOk = (id) => BSK.ids.indexOf(String(id)) >= 0;
  if (path === '/bsk/sil') {   // câm lặng người chơi khác: chỉ khi VỪA tung Phong Tỏa (tối đa 3 mục tiêu mỗi lần tung)
    const { d, ver } = await bskGet(env, me.id), lc = d.lc;
    const name = String(b.name || '').slice(0, 20);
    if (lc.id !== 'lock' || now - lc.t > 4000 || (lc.n | 0) >= 3 || !name) return J({ ok: false, err: 'Không hợp lệ' });
    const t = await env.DB.prepare('SELECT user_id FROM tk_rank WHERE name=?').bind(name).first();
    if (!t || t.user_id === me.id) return J({ ok: false, err: 'Không có người này' });
    lc.n = (lc.n | 0) + 1;
    if (!(await bskPut(env, me.id, d, ver))) return J({ ok: false, err: 'Bận, thử lại' });
    await env.DB.prepare('INSERT INTO tk_sil(user_id,until) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET until=excluded.until').bind(t.user_id, now + Math.round(bskLockSec(lc.lv) * 1000)).run();
    return J({ ok: true });
  }
  if (path === '/bsk/drain') {   /* [THÊM] Tia laser hút 20% Ki ĐỐI THỦ trong trận PK 3v3: chỉ khi VỪA tung laser (1 mục tiêu / lần tung), đối thủ phải khác phe và còn sống */
    await ensurePk3(env);
    const { d, ver } = await bskGet(env, me.id), lc = d.lc, name = String(b.name || '').slice(0, 20);
    if (lc.id !== 'laser' || now - lc.t > 4000 || (lc.n | 0) >= 1 || !name) return J({ ok: false, err: 'Không hợp lệ' });
    const mm = await env.DB.prepare('SELECT s.mid AS mid, s.side AS side FROM tk_pk3s s JOIN tk_pk3m m ON m.id=s.mid WHERE s.user_id=? AND m.win=-1 ORDER BY s.mid DESC LIMIT 1').bind(me.id).first();
    const tg = await env.DB.prepare('SELECT user_id FROM tk_rank WHERE name=?').bind(name).first();
    if (!mm || !tg) return J({ ok: false, err: 'Không có mục tiêu' });
    const row = await env.DB.prepare('SELECT side,hp,kf FROM tk_pk3s WHERE mid=? AND user_id=?').bind(mm.mid, tg.user_id).first();
    if (!row || row.side === mm.side || !(row.hp > 0)) return J({ ok: false, err: 'Mục tiêu không hợp lệ' });
    lc.n = 1;
    if (!(await bskPut(env, me.id, d, ver))) return J({ ok: false, err: 'Bận, thử lại' });
    await env.DB.prepare('UPDATE tk_pk3s SET kf=MAX(0,COALESCE(kf,1)-0.2) WHERE mid=? AND user_id=?').bind(mm.mid, tg.user_id).run();
    await env.DB.prepare('UPDATE tk_pk3s SET kf=MIN(1,COALESCE(kf,1)+0.2) WHERE mid=? AND user_id=?').bind(mm.mid, me.id).run();   // [v33] người bắn laser nhận lại 20% Ki (máy chủ giữ, không chỉ hiện trên máy khách)
    return J({ ok: true });
  }
  const sr = await env.DB.prepare('SELECT until FROM tk_sil WHERE user_id=?').bind(me.id).first();
  const sil = sr && sr.until > now ? sr.until - now : 0;
  /* [THÊM] Ăn táo: máy chủ chặn khi đang bị câm lặng (chỉ thêm đúng chỗ này, không đụng code khác) */
  if (path === '/bsk/eat') return J(sil > 0 ? { ok: false, err: 'Đang bị câm lặng', sil } : { ok: true, sil: 0 });
  for (let tr = 0; tr < 3; tr++) {   // thử lại nếu 2 yêu cầu đụng nhau
    const { d, ver } = await bskGet(env, me.id);
    let err = '', save = false, extra = {};
    if (path === '/bsk/state') { /* chỉ đọc */ }
    else if (path === '/bsk/pick') {
      const n = nn(b.n);
      const bo = await env.DB.prepare('SELECT k FROM tk_wb WHERE n=?').bind(n).first();
      const up = bo ? await env.DB.prepare('UPDATE tk_wbc SET picked=1 WHERE n=? AND user_id=? AND win=1 AND picked=0').bind(n, me.id).run() : null;
      if (!bo || !(up.meta && up.meta.changes > 0)) return J({ ok: false, err: 'Không có mảnh để nhặt' });
      const id = BSK.bossSk[bo.k]; d.pc[id][1] = (d.pc[id][1] | 0) + 1; save = true; extra.id = id;
    } else if (path === '/bsk/merge') {
      const id = String(b.id), L = nn(b.L);
      if (!idOk(id) || L < 1 || L >= BSK.max) err = 'Không ghép được';
      else if ((d.pc[id][L] | 0) < 2) err = 'Cần 2 mảnh cùng cấp';
      else { d.pc[id][L] -= 2; d.pc[id][L + 1] = (d.pc[id][L + 1] | 0) + 1; save = true; }
    } else if (path === '/bsk/use') {
      const id = String(b.id), L = nn(b.L);
      if (!idOk(id) || L < 1 || L > BSK.max) err = 'Không dùng được';
      else if ((d.pc[id][L] | 0) < 1) err = 'Không có mảnh này';
      else if (d.lv[id] >= L) err = 'Bạn đã có cấp cao hơn hoặc bằng';
      else { d.pc[id][L] -= 1; d.lv[id] = L; if (!d.eq) d.eq = id; save = true; }
    } else if (path === '/bsk/equip') {
      const id = String(b.id);
      if (!idOk(id) || !(d.lv[id] > 0)) err = 'Chưa học kỹ năng này';
      else if (d.eq === id) { /* đã chọn */ }
      else if (d.eq && now < d.swapT) { err = 'Phải chờ ' + Math.ceil((d.swapT - now) / 1000) + ' giây mới đổi được skill'; }
      else { d.swapT = d.eq ? now + BSK.swap : 0; d.eq = id; save = true; }
    } else if (path === '/bsk/cast') {
      if (!d.eq || !(d.lv[d.eq] > 0)) err = 'Chưa có kỹ năng';
      else if (now < d.cdT - BSK.cdTol) err = 'Đang hồi chiêu';
      else if (sil > 0) err = 'Đang bị câm lặng';
      else { d.cdT = now + BSK.cd; d.lc = { id: d.eq, lv: d.lv[d.eq], t: now, n: 0 }; save = true; extra.id = d.eq; extra.lv = d.lv[d.eq]; }
    } else return J({ ok: false });
    if (err) return J(Object.assign(bskOut(d, now, sil), { ok: false, err }));
    if (!save || (await bskPut(env, me.id, d, ver))) return J(Object.assign(bskOut(d, now, sil), extra));
  }
  return J({ ok: false, err: 'Bận, thử lại' });
}
/* ───── [BOSS THẾ GIỚI · MÁY CHỦ TỰ CANH] ─────
   Bảng vị trí hợp lệ (đất liền, cách bờ biển ≥ ~300px, cách thành phố 380–900px) do công cụ tính sẵn từ chính bản đồ trong game (index.html) —
   máy chủ tự bốc 1 chỗ, không cần máy khách gợi ý. Mỗi phần tử [x, y, số thứ tự thành phố trong WB_CITY]. Đổi bản đồ thì phải tính lại bảng này. */
const WB_CITY = ["Hà Nội","Hải Phòng","Hạ Long","Lạng Sơn","Cao Bằng","Hà Giang","Sa Pa","Điện Biên","Sơn La","Ninh Bình","Thanh Hóa","Vinh","Đồng Hới","Huế","Đà Nẵng","Quy Nhơn","Buôn Ma Thuột","Nha Trang","Đà Lạt","TP. Hồ Chí Minh","Cần Thơ","Cà Mau","Thái Nguyên","Phú Thọ","Bắc Ninh","Hưng Yên","Hà Tĩnh","Quảng Ngãi","Lai Châu","Tây Ninh","Đồng Nai","Vĩnh Long","Đồng Tháp","An Giang"];
const WB_SPOTS = [[38563,28263,0],[39821,28997,0],[38610,28454,0],[38565,29130,0],[38952,27881,0],[39455,29233,0],[38295,28696,0],[39159,29094,0],[39480,28437,0],[39694,28725,0],[39310,29141,0],[38773,27963,0],[46901,29581,1],[46858,30695,1],[46516,30328,1],[46172,30067,1],[47334,30502,1],[47482,30679,1],[47012,30966,1],[47332,30147,1],[46613,30547,1],[46804,29888,1],[47011,30556,1],[47740,30341,1],[50766,28608,2],[50421,27967,2],[50433,29083,2],[50181,27923,2],[50300,27823,2],[50165,28128,2],[49703,28242,2],[50839,28125,2],[50136,28892,2],[49555,28610,2],[51039,28134,2],[49968,28475,2],[46802,22316,3],[47046,21649,3],[47482,22112,3],[47191,22430,3],[46794,21479,3],[47687,22028,3],[47709,21834,3],[47574,21914,3],[47621,22521,3],[47157,22720,3],[47497,21435,3],[47600,22319,3],[42325,12175,4],[42612,12822,4],[43335,12936,4],[43491,12439,4],[43484,12159,4],[43697,12679,4],[43266,12486,4],[42824,12872,4],[42350,12544,4],[43065,13097,4],[43532,12843,4],[42585,13001,4],[30260,12186,5],[30274,13390,5],[30937,12335,5],[30818,12428,5],[30638,13283,5],[30722,13048,5],[31191,13136,5],[31195,12495,5],[30392,13207,5],[31033,12737,5],[30560,12380,5],[30042,12390,5],[20445,16436,6],[20948,16106,6],[19830,15923,6],[19750,15589,6],[20291,16263,6],[20670,16252,6],[20366,15143,6],[19489,15494,6],[20626,16077,6],[20312,15372,6],[19983,16274,6],[19960,16041,6],[14119,24870,7],[13864,25536,7],[13320,24452,7],[13188,24897,7],[13258,25155,7],[12915,25202,7],[14038,25432,7],[14033,24417,7],[13865,24696,7],[13284,25374,7],[14191,25130,7],[13600,25316,7],[20433,26137,8],[21560,25951,8],[21202,26222,8],[19932,25692,8],[21206,25794,8],[20208,25882,8],[21533,25727,8],[20773,25093,8],[20457,25783,8],[20260,26149,8],[20119,25195,8],[20962,25174,8],[40184,36584,9],[40597,35832,9],[39821,36302,9],[39624,36592,9],[40705,36014,9],[40359,36736,9],[40639,36466,9],[39999,36652,9],[40693,35699,9],[39663,35852,9],[39864,36879,9],[40531,36894,9],[37750,39828,10],[37022,39671,10],[37520,39846,10],[37012,40015,10],[38116,40351,10],[38104,40012,10],[37963,40719,10],[36966,40221,10],[37229,40110,10],[37837,39472,10],[38182,40655,10],[37281,40392,10],[36233,51066,11],[36361,50837,11],[35736,51264,11],[36997,51340,11],[36025,51120,11],[35913,50774,11],[36638,51616,11],[36971,51591,11],[35711,50956,11],[36080,52014,11],[35945,50961,11],[36875,51904,11],[44262,62992,12],[44567,62501,12],[45303,62893,12],[45216,62750,12],[45134,63105,12],[44796,62845,12],[44947,62586,12],[43949,62809,12],[45099,63557,12],[44714,63703,12],[44461,62921,12],[45391,63068,12],[54645,73279,13],[55459,73918,13],[56302,73274,13],[55072,73474,13],[55291,73913,13],[55643,73684,13],[55420,72846,13],[55871,73957,13],[55799,72717,13],[55064,73227,13],[55952,73439,13],[54971,72865,13],[61137,76765,14],[61460,77162,14],[61128,77390,14],[60635,76766,14],[60800,77731,14],[60114,77393,14],[60364,77609,14],[60331,77244,14],[61134,77574,14],[61009,77699,14],[61574,77349,14],[60044,77025,14],[70351,99039,15],[69014,99112,15],[69209,99111,15],[70302,99679,15],[70453,99233,15],[69260,99534,15],[69614,99894,15],[69379,99838,15],[70075,99589,15],[70246,99826,15],[69947,98856,15],[69748,100097,15],[59558,110870,16],[59419,110567,16],[59921,110087,16],[60388,109982,16],[59763,110812,16],[59554,111042,16],[59413,109977,16],[59017,110225,16],[60214,110108,16],[60290,110278,16],[59697,109908,16],[60284,111030,16],[69274,114520,17],[69430,114507,17],[69906,113694,17],[69890,114013,17],[68976,114259,17],[69874,114173,17],[70037,114407,17],[69812,113486,17],[70251,113867,17],[70303,114155,17],[69711,114570,17],[68605,113960,17],[62943,118022,18],[63668,116930,18],[62758,117846,18],[63365,118294,18],[63714,118191,18],[63778,117902,18],[63489,116911,18],[62971,117403,18],[63260,118099,18],[63509,117138,18],[63099,118051,18],[62826,117182,18],[47592,128990,19],[46257,129146,19],[47147,128500,19],[47703,128704,19],[47579,129423,19],[46520,128873,19],[47382,129544,19],[47005,129643,19],[47468,128657,19],[46435,129301,19],[47953,128832,19],[46694,129413,19],[38387,136790,20],[38639,136913,20],[38459,135996,20],[38095,136763,20],[38625,135948,20],[38033,136271,20],[38884,135838,20],[38952,136770,20],[38889,136088,20],[38326,135786,20],[37640,136068,20],[38597,136665,20],[32951,144261,21],[32611,144950,21],[32267,144238,21],[32060,144762,21],[32912,144430,21],[31879,144425,21],[33273,144560,21],[31970,144616,21],[33053,144578,21],[32559,144150,21],[32591,145306,21],[31847,145124,21],[38134,23139,22],[39537,23153,22],[39002,22812,22],[39271,23060,22],[39211,23421,22],[38733,23478,22],[38667,22726,22],[38892,23827,22],[38036,23261,22],[38791,22477,22],[38154,23441,22],[38954,22670,22],[35578,25651,23],[34932,26292,23],[34373,26091,23],[34642,25071,23],[34012,25613,23],[34392,25459,23],[34504,26404,23],[34126,25751,23],[35336,25166,23],[34985,25466,23],[34735,26197,23],[35350,26151,23],[41851,26687,24],[42684,26784,24],[41628,27130,24],[42932,27236,24],[42264,27641,24],[42654,27125,24],[42454,26655,24],[42154,26698,24],[42278,26563,24],[41548,26537,24],[41657,26707,24],[41777,27216,24],[41799,32286,25],[42682,32223,25],[42032,32025,25],[43035,32917,25],[42627,32917,25],[42434,32076,25],[42449,32259,25],[42344,32980,25],[42869,32484,25],[41566,32351,25],[42771,32726,25],[42925,32769,25],[38813,54663,26],[39129,54453,26],[39881,55445,26],[40115,55040,26],[39078,55256,26],[39144,54975,26],[39779,54656,26],[39536,55537,26],[40107,54654,26],[39972,54299,26],[38796,54993,26],[39625,54537,26],[67349,86184,27],[67292,86893,27],[66191,86985,27],[66705,87123,27],[66412,85974,27],[66846,86743,27],[65918,86231,27],[66579,85968,27],[67343,86537,27],[67289,86725,27],[66108,86686,27],[67068,86936,27],[15878,15124,28],[17014,15310,28],[16972,15560,28],[15846,15482,28],[15838,14977,28],[16373,14479,28],[16216,15651,28],[17172,15144,28],[16348,15439,28],[16344,14853,28],[16600,14654,28],[16669,14880,28],[42174,124932,29],[41691,124047,29],[41924,123994,29],[42482,124212,29],[42000,124661,29],[41315,123842,29],[42652,124403,29],[41613,124816,29],[42297,124480,29],[41217,124302,29],[41517,124025,29],[41661,125011,29],[50904,126315,30],[51326,125905,30],[50963,125255,30],[50388,126227,30],[51055,125419,30],[51096,126164,30],[51654,125617,30],[51112,126506,30],[50529,126371,30],[50388,125321,30],[51272,125437,30],[50186,125607,30],[42268,134453,31],[41873,134120,31],[41628,134368,31],[41402,134953,31],[42122,135083,31],[41811,134757,31],[41291,135238,31],[42087,134552,31],[40593,134682,31],[41563,133997,31],[41945,134959,31],[41212,135033,31],[37609,131690,32],[37360,132269,32],[36827,131843,32],[36986,132127,32],[37456,131342,32],[37992,131573,32],[37790,131827,32],[37961,131350,32],[37680,131272,32],[36580,131394,32],[37884,132036,32],[36819,132060,32],[32734,133829,33],[33044,133886,33],[33431,134045,33],[32795,133483,33],[34258,133733,33],[33594,133318,33],[33940,134011,33],[33212,133164,33],[33811,133203,33],[33452,133075,33],[33940,134251,33],[33118,134021,33]];
const wbRndNext = () => Math.floor((WB.minH + Math.random() * (WB.maxH - WB.minH)) * 3600000);
function wbOut(cur, now) {
  const dead = !!cur && (!!cur.dead || cur.hp <= 0), gone = !!cur && !dead && now >= cur.endt;
  return cur ? { n: cur.n, k: cur.k, x: cur.x, y: cur.y, city: cur.city, hp: cur.hp, max: WB.hp, dead, gone, endt: cur.endt, nxt: cur.nxt } : null;
}
/* server.js gọi định kỳ: tới giờ thì tự sinh boss mới, rồi trả trạng thái hiện tại { now, boss } để máy chủ đẩy xuống mọi máy đang nối /live */
export async function wbTick(env) {
  await ensureWb(env);
  const now = Date.now();
  const cur = await env.DB.prepare('SELECT * FROM tk_wb ORDER BY n DESC LIMIT 1').first();
  const active = cur && !cur.dead && cur.hp > 0 && now < cur.endt;
  if (!active && (!cur || now >= cur.nxt)) {
    const s = WB_SPOTS[Math.floor(Math.random() * WB_SPOTS.length)];
    await env.DB.prepare('INSERT OR IGNORE INTO tk_wb(n,k,x,y,city,hp,born,endt,nxt,dead) VALUES(?,?,?,?,?,?,?,?,?,0)')
      .bind((cur ? cur.n : 0) + 1, Math.floor(Math.random() * 3), s[0], s[1], WB_CITY[s[2]] || '', WB.hp, now, now + WB.liveMs, now + WB.liveMs + wbRndNext()).run();
    const nw = await env.DB.prepare('SELECT * FROM tk_wb ORDER BY n DESC LIMIT 1').first();
    return { now, boss: wbOut(nw, now) };
  }
  return { now, boss: wbOut(cur, now) };
}
/* sát thương mình đã gây của từng người trên boss số n (dùng để báo "mine" cho từng máy khi boss đổi trạng thái); uid có → chỉ người đó */
export async function wbMine(env, n, uid) {
  await ensureWb(env);
  const r = uid
    ? await env.DB.prepare('SELECT user_id,dmg FROM tk_wbh WHERE n=? AND user_id=?').bind(n, uid).all()
    : await env.DB.prepare('SELECT user_id,dmg FROM tk_wbh WHERE n=?').bind(n).all();
  return r.results || [];
}
/* ═════ [SÁT THƯƠNG BOSS · PHÁI 1–13] máy chủ tính TỪNG ĐÒN bằng lõi thsLib (cùng công thức hit() của game) ═════
   Máy khách gửi ev = [[tuổi_ms,'c',skill] | [tuổi_ms,'h',hệ_số] | [tuổi_ms,'e']] — KHÔNG gửi sát thương. */
const bossSim = new Map();
async function bossDmg(env, uid, key, ev, now) {
  let x = bossSim.get(uid);
  if (!x || x.key !== key || now - x.read > 15000) {
    const S = await thsLoadSave(env, uid), st = thsLib.thsStats(S, now);
    const gm = 1 + 0.02 * Math.max(0, Math.min(10, (S.guild && S.guild.sk && S.guild.sk.pb) | 0));   // kỹ năng bang đánh boss
    if (!x || x.s.stats.cls !== st.cls) x = { s: thsLib.thsNew(st, 1, now - 80000), last: now - 80000 };
    x.s.stats = st; x.gm = gm; x.key = key; x.read = now;
    bossSim.set(uid, x);
  }
  const s = x.s, hits = [];
  let total = 0;
  for (const e of (Array.isArray(ev) ? ev.slice(0, 160) : [])) {
    if (!Array.isArray(e)) continue;
    const t = Math.max(x.last, now - Math.max(0, Math.min(80000, Number(e[0]) || 0)));
    x.last = t;
    s.won = false; s.t0 = t; s.hp[0] = 1e15; s.armor = 0;   // boss thế giới / boss phản bội: giáp 0
    if (e[1] === 'c') thsLib.thsCast(s, e[2], t);
    else if (e[1] === 'e') thsLib.thsEagle(s, t);
    else if (e[1] === 'h') {
      const r = thsLib.thsHit(s, 0, e[2], t);
      if (!r.ok) continue;
      const d = Math.round(r.d * x.gm);
      total += d; hits.push([d, r.crit ? 1 : 0]);
    }
  }
  return { total, hits };
}

async function wbRoute(path, b, me, env) {
  await ensureWb(env);
  if (path.startsWith('/bsk/')) return bskRoute(path, b, me, env);
  if (path !== '/wb/state' && path !== '/wb/hit' && path !== '/wb/claim') return J({ ok: false });
  const now = Date.now(), nn = (v) => { v = Number(v); return Number.isFinite(v) ? v : 0; };
  const rndNext = () => Math.floor((WB.minH + Math.random() * (WB.maxH - WB.minH)) * 3600000);
  const getCur = () => env.DB.prepare('SELECT * FROM tk_wb ORDER BY n DESC LIMIT 1').first();
  let cur = await getCur();
  if (path === '/wb/claim') {
    const n = nn(b.n);
    const h = await env.DB.prepare('SELECT dmg FROM tk_wbh WHERE n=? AND user_id=?').bind(n, me.id).first();
    const bo = await env.DB.prepare('SELECT k,hp,dead FROM tk_wb WHERE n=?').bind(n).first();
    if (!bo || !(bo.dead || bo.hp <= 0) || !h || h.dmg < WB.minDmg) return J({ ok: true, win: false, dead: !!(bo && (bo.dead || bo.hp <= 0)) });
    const win = Math.random() < WB.drop ? 1 : 0;
    const ins = await env.DB.prepare('INSERT OR IGNORE INTO tk_wbc(n,user_id,win,picked) VALUES(?,?,?,0)').bind(n, me.id, win).run();
    if (!(ins.meta && ins.meta.changes > 0)) return J({ ok: true, win: false, dead: true, again: true });
    return J({ ok: true, win: !!win, dead: true, k: bo.k, skill: BSK.bossSk[bo.k] });
  }
  let hits = [];
  if (path === '/wb/state') {
    /* [MÁY CHỦ TỰ CANH BOSS] Không còn sinh boss theo máy khách hỏi / gợi ý vị trí: wbTick (server.js gọi mỗi 2 giây) tự sinh boss khi tới giờ, tự chọn chỗ. Lệnh này chỉ ĐỌC trạng thái. */
  } else {   // /wb/hit
    const n = nn(b.n);
    if (cur && cur.n === n && cur.hp > 0 && !cur.dead && now < cur.endt) {
      const r = await bossDmg(env, me.id, 'wb' + n, b.ev, now);
      hits = r.hits; const d = Math.floor(Math.min(r.total, cur.hp));
      await env.DB.batch([
        env.DB.prepare('UPDATE tk_wb SET hp=MAX(0,hp-?),dead=CASE WHEN hp-?<=0 THEN 1 ELSE 0 END,nxt=CASE WHEN hp-?<=0 THEN ? ELSE nxt END WHERE n=? AND hp>0 AND dead=0').bind(d, d, d, now + rndNext(), n),
        env.DB.prepare('INSERT INTO tk_wbh(n,user_id,dmg,t) VALUES(?,?,?,?) ON CONFLICT(n,user_id) DO UPDATE SET dmg=dmg+excluded.dmg,t=excluded.t').bind(n, me.id, d, now),
      ]);
      cur = await getCur();
    }
  }
  let mine = 0;
  if (cur) { const m = await env.DB.prepare('SELECT dmg FROM tk_wbh WHERE n=? AND user_id=?').bind(cur.n, me.id).first(); mine = m ? m.dmg : 0; }
  const dead = !!cur && (!!cur.dead || cur.hp <= 0), gone = !!cur && !dead && now >= cur.endt;
  return J({ ok: true, now, mine, hits, boss: cur ? { n: cur.n, k: cur.k, x: cur.x, y: cur.y, city: cur.city, hp: cur.hp, max: WB.hp, dead, gone, endt: cur.endt, nxt: cur.nxt } : null });
}

// ───────────────────────── CHỢ KÝ GỬI ONLINE (/market/*) ─────────────────────────
// Luật ký gửi trang bị theo dòng trên đồ (s = số đóng gói, f = floor((s-1e5)/11/11^10)%11):
//   f=1 chỉ ký VÀNG · f=2 chỉ ký NGỌC · f=3 (2 dòng) ký được CẢ 2 · f=0 không ký được.
// Đá / Sao pha lê / Rương: ký vàng hoặc ngọc tuỳ ý, trong khoảng giá 1 viên (LIMK).
const MK = { slots: 40, days: 7, tax: 0.05, pmin: 0.2, pmax: 3 };
const MK_EQ = ['ao', 'quan', 'giay', 'vuKhi', 'lenhBai', 'nhan', 'ngocBoi', 'gangTay', 'dayChuyen', 'hoPhu'];
const MK_BOX = ['chestBox', 'whiteBox', 'wheelBox'];
const MK_LIMK = {
  sao: { gold: [5e6, 1e8], gem: [100, 9999] }, stone: { gold: [5e5, 1e7], gem: [10, 999] },
  chestBox: { gold: [1e7, 5e8], gem: [200, 50000] }, whiteBox: { gold: [5e6, 3e8], gem: [100, 30000] }, wheelBox: { gold: [3e6, 2e8], gem: [100, 20000] },
};
const mkFlag = (s) => { s = Number(s) || 0; return s >= 1e5 ? Math.floor((s - 1e5) / 11 / Math.pow(11, 10)) % 11 : 0; };
const mkAllowed = (s) => { const f = mkFlag(s); return f === 3 ? ['gold', 'gem'] : f === 2 ? ['gem'] : f === 1 ? ['gold'] : []; };
const mkRef = (lv, cur) => { const g = Math.round(1e5 * Math.pow(1.8, lv - 1)); return cur === 'gem' ? Math.max(5, Math.round(g / 20000)) : g; };
let mkReady = null;
function ensureMk(env) {
  if (!mkReady) mkReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_mk(id INTEGER PRIMARY KEY AUTOINCREMENT,seller INTEGER NOT NULL,rid TEXT NOT NULL,k TEXT NOT NULL DEFAULT \'\',cur TEXT NOT NULL,n INTEGER NOT NULL DEFAULT 1,p INTEGER NOT NULL,item TEXT NOT NULL,status INTEGER NOT NULL DEFAULT 0,buyer INTEGER,buyer_ack INTEGER NOT NULL DEFAULT 0,cancel_ack INTEGER NOT NULL DEFAULT 0,collected INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL,sold_at INTEGER)').run();
    try { await env.DB.prepare('ALTER TABLE tk_mk ADD COLUMN paid INTEGER NOT NULL DEFAULT 0').run(); } catch (e) { /* đã có cột */ }   // [MÁY CHỦ GIỮ SỔ] 1 = tiền mua đã được máy chủ trừ thẳng vào bản lưu người mua
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_mk_st ON tk_mk(status,id)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_mk_sl ON tk_mk(seller,status)').run();
    await env.DB.prepare('CREATE UNIQUE INDEX IF NOT EXISTS tk_mk_rid ON tk_mk(seller,rid)').run();
  })().catch((e) => { mkReady = null; throw e; });
  return mkReady;
}
function mkRow(r) {
  let item = {}; try { item = JSON.parse(r.item); } catch (e) {}
  const o = { id: r.id, k: r.k || '', cur: r.cur, n: r.n, p: r.p, item, sold: r.status === 1 };
  if (r.paid) o.paid = 1;
  if (r.s !== undefined) o.s = r.s || '?';
  return o;
}
function mkCleanItem(x) {
  x = x || {}; const o = {};
  o.id = String(x.id == null ? '' : x.id).slice(0, 24);
  if (x.lv != null) o.lv = Math.floor(Number(x.lv)) || 0;
  if (x.g != null && (x.g === 'nam' || x.g === 'nu')) o.g = x.g;
  if (x.q != null && Number.isFinite(Number(x.q))) o.q = Number(x.q);
  if (x.s != null && Number.isFinite(Number(x.s))) o.s = Number(x.s);
  if (x.u != null && Number.isFinite(Number(x.u)) && Number(x.u) > 0) o.u = Math.min(99, Math.floor(Number(x.u)));   // +N nâng cấp: giữ nguyên khi qua chợ
  if (x.r != null && Number.isFinite(Number(x.r)) && Number(x.r) > 0) o.r = Math.min(99, Math.floor(Number(x.r)));   // ★ đúc sao: giữ nguyên khi qua chợ
  return o;
}
async function marketRoute(path, b, me, env) {
  await ensureMk(env);
  const now = Date.now(), uid = me.id;
  const ids = (a) => (Array.isArray(a) ? a : []).map((v) => Math.floor(Number(v))).filter((v) => v > 0).slice(0, 100);
  // hết hạn: sạp quá 7 ngày chưa bán → tự trả đồ về cho người bán (qua recvCancel)
  try {   // rương ký gửi quá hạn được trả về người bán → ghi nhận đúng số rương trả về (để lúc lưu không bị tính là tự tăng)
    const ex = await env.DB.prepare("SELECT seller,k,n FROM tk_mk WHERE status=0 AND created<? AND k IN ('chestBox','whiteBox','wheelBox')").bind(now - MK.days * 864e5).all();
    for (const x of ex.results || []) { const bn = Math.max(0, Math.floor(Number(x.n) || 0)); await svBalAdd(env, x.seller, x.k === 'chestBox' ? bn : 0, x.k === 'whiteBox' ? bn : 0, x.k === 'wheelBox' ? bn : 0); }
  } catch (e) { /* không chặn chợ */ }
  await env.DB.prepare('UPDATE tk_mk SET status=2 WHERE status=0 AND created<?').bind(now - MK.days * 864e5).run();
  if (Math.random() < 0.03) {
    await env.DB.prepare('DELETE FROM tk_mk WHERE status=1 AND collected=1 AND buyer_ack=1 AND sold_at<?').bind(now - 7 * 864e5).run();
    await env.DB.prepare('DELETE FROM tk_mk WHERE status=2 AND cancel_ack=1 AND created<?').bind(now - 14 * 864e5).run();
  }
  const SEL = 'SELECT id,k,cur,n,p,item,status,paid FROM tk_mk';

  if (path === '/market/list') {
    const r = await env.DB.prepare('SELECT m.id,m.k,m.cur,m.n,m.p,m.item,m.status,a.username AS s FROM tk_mk m LEFT JOIN tk_accounts a ON a.id=m.seller WHERE m.status=0 AND m.seller<>? ORDER BY m.id DESC LIMIT 300').bind(uid).all();
    return J({ ok: true, list: (r.results || []).map(mkRow) });
  }
  if (path === '/market/mine') {
    const sl = await env.DB.prepare(SEL + ' WHERE seller=? AND (status=0 OR (status=1 AND collected=0)) ORDER BY id LIMIT ' + MK.slots).bind(uid).all();
    const rb = await env.DB.prepare(SEL + ' WHERE buyer=? AND status=1 AND buyer_ack=0 ORDER BY id LIMIT 50').bind(uid).all();
    const rc = await env.DB.prepare(SEL + ' WHERE seller=? AND status=2 AND cancel_ack=0 ORDER BY id LIMIT 50').bind(uid).all();
    return J({ ok: true, slots: (sl.results || []).map(mkRow), recvBuy: (rb.results || []).map(mkRow), recvCancel: (rc.results || []).map(mkRow) });
  }
  if (path === '/market/sell') {
    const rid = String(b.rid || '').slice(0, 40);
    if (!rid) return J({ ok: false, err: 'Thiếu mã giao dịch' });
    const dup = await env.DB.prepare('SELECT id FROM tk_mk WHERE seller=? AND rid=?').bind(uid, rid).first();
    if (dup) return J({ ok: true, id: dup.id });
    const cur = b.cur === 'gem' ? 'gem' : b.cur === 'gold' ? 'gold' : '';
    if (!cur) return J({ ok: false, err: 'Loại tiền không hợp lệ' });
    const k = String(b.k || '');
    let item, n = 1, p = 0;
    if (!k) {
      item = mkCleanItem(b.item);
      if (MK_EQ.indexOf(item.id) < 0 || !(item.lv >= 1 && item.lv <= 15)) return J({ ok: false, err: 'Trang bị không hợp lệ' });
      const al = mkAllowed(item.s);
      if (!al.length) return J({ ok: false, err: 'Trang bị chưa có dòng Bày bán vàng / ngọc' });
      if (al.indexOf(cur) < 0) return J({ ok: false, err: cur === 'gem' ? 'Trang bị này chỉ ký gửi được bằng vàng' : 'Trang bị này chỉ ký gửi được bằng ngọc' });
      const r = mkRef(item.lv, cur);
      p = Math.floor(Number(b.p) || 0);
      if (!(p >= Math.max(1, Math.ceil(r * MK.pmin)) && p <= Math.floor(r * MK.pmax))) return J({ ok: false, err: 'Giá ngoài mức cho phép' });
    } else {
      const lm = MK_LIMK[k];
      if (!lm) return J({ ok: false, err: 'Vật phẩm không ký gửi được' });
      item = { id: k === 'sao' ? Math.floor(Number(b.item && b.item.id)) : String((b.item && b.item.id) == null ? '' : b.item.id).slice(0, 24) };
      if (k === 'sao' && !(item.id >= 1 && item.id <= 10)) return J({ ok: false, err: 'Sao không hợp lệ' });
      if (MK_BOX.indexOf(k) >= 0) item.id = k;
      if (k === 'stone' && !item.id) return J({ ok: false, err: 'Đá không hợp lệ' });
      n = Math.floor(Number(b.n) || 0);
      if (!(n >= 1 && n <= 9999)) return J({ ok: false, err: 'Số lượng không hợp lệ' });
      const unit = Math.floor(Number(b.unit) || 0), rg = lm[cur];
      if (!(unit >= rg[0] && unit <= rg[1])) return J({ ok: false, err: 'Giá 1 viên phải từ ' + rg[0] + ' đến ' + rg[1] });
      p = unit * n;
    }
    const cnt = await env.DB.prepare('SELECT COUNT(*) AS c FROM tk_mk WHERE seller=? AND (status=0 OR (status=1 AND collected=0))').bind(uid).first();
    if (cnt && cnt.c >= MK.slots) return J({ ok: false, err: 'Sạp đã đầy (' + MK.slots + '/' + MK.slots + ')' });
    let took = null;
    const match = { u: b.u, r: b.r };
    if (b.sv) { took = await mkMove(env, uid, k, item, n, match, -1); if (took.err) return J({ ok: false, err: took.err }); }
    else if (sv2Block(env)) return J({ ok: false, err: 'Hãy tải lại trang để cập nhật game' });
    try {
      const r = await env.DB.prepare('INSERT INTO tk_mk(seller,rid,k,cur,n,p,item,created) VALUES(?,?,?,?,?,?,?,?)').bind(uid, rid, k, cur, n, p, JSON.stringify(item), now).run();
      return J({ ok: true, id: r.meta && r.meta.last_row_id, svV: took ? took.svV : undefined });
    } catch (e) {
      let svV; if (took) svV = (await mkMove(env, uid, k, item, n, match, 1)).svV;
      return J({ ok: false, err: 'Không đăng bán được, thử lại', svV });
    }
  }
  if (path === '/market/buy') {
    const id = Math.floor(Number(b.id) || 0);
    const row = await env.DB.prepare(SEL + ' WHERE id=?').bind(id).first();
    if (!row || row.status !== 0) return J({ ok: false, err: 'Vật phẩm không còn nữa' });
    const own = await env.DB.prepare('SELECT seller FROM tk_mk WHERE id=?').bind(id).first();
    if (own && own.seller === uid) return J({ ok: false, err: 'Đây là sạp của bạn' });
    const r = await env.DB.prepare('UPDATE tk_mk SET status=1,buyer=?,sold_at=? WHERE id=? AND status=0').bind(uid, now, id).run();
    if (!r.meta || r.meta.changes !== 1) return J({ ok: false, err: 'Có người mua trước bạn rồi' });
    // [MÁY CHỦ GIỮ SỔ] máy chủ tự TRỪ TIỀN thẳng vào bản lưu người mua (đọc số dư thật, không tin số máy khách báo). Không đủ tiền → trả lại sạp.
    const undo = async (msg) => { await env.DB.prepare('UPDATE tk_mk SET status=0,buyer=NULL,sold_at=NULL WHERE id=? AND buyer=? AND status=1 AND buyer_ack=0').bind(id, uid).run(); return J({ ok: false, err: msg }); };
    const K = row.cur === 'gem' ? 'gem' : 'gold';
    const pay = await svEdit(env, uid, async (S) => {
      if (svNum(S[K]) < row.p) return { err: 'Không đủ ' + (K === 'gem' ? 'ngọc xanh' : 'vàng') + ' để mua' };
      S[K] = svNum(S[K]) - row.p;
      return { changed: true, ok: true, cur: K, cost: row.p };
    });
    if (!pay || pay.err || !pay.ok) return undo((pay && pay.err) || 'Máy chủ đang bận, hãy thử lại');
    try { await env.DB.prepare('UPDATE tk_mk SET paid=1 WHERE id=? AND buyer=?').bind(id, uid).run(); row.paid = 1; } catch (e) { row.paid = 1; }
    if (MK_BOX.indexOf(row.k) >= 0) { const bn = Math.max(0, Math.floor(Number(row.n) || 0)); await svBalAdd(env, uid, row.k === 'chestBox' ? bn : 0, row.k === 'whiteBox' ? bn : 0, row.k === 'wheelBox' ? bn : 0); }
    return J({ ok: true, buy: mkRow(row), paid: true, cur: K, cost: row.p, svV: pay.svV });
  }
  if (path === '/market/ack') {
    const a = ids(b.ids);
    if (a.length) {
      const q = a.map(() => '?').join(',');
      await env.DB.batch([
        env.DB.prepare('UPDATE tk_mk SET buyer_ack=1 WHERE status=1 AND buyer=? AND id IN (' + q + ')').bind(uid, ...a),
        env.DB.prepare('UPDATE tk_mk SET cancel_ack=1 WHERE status=2 AND seller=? AND id IN (' + q + ')').bind(uid, ...a),
      ]);
    }
    return J({ ok: true });
  }
  if (path === '/market/collect') {
    const id = Math.floor(Number(b.id) || 0);
    const rows = (await env.DB.prepare('SELECT id,cur,p FROM tk_mk WHERE seller=? AND status=1 AND collected=0' + (id ? ' AND id=?' : '') + ' LIMIT 100').bind(...(id ? [uid, id] : [uid])).all()).results || [];
    if (!rows.length) return J({ ok: true, n: 0, gold: 0, gem: 0 });
    const rs = await env.DB.batch(rows.map((x) => env.DB.prepare('UPDATE tk_mk SET collected=1 WHERE id=? AND seller=? AND status=1 AND collected=0').bind(x.id, uid)));
    let gold = 0, gem = 0, n = 0;
    const got = [];
    rows.forEach((x, i) => {
      if (rs[i] && rs[i].meta && rs[i].meta.changes === 1) { const g = Math.floor(x.p * (1 - MK.tax)); if (x.cur === 'gem') gem += g; else gold += g; n++; got.push(x.id); }
    });
    if (!n) return J({ ok: true, n: 0, gold: 0, gem: 0 });
    // [MÁY CHỦ GIỮ SỔ] cộng thẳng vào bản lưu người bán; nếu cộng hỏng thì mở lại các sạp vừa nhận để lần sau nhận lại (không mất tiền)
    const pay = await svEdit(env, uid, async (S) => {
      S.gold = svNum(S.gold) + gold; S.gem = svNum(S.gem) + gem;
      return { changed: true, ok: true };
    });
    if (!pay || pay.err || !pay.ok) {
      try { await env.DB.batch(got.map((g) => env.DB.prepare('UPDATE tk_mk SET collected=0 WHERE id=? AND seller=? AND status=1 AND collected=1').bind(g, uid))); } catch (e) { /* bỏ qua */ }
      return J({ ok: false, err: (pay && pay.err) || 'Máy chủ đang bận, hãy thử lại' });
    }
    return J({ ok: true, n, gold, gem, paid: true, svV: pay.svV });
  }
  if (path === '/market/down') {
    const id = Math.floor(Number(b.id) || 0);
    try {   // hạ sạp: rương được trả về người bán → ghi nhận đúng số rương trả về
      const dn = await env.DB.prepare("SELECT k,n FROM tk_mk WHERE seller=? AND status=0 AND k IN ('chestBox','whiteBox','wheelBox')" + (id ? ' AND id=?' : '')).bind(...(id ? [uid, id] : [uid])).all();
      for (const x of dn.results || []) { const bn = Math.max(0, Math.floor(Number(x.n) || 0)); await svBalAdd(env, uid, x.k === 'chestBox' ? bn : 0, x.k === 'whiteBox' ? bn : 0, x.k === 'wheelBox' ? bn : 0); }
    } catch (e) { /* không chặn chợ */ }
    await env.DB.prepare('UPDATE tk_mk SET status=2 WHERE seller=? AND status=0' + (id ? ' AND id=?' : '')).bind(...(id ? [uid, id] : [uid])).run();
    return J({ ok: true });
  }
  return J({ ok: false, err: 'Không có đường dẫn này' }, 404);
}

// ───────────────────────── GIAO DỊCH GIỮA NGƯỜI CHƠI (/trade/*) ─────────────────────────
// Luồng: open (mời) → idle (bên kia thấy lời mời) → accept/decline → poll mỗi ~1,2s + msg {lock|unlock|agree|cancel}
//        → commit (chốt đúng 1 lần, kết quả lấy từ bản KHÓA lưu trên máy chủ) → ack (mỗi bên áp xong thì báo).
// st: 0 = chờ chấp nhận · 1 = đang giao dịch · 2 = đã chốt · 3 = hủy/từ chối/hết hạn.
// Giao dịch đã chốt mà máy chưa kịp áp (tắt app) sẽ nằm trong /trade/idle → pend cho tới khi /trade/ack.
const TR = { maxItems: 12, inviteSec: 30, idleMin: 10, keepDays: 7, goldSlack: 1, goldSlackAdd: 0 };   // client đã đồng bộ save ngay trước khi Khóa nên không cần nới nữa
const TR_BOX = ['chestBox', 'whiteBox', 'wheelBox'];
const TR_F = ['id', 'lv', 'g', 'q', 's', 'u', 'r'];   // khớp FIELDS trong game
let trReady = null;
function ensureTrade(env) {
  if (!trReady) trReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_trade(id INTEGER PRIMARY KEY AUTOINCREMENT,a INTEGER NOT NULL,b INTEGER NOT NULL,st INTEGER NOT NULL DEFAULT 0,a_lock TEXT,b_lock TEXT,a_ok INTEGER NOT NULL DEFAULT 0,b_ok INTEGER NOT NULL DEFAULT 0,a_ack INTEGER NOT NULL DEFAULT 0,b_ack INTEGER NOT NULL DEFAULT 0,res TEXT,t0 INTEGER NOT NULL,t1 INTEGER NOT NULL)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_trade_a ON tk_trade(a,st)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_trade_b ON tk_trade(b,st)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_trade_ev(id INTEGER PRIMARY KEY AUTOINCREMENT,tid INTEGER NOT NULL,frm INTEGER NOT NULL,m TEXT NOT NULL,t INTEGER NOT NULL)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_trade_ev_t ON tk_trade_ev(tid,id)').run();
  })().catch((e) => { trReady = null; throw e; });
  return trReady;
}
const la_uid = (t, w) => (w === 'a' ? t.a : t.b);
function trCleanItems(a) {
  const out = [], box = {};
  for (const x of (Array.isArray(a) ? a : []).slice(0, TR.maxItems)) {
    if (!x || typeof x !== 'object') return null;
    if (x.k === 'box') {
      if (TR_BOX.indexOf(x.key) < 0) return null;
      box[x.key] = (box[x.key] || 0) + 1;
      out.push({ k: 'box', key: x.key });
    } else if (x.k === 'eq') {
      const o = { k: 'eq' };
      for (const f of TR_F) {
        const v = x[f];
        if (typeof v === 'number' && Number.isFinite(v)) o[f] = v;
        else if (typeof v === 'string' && v.length <= 24) o[f] = v;
        else if (typeof v === 'boolean') o[f] = v;
      }
      if (!o.id) return null;
      out.push(o);
    } else return null;
  }
  return out;
}
// Trạng thái ví + túi đồ của người chơi theo bản save mới nhất trên máy chủ,
// đã TRỪ những gì họ đã đưa đi trong các giao dịch chốt SAU lần lưu đó (chặn đưa 1 món/1 số vàng 2 lần khi save chưa kịp lên).
const trSame = (x, y) => TR_F.every((f) => (x[f] == null ? null : x[f]) === (y[f] == null ? null : y[f]));
async function trState(env, uid) {
  try {
    const sv = await env.DB.prepare('SELECT data,updated FROM tk_saves WHERE user_id=?').bind(uid).first();
    if (!sv) return null;
    const t = await unpackSave(sv.data);
    const S = t && JSON.parse(JSON.parse(t)['chibi-rpg'] || 'null');
    if (!S || typeof S !== 'object') return null;
    const st = { gold: Math.max(0, Math.floor(Number(S.gold) || 0)), bag: Array.isArray(S.forgeBag) ? S.forgeBag.filter((x) => x && typeof x === 'object').slice() : [], box: {} };
    for (const k of TR_BOX) st.box[k] = Math.max(0, Math.floor(Number(S[k]) || 0));
    const rows = (await env.DB.prepare('SELECT a,res FROM tk_trade WHERE st=2 AND t1>? AND (a=? OR b=?)').bind(sv.updated || 0, uid, uid).all()).results || [];
    for (const r of rows) {
      let o; try { o = JSON.parse(r.res || '{}'); } catch (e) { continue; }
      const mine = o[r.a === uid ? 'a' : 'b']; if (!mine) continue;
      st.gold = Math.max(0, st.gold - (mine.gold | 0));
      for (const x of mine.items || []) {
        if (x.k === 'box') { if (st.box[x.key] > 0) st.box[x.key]--; }
        else { const i = st.bag.findIndex((y) => trSame(y, x)); if (i >= 0) st.bag.splice(i, 1); }
      }
    }
    return st;
  } catch (e) { return null; }
}
// kiểm tra số vàng + từng món đưa ra thật sự có trong ví/túi; trả về '' nếu hợp lệ, ngược lại là lời báo lỗi
async function trCheck(env, uid, items, gold) {
  const st = await trState(env, uid);
  if (!st) return 'Chưa đọc được hành trang của bạn trên máy chủ, thử lại sau vài giây';
  // vàng: nới nhẹ vì save có độ trễ (chỉnh TR.goldSlack / TR.goldSlackAdd)
  if (gold > Math.floor(st.gold * TR.goldSlack) + TR.goldSlackAdd) return 'Số vàng vượt quá số dư';
  const need = {};
  for (const x of items) {
    if (x.k === 'box') {
      need[x.key] = (need[x.key] || 0) + 1;
      if (need[x.key] > st.box[x.key]) return 'Không đủ rương để giao dịch';
    } else {
      const i = st.bag.findIndex((y) => trSame(y, x));
      if (i < 0) return 'Có vật phẩm không còn trong hành trang (nếu vừa nhặt, đợi vài giây cho máy chủ đồng bộ rồi thử lại)';
      st.bag.splice(i, 1);   // mỗi món trong túi chỉ được dùng 1 lần
    }
  }
  return '';
}

/* ═════ [PHƯƠNG ÁN 2 · BƯỚC 1] MÁY CHỦ LÀ CHỦ KHO ĐỒ CỦA GIAO DỊCH ═════
   Trước đây: máy chủ chỉ KIỂM đồ, còn việc trừ/cộng do máy người chơi tự làm → hack máy không trừ đồ thì đồ nhân đôi.
   Bây giờ: khi chốt, MÁY CHỦ tự trừ đồ/vàng bên đưa và cộng cho bên nhận ngay trong bản save lưu trên máy chủ.
   Mỗi lần /save và /load máy chủ lại ép: giao dịch nào chưa có trong S.trDone của bản save gửi lên thì tự áp vào (đúng 1 lần).
   Tắt nhanh (quay về cách cũ): đặt biến môi trường TRADE_SERVER_APPLY = 0. */
const trOn = (env) => String(env.TRADE_SERVER_APPLY) !== '0';
async function trRowsOf(env, uid) {
  return (await env.DB.prepare('SELECT id,a,b,res FROM tk_trade WHERE st=2 AND t1>? AND (a=? OR b=?) ORDER BY id DESC LIMIT 40').bind(Date.now() - TR.keepDays * 864e5, uid, uid).all()).results || [];
}
// áp các giao dịch đã chốt vào 1 gói save (chuỗi JSON ngoài). Trả null nếu không có gì để áp.
function trApplyOuter(outerText, uid, rows) {
  let outer, S;
  try { outer = JSON.parse(outerText); S = JSON.parse(outer['chibi-rpg'] || 'null'); } catch (e) { return null; }
  if (!S || typeof S !== 'object') return null;
  if (!Array.isArray(S.trDone)) S.trDone = [];
  if (!Array.isArray(S.forgeBag)) S.forgeBag = [];
  const lack = []; let n = 0;
  for (const r of rows.slice().reverse()) {            // cũ trước, mới sau
    const key = String(r.id);
    if (S.trDone.indexOf(key) >= 0) continue;
    let o; try { o = JSON.parse(r.res || '{}'); } catch (e) { continue; }
    const mine = o[r.a === uid ? 'a' : 'b'], theirs = o[r.a === uid ? 'b' : 'a'];
    if (!mine || !theirs) continue;
    for (const x of mine.items || []) {
      if (x.k === 'box') {
        if ((Number(S[x.key]) || 0) > 0) S[x.key] = Math.floor(Number(S[x.key])) - 1; else lack.push([r.id, 'box']);
      } else {
        const i = S.forgeBag.findIndex((y) => y && trSame(y, x));
        if (i >= 0) S.forgeBag.splice(i, 1); else lack.push([r.id, 'eq']);
      }
    }
    for (const x of theirs.items || []) {
      if (x.k === 'box') S[x.key] = Math.max(0, Math.floor(Number(S[x.key]) || 0)) + 1;
      else { const it = {}; for (const f of TR_F) if (x[f] != null) it[f] = x[f]; S.forgeBag.push(it); }
    }
    const g0 = Math.max(0, Math.floor(Number(S.gold) || 0)), out = mine.gold | 0;
    if (out > g0) lack.push([r.id, 'gold']);
    S.gold = Math.max(0, g0 - out) + (theirs.gold | 0);
    S.trDone.push(key); n++;
  }
  if (!n) return null;
  if (S.trDone.length > 100) S.trDone.splice(0, S.trDone.length - 100);
  outer['chibi-rpg'] = JSON.stringify(S);
  return { text: JSON.stringify(outer), n, lack };
}
async function trFlagLack(env, uid, lack) {
  try {
    if (!lack || !lack.length) return;
    await ensureFlags(env);
    for (const l of lack.slice(0, 5)) await env.DB.prepare('INSERT INTO tk_flags(user_id,kind,before,after,allowed,created) VALUES(?,?,?,?,?,?)').bind(uid, 'trade-lack-' + l[1], l[0], 1, 0, Date.now()).run();
  } catch (e) {}
}
// /save: ép giao dịch vào bản save người chơi gửi lên
// [VÍ MÁY CHỦ] vàng/ngọc chỉ được TĂNG bằng phần máy chủ đã cấp (tk_credits) hoặc đã tự cộng vào bản lưu. Phần máy người chơi tự cộng bị cắt. Tắt khi cần: SV_WALLET=0.
// [SỔ TRANG BỊ] mỗi món trong bản lưu mới phải ứng với 1 món máy chủ đang giữ (cùng loại, cùng bậc; nâng cấp / sao / chỉ số không được cao hơn). Món lạ bị xóa. Tắt khi cần: SV_ITEMS=0.
function svItemCheck(old, S, first) {
  const n = (v) => Math.floor(svNum(v)), q = (v) => Math.max(1, svNum(v) || 1);
  const list = (s) => {
    const a = [];
    for (const id of Object.keys(s.equip || {})) if (n(s.equip[id]) > 0) a.push({ id, lv: n(s.equip[id]), q: q(s.equipQ && s.equipQ[id]), u: n(s.equipU && s.equipU[id]), r: n(s.equipR && s.equipR[id]), worn: 1 });
    for (const x of Array.isArray(s.forgeBag) ? s.forgeBag : []) if (x) a.push({ id: String(x.id), lv: n(x.lv), q: q(x.q), u: n(x.u), r: n(x.r), x });
    return a;
  };
  const rank = (a, b) => (a.u + a.r) - (b.u + b.r) || a.q - b.q;
  const have = old ? list(old).sort(rank) : [], bad = [];
  for (const it of list(S).sort((a, b) => rank(b, a))) {
    const i = have.findIndex((h) => h.id === it.id && h.lv === it.lv && h.u >= it.u && h.r >= it.r && h.q >= it.q - 1e-9);
    if (i >= 0) have.splice(i, 1);
    else if (!(first && it.lv === 1 && !it.u && !it.r && it.q === 1)) bad.push(it);
  }
  for (const it of bad) {
    if (it.worn) { for (const f of ['equip', 'equipQ', 'equipS', 'equipU', 'equipR']) if (S[f]) S[f][it.id] = 0; }
    else S.forgeBag.splice(S.forgeBag.indexOf(it.x), 1);
  }
  return bad;
}
// [BƯỚC 3 · TIỀM NĂNG] /save: tiềm năng (S.tn) chỉ được TĂNG đúng bằng phần Sức mạnh máy chủ đã duyệt tăng trong lần lưu này (đòn đánh thật qua /sv/hit cộng đồng thời +n TN và +n SM).
// Mọi nguồn khác (nhiệm vụ, lì xì, rương, mốc...) do máy chủ tự sửa bản lưu (svEdit) nên đã nằm sẵn trong bản lưu cũ → máy khách tự cộng thêm sẽ bị cắt. Giảm tiềm năng (tiêu) luôn được chấp nhận.
// Trả về {tn} (giá trị đúng) nếu phải sửa, ngược lại null. Tắt bằng SV_TNAUTH=0.
function svTnClamp(S, oldS) {
  if (!oldS) return null;   // lần lưu đầu của nhân vật: chưa có mốc so sánh
  const base = svNum(oldS.tn), cur = svNum(S.tn), gain = cur - base;
  if (!(gain > 0)) return null;
  const smGain = Math.max(0, svNum(S.sm) - svNum(oldS.sm));
  if (gain <= smGain) return null;
  S.tn = base + smGain;
  return { tn: S.tn, cut: gain - smGain, base };
}
async function walletClamp(env, uid, d, out) {
  if (String(env.SV_WALLET || '1') === '0') return d;
  await ensureCredits(env);
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_wallet(user_id INTEGER PRIMARY KEY,last INTEGER NOT NULL,g REAL NOT NULL,m REAL NOT NULL)').run();
  await trSettleSave(env, uid);   // giao dịch đã chốt được cộng vào bản lưu máy chủ trước khi so
  const parse = async (z) => { const t = z && (await unpackSave(z)); if (!t) return null; const o = JSON.parse(t), S = JSON.parse(o['chibi-rpg'] || 'null'); return S ? { o, S, cid: svCid(o) } : null; };
  const nw = await parse(d);
  if (!nw) return d;
  const r0 = await env.DB.prepare('SELECT data FROM tk_saves WHERE user_id=?').bind(uid).first();
  const old = await parse(r0 && r0.data);
  let row = await env.DB.prepare('SELECT last,g,m FROM tk_wallet WHERE user_id=?').bind(uid).first() || { last: 0, g: 0, m: 0 };
  const q = await env.DB.prepare("SELECT COALESCE(MAX(id),0) AS last,COALESCE(SUM(CASE WHEN kind='gold' THEN amount END),0) AS g,COALESCE(SUM(CASE WHEN kind='gem' THEN amount END),0) AS m FROM tk_credits WHERE user_id=? AND id>?").bind(uid, row.last).first();
  const bank = { gold: row.g + q.g, gem: row.m + q.m }, cut = { gold: 0, gem: 0 };
  for (const [f, start] of [['gold', svEnv(env, 'SV_START_GOLD', 0)], ['gem', svEnv(env, 'SV_START_GEM', 0)]]) {
    const has = old && old.cid === nw.cid, base = has ? svNum(old.S[f]) : start;
    const gain = svNum(nw.S[f]) - base;
    if (gain <= 0) continue;
    const ok = Math.min(gain, bank[f]);
    bank[f] -= ok;
    if (gain > ok) { cut[f] = gain - ok; nw.S[f] = base + ok; await svFlag(env, uid, nw.cid, 'wallet_cut:' + f, base, base + gain, base + ok); }
  }
  await env.DB.prepare('INSERT INTO tk_wallet VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET last=excluded.last,g=excluded.g,m=excluded.m').bind(uid, Math.max(row.last, q.last), bank.gold, bank.gem).run();
  if (String(env.SV_ITEMS || '1') !== '0') {
    const same = old && old.cid === nw.cid, bad = svItemCheck(same ? old.S : null, nw.S, !same);
    if (bad.length) { out.items = bad.length; await svFlag(env, uid, nw.cid, 'item_cut:' + bad[0].id + ':' + bad[0].lv, 0, bad.length, 0); }
  }
  if (String(env.SV_MT || '1') !== '0') {
    try { const fx = await svMtClamp(env, uid, nw.cid, nw.S); if (fx) out.mt = fx; } catch (e) { console.error('[mt]', e && e.message); }
  }
  if (String(env.SV_SMAUTH || '1') !== '0') {
    try { const fx = await svSmClamp(env, uid, nw.cid, nw.S, old && old.cid === nw.cid ? old.S : null); if (fx) out.sm = fx.sm; } catch (e) { console.error('[sm]', e && e.message); }
  }
  if (String(env.SV_TNAUTH || '1') !== '0') {   // [BƯỚC 3] tiềm năng: chỉ tăng theo phần Sức mạnh đã duyệt (chạy SAU svSmClamp để dùng SM đã chuẩn)
    try { const fx = svTnClamp(nw.S, old && old.cid === nw.cid ? old.S : null); if (fx) { out.tn = fx.tn; await svFlag(env, uid, nw.cid, 'tn_cut', fx.base, fx.tn + fx.cut, fx.tn); } } catch (e) { console.error('[tn]', e && e.message); }
  }
  if (!cut.gold && !cut.gem && !out.items && !out.mt && out.sm == null && out.tn == null) return d;
  out.wallet = cut;
  nw.o['chibi-rpg'] = JSON.stringify(nw.S);
  return await packSave(JSON.stringify(nw.o));
}
async function trEnforce(env, uid, packed) {
  if (!trOn(env)) return packed;
  try {
    await ensureTrade(env);
    const rows = await trRowsOf(env, uid);
    if (!rows.length) return packed;
    const t = await unpackSave(packed);
    if (!t) return packed;
    const r = trApplyOuter(t, uid, rows);
    if (!r) return packed;
    await trFlagLack(env, uid, r.lack);
    return await packSave(r.text);
  } catch (e) { return packed; }
}
// chốt xong / đăng nhập: áp thẳng vào save đang lưu trên máy chủ (khóa lạc quan theo cột updated, thử lại tối đa 4 lần)
async function trSettleSave(env, uid) {
  if (!trOn(env)) return;
  try {
    await ensureTrade(env);
    for (let k = 0; k < 4; k++) {
      const sv = await env.DB.prepare('SELECT data,updated FROM tk_saves WHERE user_id=?').bind(uid).first();
      if (!sv) return;
      const rows = await trRowsOf(env, uid);
      if (!rows.length) return;
      const t = await unpackSave(sv.data);
      if (!t) return;
      const r = trApplyOuter(t, uid, rows);
      if (!r) return;
      const packed = await packSave(r.text);
      const u = await env.DB.prepare('UPDATE tk_saves SET data=?,updated=? WHERE user_id=? AND updated=?').bind(packed, Math.max(Date.now(), (sv.updated || 0) + 1), uid, sv.updated).run();
      if (u && u.meta && u.meta.changes > 0) { await trFlagLack(env, uid, r.lack); return; }
    }
  } catch (e) {}
}
async function tradeRoute(path, b, me, env) {
  await ensureTrade(env);
  const DB = env.DB, now = Date.now(), uid = me.id;
  const tid = Math.floor(Number(b.tid)) || 0;
  const changed = (r) => !!(r && r.meta && r.meta.changes > 0);
  const addEv = (id, m) => DB.prepare('INSERT INTO tk_trade_ev(tid,frm,m,t) VALUES(?,?,?,?)').bind(id, uid, JSON.stringify(m), now).run();
  const getT = () => DB.prepare('SELECT * FROM tk_trade WHERE id=? AND (a=? OR b=?)').bind(tid, uid, uid).first();
  if (Math.random() < 0.02) {   // dọn rác
    await DB.prepare('DELETE FROM tk_trade WHERE t1<?').bind(now - TR.keepDays * 864e5).run();
    await DB.prepare('DELETE FROM tk_trade_ev WHERE t<?').bind(now - TR.keepDays * 864e5).run();
  }
  // hết hạn: lời mời quá lâu / giao dịch bỏ dở quá lâu
  const expire = async (t) => {
    if (t.st === 0 && t.t0 < now - (TR.inviteSec + 3) * 1000) { await DB.prepare('UPDATE tk_trade SET st=3,t1=? WHERE id=? AND st=0').bind(now, t.id).run(); t.st = 3; }
    else if (t.st === 1 && t.t1 < now - TR.idleMin * 60000) { await DB.prepare('UPDATE tk_trade SET st=3,t1=? WHERE id=? AND st=1').bind(now, t.id).run(); t.st = 3; }
    return t;
  };
  const side = (t) => (t.a === uid ? 'a' : 'b');
  const resFor = (t) => {
    let r = {}; try { r = JSON.parse(t.res || '{}'); } catch (e) {}
    const s = side(t), o = s === 'a' ? 'b' : 'a';
    return { tid: t.id, mine: r[s] || { items: [], gold: 0 }, theirs: r[o] || { items: [], gold: 0 } };
  };

  if (path === '/trade/open') {
    const to = String(b.to || '').slice(0, 40);
    if (!to) return J({ ok: false, err: 'Thiếu tên người chơi' });
    const u = await DB.prepare('SELECT a.id,COALESCE(r.name,a.username) AS n FROM tk_accounts a LEFT JOIN tk_rank r ON r.user_id=a.id WHERE COALESCE(r.name,a.username)=? LIMIT 1').bind(to).first();
    if (!u || u.id === uid) return J({ ok: false, err: 'Không tìm thấy người chơi' });
    const busy = await DB.prepare('SELECT id FROM tk_trade WHERE ((st=0 AND t0>?) OR (st=1 AND t1>?)) AND (a IN(?,?) OR b IN(?,?)) LIMIT 1').bind(now - (TR.inviteSec + 3) * 1000, now - TR.idleMin * 60000, uid, u.id, uid, u.id).first();
    if (busy) return J({ ok: false, err: 'Một trong hai người đang giao dịch' });
    const r = await DB.prepare('INSERT INTO tk_trade(a,b,st,t0,t1) VALUES(?,?,0,?,?)').bind(uid, u.id, now, now).run();
    return J({ ok: true, tid: r.meta.last_row_id, name: u.n });
  }
  if (path === '/trade/idle') {
    const inv = (await DB.prepare('SELECT t.id AS tid,COALESCE(r.name,a.username) AS n FROM tk_trade t JOIN tk_accounts a ON a.id=t.a LEFT JOIN tk_rank r ON r.user_id=t.a WHERE t.b=? AND t.st=0 AND t.t0>? ORDER BY t.id DESC LIMIT 3').bind(uid, now - TR.inviteSec * 1000).all()).results || [];
    const pr = (await DB.prepare('SELECT * FROM tk_trade WHERE st=2 AND t1>? AND ((a=? AND a_ack=0) OR (b=? AND b_ack=0)) ORDER BY id LIMIT 20').bind(now - TR.keepDays * 864e5, uid, uid).all()).results || [];
    return J({ ok: true, inv: inv.map((x) => ({ tid: x.tid, from: x.n })), pend: pr.map(resFor) });
  }
  if (path === '/trade/accept') {
    const r = await DB.prepare('UPDATE tk_trade SET st=1,t1=? WHERE id=? AND b=? AND st=0 AND t0>?').bind(now, tid, uid, now - (TR.inviteSec + 2) * 1000).run();
    return changed(r) ? J({ ok: true }) : J({ ok: false, err: 'Lời mời đã hết hạn' });
  }
  if (path === '/trade/decline') {
    await DB.prepare('UPDATE tk_trade SET st=3,t1=? WHERE id=? AND b=? AND st=0').bind(now, tid, uid).run();
    return J({ ok: true });
  }
  if (path === '/trade/poll') {
    let t = await getT(); if (!t) return J({ ok: false, gone: true });
    t = await expire(t);
    const after = Math.max(0, Math.floor(Number(b.after)) || 0);
    const rows = (await DB.prepare('SELECT id,m FROM tk_trade_ev WHERE tid=? AND id>? AND frm<>? ORDER BY id LIMIT 50').bind(tid, after, uid).all()).results || [];
    let last = after;
    const ev = rows.map((x) => { last = Math.max(last, x.id); try { return JSON.parse(x.m); } catch (e) { return null; } }).filter(Boolean);
    return J({ ok: true, st: t.st, ev, last });
  }
  if (path === '/trade/msg') {
    let t = await getT(); if (!t) return J({ ok: false, err: 'Giao dịch không còn nữa' });
    t = await expire(t);
    const m = b.m && typeof b.m === 'object' ? b.m : {}, s = side(t), o = s === 'a' ? 'b' : 'a';
    if (m.t === 'cancel') {
      if (t.st === 0 || t.st === 1) {
        const r = await DB.prepare('UPDATE tk_trade SET st=3,t1=? WHERE id=? AND st IN(0,1)').bind(now, tid).run();
        if (changed(r) && t.st === 1) await addEv(tid, { t: 'cancel' });
      }
      return J({ ok: true });
    }
    if (t.st !== 1) return J({ ok: false, err: t.st === 0 ? 'Đối phương chưa chấp nhận' : 'Giao dịch đã kết thúc' });
    if (m.t === 'lock') {
      const items = trCleanItems(m.items), gold = Math.floor(Number(m.gold)) || 0;
      if (!items || gold < 0) return J({ ok: false, err: 'Dữ liệu giao dịch không hợp lệ' });
      const why = await trCheck(env, uid, items, gold);
      if (why) return J({ ok: false, err: why });
      const lk = JSON.stringify({ items, gold });
      const r = await DB.prepare('UPDATE tk_trade SET ' + s + '_lock=?,a_ok=0,b_ok=0,t1=? WHERE id=? AND st=1').bind(lk, now, tid).run();
      if (!changed(r)) return J({ ok: false, err: 'Giao dịch đã kết thúc' });
      await addEv(tid, { t: 'lock', items, gold });
      return J({ ok: true });
    }
    if (m.t === 'unlock') {
      const r = await DB.prepare('UPDATE tk_trade SET ' + s + '_lock=NULL,a_ok=0,b_ok=0,t1=? WHERE id=? AND st=1').bind(now, tid).run();
      if (!changed(r)) return J({ ok: false, err: 'Giao dịch đã kết thúc' });
      await addEv(tid, { t: 'unlock' });
      return J({ ok: true });
    }
    if (m.t === 'agree') {
      const r = await DB.prepare('UPDATE tk_trade SET ' + s + "_ok=1,t1=? WHERE id=? AND st=1 AND a_lock IS NOT NULL AND b_lock IS NOT NULL").bind(now, tid).run();
      if (!changed(r)) return J({ ok: false, err: 'Cả hai phải khóa trước' });
      await addEv(tid, { t: 'agree' });
      return J({ ok: true });
    }
    return J({ ok: false, err: 'Lệnh không hợp lệ' });
  }
  if (path === '/trade/commit') {
    let t = await getT(); if (!t) return J({ ok: false, err: 'Giao dịch không còn nữa' });
    t = await expire(t);
    if (t.st === 2) { await trSettleSave(env, t.a); await trSettleSave(env, t.b); return J({ ok: true, ...resFor(t) }); }   // bên kia chốt rồi: trả lại cùng kết quả (áp lại là no-op nếu đã áp)
    if (t.st !== 1) return J({ ok: false, err: 'Giao dịch đã bị hủy' });
    if (!t.a_lock || !t.b_lock || !t.a_ok || !t.b_ok) return J({ ok: false, err: 'Hai bên chưa cùng đồng ý' });
    let la, lb; try { la = JSON.parse(t.a_lock); lb = JSON.parse(t.b_lock); } catch (e) { return J({ ok: false, err: 'Dữ liệu giao dịch lỗi' }); }
    // kiểm lại vàng + đồ của cả hai ngay lúc chốt; sai thì hủy cả giao dịch
    const why = (await trCheck(env, t.a, la.items, la.gold)) || (await trCheck(env, t.b, lb.items, lb.gold));
    if (why) {
      const c = await DB.prepare('UPDATE tk_trade SET st=3,t1=? WHERE id=? AND st=1').bind(now, tid).run();
      if (changed(c)) await addEv(tid, { t: 'cancel' });
      return J({ ok: false, err: 'Giao dịch bị hủy: ' + why });
    }
    const r = await DB.prepare('UPDATE tk_trade SET st=2,t1=?,res=? WHERE id=? AND st=1 AND a_ok=1 AND b_ok=1 AND a_lock IS NOT NULL AND b_lock IS NOT NULL').bind(now, JSON.stringify({ a: la, b: lb }), tid).run();
    t = await getT();
    if (!changed(r) && (!t || t.st !== 2)) return J({ ok: false, err: 'Giao dịch không thể chốt' });
    await trSettleSave(env, la_uid(t, 'a')); await trSettleSave(env, la_uid(t, 'b'));   // MÁY CHỦ tự trừ/cộng đồ + vàng vào save của cả hai
    return J({ ok: true, ...resFor(t) });
  }
  if (path === '/trade/ack') {
    const t = await getT();
    if (t && t.st === 2) await DB.prepare('UPDATE tk_trade SET ' + side(t) + '_ack=1 WHERE id=?').bind(tid).run();
    return J({ ok: true });
  }
  return J({ ok: false, err: 'Không có đường dẫn này' }, 404);
}


/* ═════ PHẦN THƯỞNG DO MÁY CHỦ TUNG (/reward/boss · /reward/chest · /reward/tieu) ═════
   Bảng tỉ lệ copy từ game. Muốn đổi tỉ lệ: sửa các hằng RW_* bên dưới rồi deploy lại worker (game không cần sửa).
   Vàng/ngọc máy chủ phát được ghi vào tk_credits (đã nhận sẵn) để chặn-hack /save biết đó là nguồn hợp lệ. */
const RW_TYPES = ['ao', 'quan', 'giay', 'vuKhi', 'lenhBai', 'nhan', 'ngocBoi', 'gangTay', 'dayChuyen', 'hoPhu'];
const RW_CHEST = { star: [45, 30, 20, 5], both: 0.1, gem: 0.5, lvMin: 1, lvMax: 15, minMs: 150 };   // rương trang bị: tỉ lệ 1/2/3/4 lỗ sao · 10% ký cả vàng+ngọc · 50% (phần còn lại) ký ngọc, còn lại ký vàng
const RW_BOSS = { rw: { 'mp:act-tcl': 1, 'mp:act-ltbc': 1.25, 'mp:act-bctd': 1.5, 'mp:act-hs': 1.8, 'mp:act-ts': 2.2 }, drop: 0.8, wheel: 0.3, dropGold: 20 * 40000, dropGem: 20, minMs: 20000, dayMax: 300, maxLv: 300 };
const RW_ACT = ['mp:act-tcl', 'mp:act-ltbc', 'mp:act-bctd'];
const RW_SRV = ['mp:act-tcl', 'mp:act-ltbc', 'mp:act-bctd'], actSim = new Map(), islBoss = new Map(), svKills = new Map();   // svKills: quái máy chủ xác nhận đã chết, chưa đổi đồ
/* máu boss đảo chung: lưu ở dòng user_id=0 của tk_bhit (cột t = người kết liễu) để khởi động lại không mất */
async function islGet(env, map, key) {
  let g = islBoss.get(map); if (g && g.key === key) return g;
  await ensureBHit(env);
  const row = await env.DB.prepare('SELECT k,dmg,t FROM tk_bhit WHERE user_id=0 AND map=?').bind(map).first();
  g = islBoss.get(map); if (g && g.key === key) return g;
  const same = row && row.k === key;
  g = { key, dmg: same ? Number(row.dmg) || 0 : 0, killer: same && row.t ? row.t : null }; islBoss.set(map, g); return g;
}
export async function islSnap(env) {
  const out = [];
  for (const map of ['mp:act-hs', 'mp:act-ts']) {
    const key = rwBossWin(map); if (!key) continue;
    const g = await islGet(env, map, key);
    if (g.dmg > 0) out.push({ k: 'isl', map, tot: Math.floor(g.dmg), hp: rwBossHp() });
  }
  return out;
}   // ải đã chuyển sang máy chủ tính
/* [LƯU Ý CHO CLAUDE: chỉ sửa đúng chỗ được yêu cầu · KHÔNG xoá / viết lại / dọn code khác] */
// [CHỐNG HACK · BOSS ĐẢO] lịch boss Hoàng Sa / Trường Sa khớp hunt.sched trong game (giờ Việt Nam). grace = số phút nới sau khi hết khung giờ.
// Muốn đổi lịch: sửa ở đây VÀ trong game (hunt.sched). Mỗi người chỉ nhận thưởng 1 lần / khung giờ / đảo.
const RW_BOSS_SCHED = { 'mp:act-hs': { first: 9, every: 2, until: 24, dur: 30 }, 'mp:act-ts': { first: 8, every: 2, until: 24, dur: 30 }, grace: 3 };
// [TÀ HỒN · MÁY CHỦ TỰ TÍNH] gold/xp cơ bản khi hạ Tà Hồn (khớp CFG trong game) + 6 rương chơi một mình (khớp CH_L1/2/3 trong game).
// minMs = thời gian đánh tối thiểu (ms) tính từ lúc vào sân · maxMs = tối đa · chestMs = thời gian được mở rương sau khi thắng
const RW_TH = { gold: { 1: 400, 2: 900, 3: 2000 }, xp: { 1: 6, 2: 12, 3: 25 }, minMs: 4000, maxMs: 360000, chestMs: 90000 };
const RW_TH_L = {
  1: [{ g: 11000 }, { g: 12000 }, { g: 13000 }, { stn: 1 }, { meat: 1 }, { ms: 1 }],
  2: [{ g: 24000 }, { g: 25000 }, { g: 26000 }, { stn: 2 }, { leg: 1 }, { ms: 2 }],
  3: [{ g: 37000 }, { g: 38000 }, { g: 39000 }, { stn: 3 }, { frag: 1 }, { leg: 2 }],
};
const RW_TH_STN = { ao: 'Đá Giáp', vuKhi: 'Đá Vũ Khí', nhan: 'Đá Nhẫn', quan: 'Đá Quần', lenhBai: 'Đá Áo Choàng', giay: 'Đá Giày', ngocBoi: 'Đá Ngọc Bội', gangTay: 'Đá Găng Tay', dayChuyen: 'Đá Dây Chuyền', hoPhu: 'Đá Hộ Phù' };
const RW_TH_SN = ['Thú Chiến', 'Rồng', 'Hổ', 'Kỳ Lân', 'Thú Ma'];
const RW_TH_PT = [['dau', 'Đầu'], ['than', 'Thân'], ['truoc', 'Chi trước'], ['sau', 'Chi sau'], ['duoi', 'Đuôi']];
const RW_HD = [[10000, 0], [20000, 0], [30000, 0], [40000, 1], [50000, 2]];   // [vàng, số mảnh thú cưỡi] của 5 hộp Năng động (khớp CHEST trong game)
const RW_LD = { gold: 10000, stone: 1 };   // thưởng rương Lôi Đài: vàng / đá thú cưỡi mỗi ải (nhân với số ải k)
const RW_HD_N = [20, 40, 60, 80, 100];   // [NĂNG ĐỘNG · MÁY CHỦ TỰ TÍNH] điểm tối thiểu để mở 5 hộp (khớp CHEST trong game)
// [NĂNG ĐỘNG · MÁY CHỦ GHI SỔ ĐIỂM] điểm lưu trên máy chủ (tk_rw k='hdp', theo ngày giờ VN, tối đa 100). Máy khách không tự cộng được nữa.
//  - Máy chủ tự cộng khi phát thưởng: ải hoạt động +20 · boss đảo +10 · Tà Hồn +30 (tối đa 3 lần/ngày) · Vận Tiêu +20 (1 lần/ngày)
//  - Cũng do máy chủ cộng ngay trong lệnh đã kiểm chứng: PK 3v3 +10 (/pk/end · /pk3/end, 1 lần/ngày) · Lôi Đài +10 (/ld/win khi xong 1 lượt, tối đa 2 lần/ngày)
async function hdDay() { return new Date(Date.now() + 7 * 3600000).toISOString().slice(0, 10); }
async function hdGet(env, uid) {
  await ensureRw(env);
  const day = await hdDay(), r = await env.DB.prepare("SELECT d,n FROM tk_rw WHERE user_id=? AND k='hdp'").bind(uid).first();
  return r && r.d === day ? Math.max(0, Math.min(100, r.n | 0)) : 0;
}
async function hdAdd(env, uid, n, src, lim) {   // src + lim: giới hạn số lần cộng mỗi ngày cho nguồn đó (lim = 0: không giới hạn). Mỗi bước là 1 câu SQL nguyên tử → 2 yêu cầu cùng lúc không cộng lệch / vượt giới hạn
  await ensureRw(env);
  const day = await hdDay(), now = Date.now();
  if (src && lim) {
    const u = await env.DB.prepare('INSERT INTO tk_rw(user_id,k,t,d,n) VALUES(?,?,?,?,1) ON CONFLICT(user_id,k) DO UPDATE SET t=excluded.t,n=CASE WHEN d=excluded.d THEN n+1 ELSE 1 END,d=excluded.d WHERE d<>excluded.d OR n<?').bind(uid, 'hds:' + src, now, day, lim).run();
    if (!(u.meta && u.meta.changes)) return { pts: await hdGet(env, uid), add: 0 };
  }
  await env.DB.prepare("INSERT INTO tk_rw(user_id,k,t,d,n) VALUES(?,'hdp',?,?,MIN(100,?)) ON CONFLICT(user_id,k) DO UPDATE SET t=excluded.t,n=MIN(100,CASE WHEN d=excluded.d THEN n ELSE 0 END+?),d=excluded.d").bind(uid, now, day, n, n).run();
  return { pts: await hdGet(env, uid), add: n };
}
// [TÀ HỒN · MÁY CHỦ THEO DÕI MÁU] máu Tà Hồn solo = 4 phân thân × round(HP(10) × hpx) (khớp mk() + CLONES trong game). Máy chủ chỉ cho thắng khi sổ sát thương >= need × tổng máu.
const RW_TH_HPX = { 1: 3, 2: 6, 3: 12 }, RW_TH_CLONES = 4, RW_TH_NEED = 0.85;
function rwThHp(s) { const b = Math.round(60 + 36 * Math.pow(10, 1.75)); return RW_TH_CLONES * Math.round(b * (RW_TH_HPX[s] || 3)); }
// [THEO DÕI MÁU BOSS ĐẢO · MÁY CHỦ] máu boss đảo = base × (1+grow)^số tháng kể từ tháng y/m (khớp bossHP() trong game: BOSS_ISL_HP / BOSS_ISL_GROW / BOSS_ISL_START_Y / BOSS_ISL_START_M).
// need = tỉ lệ máu tối thiểu máy chủ phải thấy đã bị đánh (0.85 = chừa 15% cho độ trễ báo). Trần sát thương/giây = Tấn công trong bản lưu × SV_BOSS_DPS_K (mặc định 100, đặt biến môi trường để chỉnh).
const RW_BOSS_HP = { base: 2e7, grow: 0.5, y: 2026, m: 11, need: 0.85 };
function rwBossHp() {
  const vn = new Date(Date.now() + 7 * 3600000), i = Math.max(0, (vn.getUTCFullYear() - RW_BOSS_HP.y) * 12 + (vn.getUTCMonth() + 1 - RW_BOSS_HP.m));
  return Math.round(RW_BOSS_HP.base * Math.pow(1 + RW_BOSS_HP.grow, i));
}
function rwBossWin(map) {   // trả khoá khung giờ boss đảo đang mở (giờ VN) hoặc '' nếu đang ngoài giờ
  const sc = RW_BOSS_SCHED[String(map)]; if (!sc) return '';
  const vn = new Date(Date.now() + 7 * 3600000), H = vn.getUTCHours(), mi = vn.getUTCMinutes();
  if (!(H >= sc.first && H < sc.until && (H - sc.first) % sc.every === 0 && mi < sc.dur + RW_BOSS_SCHED.grace)) return '';
  return vn.toISOString().slice(0, 10) + '-' + H;
}
// [THEO DÕI MÁU · 3 ẢI HOẠT ĐỘNG] quái từng đợt khớp waves/types trong game: [k, hệ số hp của loại quái, số con]. Máu quái = (50 + Lv×16 + k×20) × diff × hệ số · máu boss = (1500 + Lv×180) × diff.
// Máy chủ lấy Lv từ bản lưu. Tổng máu cần đánh = tất cả quái các đợt + boss. Muốn đổi quái/đợt trong game thì sửa cả ở đây.
const RW_ACT_HP = {
  'mp:act-tcl': { D: 1, boss: 1, m: [[0, 1.3, 5], [1, 1, 6], [2, 1.6, 4], [0, 1, 3], [2, 1.6, 4]] },
  'mp:act-ltbc': { D: 1.15, boss: 1, m: [[0, 1, 5], [1, 1, 5], [2, 1.6, 4], [1, 1, 5]] },
  'mp:act-bctd': { D: 1.3, boss: 1, m: [[1, 1.3, 6], [1, 1.2, 6], [1, 1.3, 7], [1, 1, 4]] },
};
function rwActHp(map, lv) {
  const c = RW_ACT_HP[map]; if (!c) return 0;
  let t = c.boss * (1500 + lv * 180) * c.D;
  for (const q of c.m) t += q[2] * (50 + lv * 16 + q[0] * 20) * c.D * q[1];
  return Math.round(t);
}
let bHitReady = null;
function ensureBHit(env) {
  if (!bHitReady) bHitReady = env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_bhit(user_id INTEGER NOT NULL,map TEXT NOT NULL,k TEXT NOT NULL,dmg REAL NOT NULL DEFAULT 0,t INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(user_id,map))').run().catch((e) => { bHitReady = null; throw e; });
  return bHitReady;
}
let thSoloReady = null;
function ensureThSolo(env) {
  if (!thSoloReady) thSoloReady = env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_thsolo(user_id INTEGER PRIMARY KEY,s INTEGER NOT NULL DEFAULT 1,t0 INTEGER NOT NULL DEFAULT 0,won INTEGER NOT NULL DEFAULT 0,tw INTEGER NOT NULL DEFAULT 0,ch INTEGER NOT NULL DEFAULT 0,pt1 INTEGER NOT NULL DEFAULT 0)').run().catch((e) => { thSoloReady = null; throw e; });
  return thSoloReady;
}
const RW_TIEU = { goldBang: 5000, goldCuop: 3000, cap: 60000, mult: [1, 2, 3], carts: 3, minMs: 60000, dayMax: 20 };
// VẬN TIÊU ONLINE — số liệu khớp với game (VT_H0 / VT_H1 / VT_OFFDAYS / VT_COST). Giờ Việt Nam (UTC+7).
// h0-h1: khung giờ mở (20h–22h) · grace: số phút cho phép nhận thưởng sau khi hết giờ (để kết thúc lượt)
// off: ngày nghỉ (0 = CN, 1 = Thứ 2, 2 = Thứ 3) · cost: ĐIỂM CỐNG HIẾN (đồng tím bang) trừ mỗi lần mở: Thấp / Trung / Cao
// Muốn thử ngoài giờ: đặt biến TIEU_STRICT=0 trong Cloudflare (chỉ bỏ khoá giờ, vẫn kiểm tra chức vụ + trừ cống hiến)
const TIEU = { h0: 20, h1: 22, grace: 10, off: [1, 2], cost: [1000, 2000, 3000] };
const rwR = () => crypto.getRandomValues(new Uint32Array(1))[0] / 4294967296;
const rwI = (n) => Math.floor(rwR() * n);
const rwInt = (v, lo, hi) => { v = Math.floor(Number(v)); return Number.isFinite(v) ? Math.max(lo, Math.min(hi, v)) : lo; };
let rwReady = null;
function ensureRw(env) {
  if (!rwReady) rwReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_rw(user_id INTEGER NOT NULL,k TEXT NOT NULL,t INTEGER NOT NULL,d TEXT,n INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(user_id,k))').run();
    await ensureCredits(env);
  })().catch((e) => { rwReady = null; throw e; });
  return rwReady;
}
// chặn gọi dồn dập (minMs) + giới hạn số lần mỗi ngày (giờ VN); trả null nếu cho qua, hoặc câu lỗi
async function rwGate(env, uid, k, minMs, dayMax) {
  const now = Date.now(), day = new Date(now + 7 * 3600000).toISOString().slice(0, 10);
  const r = await env.DB.prepare('SELECT t,d,n FROM tk_rw WHERE user_id=? AND k=?').bind(uid, k).first();
  let n = 1;
  if (r) {
    if (now - r.t < minMs) return 'Thao tác quá nhanh, thử lại sau giây lát';
    n = r.d === day ? r.n + 1 : 1;
    if (dayMax && n > dayMax) return 'Hôm nay đã hết lượt nhận thưởng';
  }
  await env.DB.prepare('INSERT INTO tk_rw(user_id,k,t,d,n) VALUES(?,?,?,?,?) ON CONFLICT(user_id,k) DO UPDATE SET t=excluded.t,d=excluded.d,n=excluded.n').bind(uid, k, now, day, n).run();
  return null;
}
async function rwCredit(env, uid, kind, amount, note) {
  if (!(amount > 0)) return;
  const now = Date.now();
  await env.DB.prepare('INSERT INTO tk_credits(user_id,kind,amount,note,by_admin,created,claimed) VALUES(?,?,?,?,?,?,?)').bind(uid, kind, Math.floor(amount), note, 'reward', now, now).run();
}
function rwChestRoll(gender) {
  const id = RW_TYPES[rwI(RW_TYPES.length)];
  const lo = Math.max(1, RW_CHEST.lvMin | 0), hi = Math.min(15, Math.max(lo, RW_CHEST.lvMax | 0));
  const lv = lo + rwI(hi - lo + 1);
  const it = { id, lv };
  if (id === 'ao' || id === 'quan' || id === 'giay') it.g = gender === 'nu' ? 'nu' : 'nam';
  const f = rwR() < RW_CHEST.both ? 3 : (rwR() < RW_CHEST.gem ? 2 : 1);   // 3 = ký cả vàng + ngọc · 2 = ký ngọc · 1 = ký vàng
  let tot = 0; for (let i = 0; i < 4; i++) tot += Math.max(0, RW_CHEST.star[i]);
  let x = rwR() * tot, stars = 1;
  for (let i = 0; i < 4; i++) { x -= Math.max(0, RW_CHEST.star[i]); if (x < 0) { stars = i + 1; break; } }
  it.s = 1e5 + stars + 11 * f * Math.pow(11, 10);   // đóng gói y như packS() trong game
  return it;
}
/* ═════ MỞ VẬN TIÊU (giáo chủ / giáo phó · 20h–22h · trừ điểm cống hiến của bang) ═════ */
function tieuVN() { const v = new Date(Date.now() + 7 * 3600000); return { mins: v.getUTCHours() * 60 + v.getUTCMinutes(), dow: v.getUTCDay(), day: v.toISOString().slice(0, 10) }; }
function tieuWinOk(env, graceMin) {
  if (String(env.TIEU_STRICT || '') === '0') return true;
  const t = tieuVN();
  if (TIEU.off.includes(t.dow)) return false;
  return t.mins >= TIEU.h0 * 60 && t.mins < TIEU.h1 * 60 + (graceMin || 0);
}
function tieuStateOf(g) { let st; try { st = Object.assign(newGState(), JSON.parse((g && g.state) || '{}')); } catch (e) { st = newGState(); } return st; }
// Giáo phó do giáo chủ phân trong game (lưu ở state.shared.roles, chỉ giáo chủ mới ghi được) → tra theo tên hiển thị
function tieuIsPho(st, name) { const r = st && st.shared && st.shared.roles; return !!(r && typeof r === 'object' && (r[name] === 'Giáo Phó' || r[name] === 'Bang '+'Phó')/* chấp nhận cả chức cũ đã lưu */); }
async function tieuOpenedToday(env, uid) {
  const m = await env.DB.prepare('SELECT guild_id FROM tk_gmem WHERE user_id=?').bind(uid).first();
  if (!m) return null;
  const g = await env.DB.prepare('SELECT state FROM tk_guilds WHERE id=?').bind(m.guild_id).first();
  const st = tieuStateOf(g), t = st.tieu;
  return t && t.d === tieuVN().day ? { tier: rwInt(t.tier, 0, 2), by: t.by } : null;
}
async function tieuOpen(b, me, env) {
  await ensureGuild2(env);
  if (!tieuWinOk(env, 0)) {
    const t = tieuVN();
    return J({ ok: false, err: TIEU.off.includes(t.dow) ? 'Hôm nay (Thứ 2, Thứ 3) không có Vận Tiêu. Mở từ Thứ 4 đến Chủ nhật.' : 'Vận Tiêu chỉ mở từ ' + TIEU.h0 + 'h đến ' + TIEU.h1 + 'h tối.' });
  }
  const tier = rwInt(b.tier, 0, 2), cost = TIEU.cost[tier], day = tieuVN().day;
  for (let tries = 0; tries < 3; tries++) {
    const m = await env.DB.prepare('SELECT guild_id,role FROM tk_gmem WHERE user_id=?').bind(me.id).first();
    if (!m) return J({ ok: false, err: 'Bạn cần có lãnh địa mới mở được tiêu' });
    const g = await env.DB.prepare('SELECT id,state,COALESCE(rev,0) AS rev FROM tk_guilds WHERE id=?').bind(m.guild_id).first();
    if (!g) return J({ ok: false, err: 'Lãnh địa không tồn tại' });
    const st = tieuStateOf(g), name = await nameOfUser(env, me.id);
    if (m.role !== 'chu' && !tieuIsPho(st, name)) return J({ ok: false, err: 'Chỉ Giáo Chủ hoặc Giáo Phó mới được mở Vận Tiêu' });
    if (st.tieu && st.tieu.d === day) return J({ ok: false, err: 'Bang bạn đã mở tiêu hôm nay' });
    if (num(st.xu) < cost) return J({ ok: false, err: 'Không đủ điểm cống hiến của bang (' + Math.floor(num(st.xu)) + '/' + cost + ')' });
    st.xu = Math.max(0, Math.floor(num(st.xu)) - cost);
    st.tieu = { d: day, tier, by: name, t: Date.now() };
    st.log.unshift((name + ' mở Vận Tiêu ' + ['Thấp', 'Trung', 'Cao'][tier] + ' (−' + cost + ' điểm cống hiến)').slice(0, 140));
    st.log = st.log.slice(0, 30);
    const u = await env.DB.prepare('UPDATE tk_guilds SET state=?,rev=COALESCE(rev,0)+1 WHERE id=? AND COALESCE(rev,0)=?').bind(JSON.stringify(st), g.id, g.rev).run();
    if (!u.meta || u.meta.changes !== 1) continue;   // có người vừa ghi cùng lúc → làm lại
    return J({ ok: true, gid: g.id, tier, cost, xu: st.xu, by: name });
  }
  return J({ ok: false, err: 'Máy chủ bận, thử lại' });
}

/* ═════ VẬN TIÊU · MÁY CHỦ GIỮ (mỗi bang 1 đoàn xe / ngày, mọi người thấy chung) ═════
   Số liệu lấy từ game. Máy khách chỉ gửi vị trí + số đòn đánh; máy chủ tính đường xe, máu, kết quả, thưởng. */
const VTS = { prep: 300e3, run: 1320e3, spd: 16, gap: 300, fork: 3900, nearF: 180, nearG: 220, healMs: 30e3, heal: 0.01,
  hitN: 0.001, hitS: 0.002, hitRange: 900, hitPerSec: 8, hitBurst: 16, basicMs: 550, basicBurst: 3, rspNear: 280, pvpN: 0.05, pvpS: 0.08, pvpRange: 600, downMs: [5000, 10000], safeMs: 3000, regen: 0.05, calmMs: 5000, mv: 1500, mvSlack: 400, seenMs: 3000, stayMs: 60e3, unit: 100000, step: 200 };
const VT_PATH = (() => { const KS = 3;
var ROUTE_RAD=300,ROUTE_SMOOTH=true;
function smR(r){if(!ROUTE_SMOOTH||r.length<3)return r;var out=[r[0]],i,k,N=26;
 for(i=1;i<r.length-1;i++){var a=r[i-1],v=r[i],b=r[i+1],lx=v[0]-a[0],ly=v[1]-a[1],mx=b[0]-v[0],my=b[1]-v[1],l1=Math.hypot(lx,ly),l2=Math.hypot(mx,my);
  if(l1<1||l2<1){out.push(v);continue}
  var ux=lx/l1,uy=ly/l1,wx=mx/l2,wy=my/l2;
  if(Math.abs(ux*wy-uy*wx)<.002&&ux*wx+uy*wy>0){out.push(v);continue}/* gần như thẳng hàng */
  var t=Math.min(ROUTE_RAD*KS,l1*.45,l2*.45),p0=[v[0]-ux*t,v[1]-uy*t],p2=[v[0]+wx*t,v[1]+wy*t];
  for(k=0;k<=N;k++){var s=k/N,q=1-s;out.push([q*q*p0[0]+2*q*s*v[0]+s*s*p2[0],q*q*p0[1]+2*q*s*v[1]+s*s*p2[1]])}}
 out.push(r[r.length-1]);return out}
const P=[
[[400,1600],[1700,1600],[2300,900],[3000,560],[4000,560],[4900,900],[5800,1600]],
[[400,1600],[1700,1600],[2600,1600],[3400,1760],[4200,1440],[5000,1600],[5800,1600]],
[[400,1600],[1700,1600],[2300,2300],[3000,2640],[4000,2640],[4900,2300],[5800,1600]]].map(r=>r.map(function(p){return[p[0]*KS,p[1]*KS]})).map(smR).map(r=>{const L=[0];for(let i=1;i<r.length;i++)L.push(L[i-1]+Math.hypot(r[i][0]-r[i-1][0],r[i][1]-r[i-1][1]));return{p:r,L,T:L[L.length-1]}});
  return P.map((r) => { const L = r.L || (r.p || r).reduce((a, q, i, p) => (a.push(i ? a[i - 1] + Math.hypot(q[0] - p[i - 1][0], q[1] - p[i - 1][1]) : 0), a), []); const p = r.p || r; return { p, L, T: L[L.length - 1] }; }); })();
function vtAt(R, d) { d = Math.max(0, Math.min(d, R.T)); let i = 1; while (i < R.L.length - 1 && R.L[i] < d) i++; const t = (d - R.L[i - 1]) / (R.L[i] - R.L[i - 1] || 1), a = R.p[i - 1], b = R.p[i]; return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t]; }
const vtNearRoad = (x, y) => VT_PATH.some((R) => { for (let d = 0; d <= R.T; d += 60) { const p = vtAt(R, d); if (Math.hypot(x - p[0], y - p[1]) < VTS.rspNear) return true; } return false; });
let vtReady = null, vtChain = Promise.resolve();
const vtLock = (fn) => { const p = vtChain.then(fn); vtChain = p.catch(() => {}); return p; };
function ensureVt(env) {
  if (!vtReady) vtReady = (async () => {
    await ensureGuild2(env);
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_vt(gid INTEGER NOT NULL,d TEXT NOT NULL,tier INTEGER NOT NULL,t0 INTEGER NOT NULL,s TEXT NOT NULL,paid INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(gid,d))').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_vtp(user_id INTEGER NOT NULL,gid INTEGER NOT NULL,d TEXT NOT NULL,side INTEGER NOT NULL,x REAL,y REAL,seen INTEGER,stay INTEGER NOT NULL DEFAULT 0,hits INTEGER NOT NULL DEFAULT 0,bk REAL NOT NULL DEFAULT 16,claimed INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(user_id,gid,d))').run();
    for (const c of ['hp REAL NOT NULL DEFAULT 1', 'dt INTEGER NOT NULL DEFAULT 0', 'hurt INTEGER NOT NULL DEFAULT 0', 'mt INTEGER NOT NULL DEFAULT 0', 'jump INTEGER NOT NULL DEFAULT 0', 'k INTEGER NOT NULL DEFAULT 0', 'nb REAL NOT NULL DEFAULT 3']) { try { await env.DB.prepare('ALTER TABLE tk_vtp ADD COLUMN ' + c).run(); } catch (e) {} }
  })().catch((e) => { vtReady = null; throw e; });
  return vtReady;
}
// lấy đoàn xe hôm nay của bang; chưa có mà bang vừa mở thì tạo
async function vtRun(env, gid, day) {
  const r = await env.DB.prepare('SELECT * FROM tk_vt WHERE gid=? AND d=?').bind(gid, day).first();
  if (r) return Object.assign(r, { s: JSON.parse(r.s) });
  const g = await env.DB.prepare('SELECT state FROM tk_guilds WHERE id=?').bind(gid).first();
  if (!g) return null;
  const st = tieuStateOf(g), t = st.tieu;
  if (!t || t.d !== day || Date.now() - t.t > VTS.prep + VTS.run) return null;
  const s = { at: t.t + VTS.prep, hl: 0, over: 0, tx: num(st.shared && st.shared.sk && st.shared.sk.tx), c: [0, 1, 2].map((i) => ({ d: VTS.gap * (2 - i), hp: 1, dead: 0, done: 0, v: 0, st: 0 })) };
  const run = { gid, d: day, tier: rwInt(t.tier, 0, 2), t0: t.t, s, paid: 0 };
  await env.DB.prepare('INSERT OR IGNORE INTO tk_vt(gid,d,tier,t0,s) VALUES(?,?,?,?,?)').bind(gid, day, run.tier, run.t0, JSON.stringify(s)).run();
  return run;
}
const gapMs0 = (now, old) => now - old.seen;
const vtSave = (env, run) => env.DB.prepare('UPDATE tk_vt SET s=?,paid=? WHERE gid=? AND d=?').bind(JSON.stringify(run.s), run.paid, run.gid, run.d).run();
// chạy mô phỏng tới hiện tại (chỉ gọi bên trong vtLock)
async function vtAdvance(env, run) {
  const s = run.s, now = Date.now(), end = run.t0 + VTS.prep + VTS.run;
  if (s.over) return;
  const pl = (await env.DB.prepare('SELECT side,x,y,seen FROM tk_vtp WHERE gid=? AND d=? AND seen>? AND dt<?').bind(run.gid, run.d, s.at - VTS.seenMs, Date.now()).all()).results || [];
  const lim = Math.min(now, end);
  while (s.at < lim && !s.over) {
    const ms = Math.min(VTS.step, lim - s.at), dt = ms / 1000; s.at += ms; s.hl += ms;
    if (s.hl >= VTS.healMs) { s.hl -= VTS.healMs; for (const c of s.c) if (!c.dead && !c.done) c.hp = Math.min(1, c.hp + VTS.heal); }
    s.c.forEach((c, i) => {
      if (c.dead || c.done) return;
      const R = VT_PATH[i], p = vtAt(R, c.d); let foe = false, guard = false;
      for (const q of pl) { if (Math.abs(s.at - q.seen) > VTS.seenMs) continue; const dd = Math.hypot(q.x - p[0], q.y - p[1]); if (q.side === 1 && dd < VTS.nearF) foe = true; if (q.side === 0 && dd < VTS.nearG) guard = true; }
      let v = foe ? (guard ? VTS.spd * 0.4 : 0) : VTS.spd;
      const lf = VTS.fork + VTS.gap * 0.6;
      if (c.d < lf && s.c.some((o) => o !== c && !o.dead && !o.done && o.d > c.d && o.d < lf && o.d - c.d < VTS.gap * 0.8)) v = 0;
      c.v = v * (1 + 0.02 * s.tx); c.st = foe ? (guard ? 1 : 2) : 0; c.d += c.v * dt;
      if (c.d >= R.T) { c.d = R.T; c.done = 1; c.v = 0; }
    });
    if (s.c.every((c) => c.dead || c.done)) s.over = 1;
  }
  if (s.at >= end) s.over = 1;
}
// hết chuyến: máy chủ tự bỏ quà vào kho bang (100.000 × phần máu xe về đích × mốc)
async function vtPay(env, run) {
  if (!run.s.over || run.paid) return;
  const gold = Math.round(run.s.c.reduce((a, c) => a + (c.done ? c.hp : 0), 0) * VTS.unit * RW_TIEU.mult[run.tier]);
  if (gold > 0) {
    const g = await env.DB.prepare('SELECT state,COALESCE(rev,0) AS rev FROM tk_guilds WHERE id=?').bind(run.gid).first();
    if (g) {
      const st = tieuStateOf(g), uid = 'vt:' + run.gid + ':' + run.d;
      if (!Array.isArray(st.gw)) st.gw = [];
      if (!st.gw.some((y) => y.uid === uid)) {
        st.gw.push({ uid, t: 'gold', id: '', n: gold, src: 'Vận Tiêu', ts: Date.now() }); st.gwv = (st.gwv || 0) + 1;
        st.log = ['Vận Tiêu: +' + gold.toLocaleString('vi-VN') + ' vàng vào kho bang'].concat(st.log || []).slice(0, 30);
        const u = await env.DB.prepare('UPDATE tk_guilds SET state=?,rev=COALESCE(rev,0)+1 WHERE id=? AND COALESCE(rev,0)=?').bind(JSON.stringify(st), run.gid, g.rev).run();
        if (!u.meta || u.meta.changes !== 1) return;   // thử lại ở nhịp sau
      }
    }
  }
  run.paid = 1;
}
export async function tieuTick(env) {   // server.js gọi mỗi giây: xe vẫn chạy dù không ai mở game
  await ensureVt(env);
  return vtLock(async () => {
    const rows = (await env.DB.prepare('SELECT * FROM tk_vt WHERE paid=0').all()).results || [];
    for (const r of rows) { const run = Object.assign(r, { s: JSON.parse(r.s) }); await vtAdvance(env, run); await vtPay(env, run); await vtSave(env, run); }
  });
}
/* ═════ 13 PHÁI · MÁY CHỦ TỰ TÍNH CHIÊU (Vận Tiêu) ═════
   Máy khách chỉ báo "loại đòn nào trúng ai"; chiêu, hệ số, hồi chiêu, số lần trúng do máy chủ quyết theo SKILLS.
   Mỗi dòng: [ô chiêu 0..2, hệ số, số lần trúng tối đa 1 mục tiêu / 1 lần tung] */
const VT_HIT = {
  'phai-1': [[0, 2, 1], [1, 0.35, 11], [2, 2, 1]],
  'phai-2': [[0, 2.2, 1], [1, 2.4, 1], [2, 1.8, 1], [2, 0.5, 6]],
  'phai-3': [[0, 2.4, 1], [2, 2.2, 1]],
  'phai-4': [[0, 2, 1], [1, 2.2, 1], [2, 2, 1]],
  'phai-5': [[0, 2.2 / 6, 6]],
  'phai-6': [[0, 1.4, 1], [0, 0.4, 2], [1, 0.35, 6], [1, 0.9, 1]],
  'phai-7': [[0, 1.7, 3], [1, 2.2, 1], [2, 2.3, 1]],
  'phai-8': [[0, 0.6, 1], [0, 0.45, 4], [1, 0.275, 8], [2, 2.2, 1]],
  'phai-9': [[0, 2.2, 1], [2, 2.4, 1]],
  'phai-10': [[0, 2.2, 1], [1, 1.9, 1], [1, 0.5, 6], [2, 2.4, 1]],
  'phai-11': [[0, 2.3, 1], [1, 2.4, 1], [1, 1.2, 1], [2, 2.4, 1], [2, 1.44, 1]],
  'phai-12': [[0, 0.8, 3], [1, 2.4, 1], [2, 2.2, 1]],
  'phai-13': [[0, 2.2, 1], [1, 2.4, 3], [2, 2.2, 1]],
};
const VT_DUR = 8000;   // 1 lần tung còn gây đòn trong tối đa bao lâu
const vtSkQ = new Map();
function vtSkState(uid, cls, now) { let q = vtSkQ.get(uid); if (!q || q.cls !== cls) vtSkQ.set(uid, q = { cls, b: 4, t: now, cast: [null, null, null], at: {} }); q.b = Math.min(4, q.b + (now - q.t) / 500); q.t = now; return q; }
// hiệu ứng tăng sức: chỉ bật được khi đã hồi chiêu xong, hết giờ thì tắt
function vtSkBuffs(q, b, nt, now) {
  const c = SKILLS[q.cls].chieu, out = {};
  const list = [['sh', 3, nt[7], c[3].giay[1] * 1000], ['su', 4, nt[6], c[4].giay[1] * 1000]];
  if (q.cls === 'phai-2') list.push(['hb', 1, nt[6], 4000]);
  if (q.cls === 'phai-9') list.push(['gk', 1, nt[6], PK3.gogDur || 8000]);
  for (const [k, i, cut, ms] of list) {
    if (b[k] && now - (q.at[k] || 0) >= c[i].cd * 1000 * (1 - (cut || 0) / 100) - 1000) q.at[k] = now;
    out[k] = b[k] && now - (q.at[k] || 0) < ms ? 1 : 0;
  }
  return out;
}
// trả về [hệ số, ô chiêu (-1 = đòn thường)] của từng đòn được chấp nhận lên 1 mục tiêu
function vtSkHits(q, tid, counts, nt, now) {
  const c = SKILLS[q.cls].chieu, out = [];
  for (const [key, val] of Object.entries(counts && typeof counts === 'object' ? counts : {}).slice(0, 8)) {
    /* chiêu săn boss (Tia Laser · Phong Tỏa): hệ số theo cấp đã học trên máy chủ, hồi 30 giây, mỗi mục tiêu 1 lần (Phong Tỏa tối đa 3 mục tiêu) */
    const bs = Object.entries(q.bsk || {}).find(([, m]) => Math.abs(Number(key) - m) <= 0.002);
    if (bs && Number(val) > 0) {
      const [id, m] = bs; let k = q.bcast && q.bcast[id];
      if (!k || now - k.t >= BSK.cd - BSK.cdTol) k = (q.bcast || (q.bcast = {}))[id] = { t: now, used: new Set() };
      if (now - k.t <= VT_DUR && !k.used.has(tid) && k.used.size < (id === 'lock' ? 3 : 1)) { k.used.add(tid); out.push([m, -1]); continue; }
    }
    let want = Math.max(0, Math.min(16, Math.floor(Number(val) || 0)));
    if (key === 'b') { for (let j = Math.min(want, Math.floor(q.b)); j > 0; j--) { q.b -= 1; out.push([1 + (nt[0] || 0) / 100, -1]); } continue; }
    VT_HIT[q.cls].forEach(([i, mult, max], r) => {
      if (want <= 0 || !(Math.abs(Number(key) - mult) <= 0.002)) return;
      let k = q.cast[i];
      const gap = c[i].cd * 1000 * (1 - (nt[6] || 0) / 100) - VT_DUR;
      const full = k && now - k.t <= VT_DUR && (k.used.get(r + ':' + tid) || 0) >= max;
      if (!k || now - k.t > VT_DUR || (full && now - k.t >= gap)) {
        if (k && now - k.t < gap) return;   // chưa hồi chiêu
        k = q.cast[i] = { t: now, used: new Map() };
      }
      const n = Math.min(want, max - (k.used.get(r + ':' + tid) || 0)); if (n <= 0) return;
      k.used.set(r + ':' + tid, (k.used.get(r + ':' + tid) || 0) + n); want -= n;
      for (let j = 0; j < n; j++) out.push([mult * (1 + (nt[1 + i] || 0) / 100), i]);
    });
  }
  return out;
}
/* Sức đánh + hiệu ứng đang bật + hồi chiêu của người đánh: dùng chung Vận Tiêu, cừu sát, PK thách đấu */
async function vtAtt(env, uid, b, now) {
  const cls0 = await pk3Cls(env, uid), cls = VT_HIT[cls0] ? cls0 : 'phai-1';
  const st = await pk3Stats(env, uid, now), q = vtSkState(uid, cls, now), bf = vtSkBuffs(q, b, st.nt, now), c = SKILLS[cls].chieu;
  q.bsk = {};
  try { const d = (await bskGet(env, uid)).d; for (const [id, base, step] of [['laser', 200, 75], ['lock', 150, 65]]) { const L = Math.min(BSK.max, Math.floor(Number(d.lv[id])) || 0); if (L > 0) q.bsk[id] = (base + step * (L - 1)) / 100; } } catch (e) { /* chưa học chiêu săn boss */ }
  return { q, bf, cls, att: Object.assign({}, st, { at: st.at * (bf.su ? c[4].atk * (c[4].dmg || 1) : 1) * (bf.sh ? c[3].atk : 1) * (bf.hb || bf.gk ? 1.2 : 1), cr: st.cr + (bf.sh ? c[3].cm : 0) + (bf.su ? c[4].cm : 0) }) };
}
/* [PvP] máy khách chỉ báo pv = { loại đòn: số đòn }; trả về tỉ lệ máu đối thủ bị mất, do máy chủ tính */
async function pvpFrac(env, uid, oid, b, now) {
  const sk = await vtAtt(env, uid, b, now);
  csBuf.set(uid, { sh: sk.bf.sh, su: sk.bf.su, t: now });
  if (sk.att.banned || stunLeft(uid, now) > 0) return 0;
  await petStunHit(env, uid, oid, b.pv && b.pv.s > 0, now);
  const tg = await pk3Stats(env, oid, now), take = csTakeMul(oid, await pk3Cls(env, oid), now);
  let lost = 0;
  for (const [hm, slot] of vtSkHits(sk.q, oid, b.pv, sk.att.nt, now)) {
    const att = sk.cls === 'phai-11' && slot >= 1 ? Object.assign({}, sk.att, { cr: sk.att.cr + 50 }) : sk.att;
    lost += csHitFrac(att, tg, hm) * take;
  }
  lost += await petFrac(env, uid, sk.att, tg, b, b.pv && b.pv.p > 0, now) * take;
  return Math.min(1, lost);
}
/* ═ THÚ CƯNG trong PvP: máy chủ đọc thú đang theo từ bản lưu; % và hồi chiêu 20 giây khớp game ═ */
const PET_DMG = ['quylong', 'hoadiem', 'tudiem', 'lamdiem', 'kimlinh', 'hacsoi'];
const PET_HEAL = ['cuuvi', 'kylan', 'hungmieu', 'tulan', 'hacngau', 'tegiac'];
const petCache = new Map(), petCd = new Map(), petStun = new Map();
const stunLeft = (uid, now) => Math.max(0, (petStun.get(uid) || 0) - now) / 1000;
/* thú làm choáng: 1 → 3 giây theo cấp, chung hồi chiêu 20 giây */
async function petStunHit(env, uid, oid, tagged, now) {
  if (!tagged) return;
  const p = await petInfo(env, uid, now);
  if (!p || !p.stun || !petReady(uid, now)) return;
  petCd.set(uid, now);
  petStun.set(oid, now + p.stun * 1000);
}
async function petInfo(env, uid, now) {
  let c = petCache.get(uid);
  if (c && now - c.t < 15000) return c.p;
  let p = null;
  try {
    const sv = await env.DB.prepare('SELECT data FROM tk_saves WHERE user_id=?').bind(uid).first(); const t = sv && await unpackSave(sv.data);
    const S = t && JSON.parse(JSON.parse(t)['chibi-rpg']), P = S && S.pet, o = P && Array.isArray(P.list) && P.list.find((x) => x && x.u === P.bt);
    if (o) {
      const L = Math.max(1, Math.min(30, Math.floor(Number(o.lv)) || 1));
      if (PET_DMG.includes(o.b)) p = { dmg: Math.round(100 + (L - 1) * 200 / 29) / 100 };
      else if (o.b === 'ngaclong') p = { stun: Math.round((1 + (L - 1) * 2 / 29) * 100) / 100 };
      else if (PET_HEAL.includes(o.b)) p = { heal: Math.round(L * 20 / 30 * 100) / 10000 };
    }
  } catch (e) { p = null; }
  if (petCache.size > 2000) petCache.clear();
  petCache.set(uid, { t: now, p });
  return p;
}
const petReady = (uid, now) => now - (petCd.get(uid) || 0) >= 19000;
/* đòn thú: không chí mạng, không bị né (như khi đánh quái); trả về tỉ lệ máu đối thủ mất */
async function petFrac(env, uid, att, tg, b, tagged, now) {
  if (!tagged || att.banned) return 0;
  const p = await petInfo(env, uid, now);
  if (!p || !p.dmg || !petReady(uid, now)) return 0;
  petCd.set(uid, now);
  return csHitFrac(Object.assign({}, att, { cr: 0 }), Object.assign({}, tg, { ev: 0 }), p.dmg);
}
/* thú hồi máu: trả về tỉ lệ máu được hồi (0 nếu chưa tới lượt hoặc đang đầy máu / đã gục) */
async function petHeal(env, uid, hp, now) {
  if (!(hp > 0 && hp < 0.999)) return 0;
  const p = await petInfo(env, uid, now);
  if (!p || !p.heal || !petReady(uid, now)) return 0;
  petCd.set(uid, now);
  return p.heal;
}
/* ═ PK 3v3 · KIỂM HỒI CHIÊU: mỗi người đánh lên mỗi mục tiêu có một "ví hệ số đòn".
   Đầy ví = mọi chiêu cùng tung 1 lần + vài đòn thường; ví hồi theo hồi chiêu thật của phái (tính cả nội tại giảm hồi chiêu) + đòn thường 2 lần/giây.
   Hệ số chiêu riêng của đấu trường: 2,2 · 2,4 · 3,3. PK3_CD_TOL (mặc định 1,5) là dung sai; đặt 0 để tắt. */
const PK3_ARENA = [2.2, 2.4, 3.3];
const pk3Wallet = new Map();
function pk3Allow(env, mid, uid, tid, cls, nt, hm, now) {
  const tol = Number(env.PK3_CD_TOL != null ? env.PK3_CD_TOL : 1.5);
  if (!(tol > 0)) return hm;
  const id = VT_HIT[cls] ? cls : 'phai-1', c = SKILLS[id].chieu, fx = (i) => 1 + ((nt && nt[1 + i]) || 0) / 100;
  let cap = 4, rate = 2 * (1 + ((nt && nt[0]) || 0) / 100);
  for (let i = 0; i < 3; i++) {
    const one = Math.max(PK3_ARENA[i], VT_HIT[id].reduce((s, r) => s + (r[0] === i ? r[1] * r[2] : 0), 0)) * fx(i);
    cap += one; rate += one / Math.max(5, c[i].cd * (1 - ((nt && nt[6]) || 0) / 100));
  }
  cap += 9.5; rate += 9.5 / 28;   // chiêu săn boss mạnh nhất (Tia Laser cấp 11)
  cap *= tol; rate *= tol;
  const key = mid + ':' + uid + ':' + tid;
  let v = pk3Wallet.get(key);
  if (!v) { if (pk3Wallet.size > 5000) pk3Wallet.clear(); pk3Wallet.set(key, v = { b: cap, t: now }); }
  v.b = Math.min(cap, v.b + Math.max(0, now - v.t) / 1000 * rate); v.t = now;
  const ok = Math.max(0, Math.min(hm, v.b)); v.b -= ok;
  return ok;
}
/* chiêu săn boss Hồi Máu trong PvP: Sức đánh × (200% + 75% mỗi cấp), hồi 30 giây; trả về tỉ lệ máu được hồi */
const bskHealCd = new Map();
async function bossHeal(env, uid, b, hp, now) {
  if (!b.hh || !(hp > 0 && hp < 0.999) || now - (bskHealCd.get(uid) || 0) < BSK.cd - BSK.cdTol) return 0;
  let L = 0; try { L = Math.min(BSK.max, Math.floor(Number((await bskGet(env, uid)).d.lv.heal)) || 0); } catch (e) { L = 0; }
  if (L < 1) return 0;
  bskHealCd.set(uid, now);
  const st = await pk3Stats(env, uid, now);
  return Math.min(1, st.at * (200 + 75 * (L - 1)) / 100 / Math.max(1, st.mx));
}
async function vtSync(b, me, env) {
  await ensureVt(env);
  return vtLock(async () => {
    const day = tieuVN().day, gid = Math.floor(num(b.gid)), run = gid > 0 ? await vtRun(env, gid, day) : null;
    if (!run) return J({ ok: false, gone: true, err: 'Đoàn tiêu này không còn' });
    const m = await env.DB.prepare('SELECT guild_id FROM tk_gmem WHERE user_id=?').bind(me.id).first();
    const side = m && m.guild_id === gid ? 0 : 1, now = Date.now(), s = run.s;
    const old = await env.DB.prepare('SELECT * FROM tk_vtp WHERE user_id=? AND gid=? AND d=?').bind(me.id, gid, day).first();
    let x = Math.max(0, Math.min(19200, num(b.x))), y = Math.max(0, Math.min(9600, num(b.y))), mt = now, jump = old ? old.jump : 0, moved = true;
    if (old) {   // chặn dịch chuyển: chỉ được nhảy xa 1 lần sau khi gục (hồi sinh)
      const far = Math.hypot(x - old.x, y - old.y);
      if (far > VTS.mv * (now - old.mt) / 1000 + VTS.mvSlack) { if (jump && now >= old.dt && vtNearRoad(x, y)) jump = 0; else { x = old.x; y = old.y; mt = old.mt; moved = false; } }
    }
    let hp = old ? old.hp : 1, dead = old ? old.dt : 0;
    if (dead > now || (b.w && jump)) dead = Math.max(dead, now + 500);   // còn đang nằm
    else if (old && now - old.hurt > VTS.calmMs) hp = Math.min(1, hp + VTS.regen * Math.min(gapMs0(now, old), VTS.seenMs) / 1000);
    const gapMs = old ? gapMs0(now, old) : 0;
    let bk = old ? Math.min(VTS.hitBurst, old.bk + gapMs / 1000 * VTS.hitPerSec) : VTS.hitBurst, hits = old ? old.hits : 0;
    const stay = (old ? old.stay : 0) + (gapMs > 0 && gapMs < VTS.seenMs ? gapMs : 0);
    await env.DB.prepare('INSERT INTO tk_vtp(user_id,gid,d,side,x,y,seen) VALUES(?,?,?,?,?,?,?) ON CONFLICT(user_id,gid,d) DO UPDATE SET side=excluded.side,x=excluded.x,y=excluded.y,seen=excluded.seen').bind(me.id, gid, day, side, x, y, now).run();
    if (dead <= now) { hp = Math.min(1, hp + await petHeal(env, me.id, hp, now)); hp = Math.min(1, hp + await bossHeal(env, me.id, b, hp, now)); }
    await env.DB.prepare('UPDATE tk_vtp SET hp=?,dt=?,mt=?,jump=? WHERE user_id=? AND gid=? AND d=?').bind(hp, dead, mt, jump, me.id, gid, day).run();
    const canHit = moved && dead <= now && !s.over && now >= run.t0 + VTS.prep;
    let nb = old ? Math.min(VTS.basicBurst, old.nb + gapMs / VTS.basicMs) : VTS.basicBurst;
    const basic = (v) => { const n = Math.min(Math.floor(nb), rwInt(v, 0, VTS.basicBurst)); nb -= n; return n; };
    await vtAdvance(env, run);
    let sk = null;
    {
      sk = await vtAtt(env, me.id, b, now);
      const bf = sk.bf;
      csBuf.set(me.id, { sh: bf.sh, su: bf.su, t: now });   // bên kia đánh mình thì tính máu cộng thêm / giảm sát thương
    }
    if (canHit) for (const [id, counts] of (Array.isArray(b.pv) ? b.pv.slice(0, 8) : [])) {   // đánh người phe kia
      const v = await env.DB.prepare('SELECT * FROM tk_vtp WHERE user_id=? AND gid=? AND d=?').bind(Math.floor(num(id)), gid, day).first();
      if (!v || v.side === side || v.seen < now - VTS.seenMs || v.dt + VTS.safeMs > now || Math.hypot(x - v.x, y - v.y) > VTS.pvpRange) continue;
      // sát thương lên người chơi: tính như PK thường (sức đánh, giáp, né, đỡ, máu tối đa thật); số đòn bị kẹp theo thời gian thật
      let lost = 0;
      if (sk.att.banned || stunLeft(me.id, now) > 0) continue;
      await petStunHit(env, me.id, v.user_id, counts && counts.s > 0, now);
      const tg = await pk3Stats(env, v.user_id, now), take = csTakeMul(v.user_id, await pk3Cls(env, v.user_id), now);
      for (const [hm, slot] of vtSkHits(sk.q, v.user_id, counts, sk.att.nt, now)) {
        const att = sk.cls === 'phai-11' && slot >= 1 ? Object.assign({}, sk.att, { cr: sk.att.cr + 50 }) : sk.att;   // Móng vuốt: chiêu 2, 3 +50% chí mạng
        lost += csHitFrac(att, tg, hm) * take;
      }
      lost += await petFrac(env, me.id, sk.att, tg, b, counts && counts.p > 0, now) * take;
      if (!(lost > 0)) continue;
      let vh = v.hp - lost, vd = v.dt, vj = v.jump;
      if (vh <= 1e-9) { vh = 1; vd = now + VTS.downMs[v.side]; vj = 1; await env.DB.prepare('UPDATE tk_vtp SET k=k+1 WHERE user_id=? AND gid=? AND d=?').bind(me.id, gid, day).run(); }
      await env.DB.prepare('UPDATE tk_vtp SET hp=?,dt=?,jump=?,hurt=? WHERE user_id=? AND gid=? AND d=?').bind(vh, vd, vj, now, v.user_id, gid, day).run();
    }
    if (side === 1 && canHit) {
      let pt = 0;
      if (m) { const g = await env.DB.prepare('SELECT state FROM tk_guilds WHERE id=?').bind(m.guild_id).first(), st = tieuStateOf(g); pt = num(st.shared && st.shared.sk && st.shared.sk.pt); }
      s.c.forEach((c, i) => {
        const p = vtAt(VT_PATH[i], c.d);
        for (const [list, pc] of [[b.hn, VTS.hitN], [b.hs, VTS.hitS]]) {
          if (c.dead || c.done || Math.hypot(x - p[0], y - p[1]) > VTS.hitRange) return;
          const v = Array.isArray(list) ? list[i] : 0, isBasic = pc === VTS.hitN;
          const n = isBasic ? basic(v) : Math.min(Math.floor(bk), rwInt(v, 0, VTS.hitBurst));
          if (!isBasic) bk -= n;
          hits += n; c.hp -= n * pc * (1 + 0.03 * pt);
          if (c.hp <= 1e-9) { c.hp = 0; c.dead = 1; c.v = 0; }
        }
      });
      if (s.c.every((c) => c.dead || c.done)) s.over = 1;
    }
    await env.DB.prepare('UPDATE tk_vtp SET stay=?,hits=?,bk=?,nb=? WHERE user_id=? AND gid=? AND d=?').bind(stay, hits, bk, nb, me.id, gid, day).run();
    await vtPay(env, run); await vtSave(env, run);
    const pl = (await env.DB.prepare('SELECT p.user_id AS id,p.hp,p.side,p.x,p.y,COALESCE(r.name,a.username) AS n FROM tk_vtp p JOIN tk_accounts a ON a.id=p.user_id LEFT JOIN tk_rank r ON r.user_id=p.user_id WHERE p.gid=? AND p.d=? AND p.seen>? AND p.user_id<>? AND p.dt<? LIMIT 80').bind(gid, day, now - VTS.seenMs, me.id, now).all()).results || [];
    const my = await env.DB.prepare('SELECT hp,dt,k FROM tk_vtp WHERE user_id=? AND gid=? AND d=?').bind(me.id, gid, day).first();
    return J({ ok: true, me: { stun: stunLeft(me.id, now), hp: my.hp, dt: my.dt, down: Math.max(0, my.dt - Date.now()) / 1000, k: my.k }, gid, side, tier: run.tier, over: s.over, prep: Math.max(0, run.t0 + VTS.prep - now) / 1000, left: (run.t0 + VTS.prep + VTS.run - Math.max(now, run.t0 + VTS.prep)) / 1000,
      c: s.c.map((c) => [c.d, c.hp, c.dead, c.done, c.v, c.st]), pl });
  });
}
export async function vtInput(env, uid, b) { return (await vtSync(b, { id: uid }, env)).json(); }
// ảnh chụp 1 đoàn xe: mỗi nhịp chỉ đọc 1 lần rồi server.js đẩy cho mọi người trong đoàn
export async function vtSnap(env, gid, uids = []) {
  await ensureVt(env);
  return vtLock(async () => {
    const day = tieuVN().day, run = await vtRun(env, gid, day);
    if (!run) return null;
    const now = Date.now(), s = run.s;
    for (const u of uids) await env.DB.prepare('UPDATE tk_vtp SET stay=stay+MIN(?1-seen,1000), bk=MIN(?2,bk+(?1-seen)*?3/1000.0), nb=MIN(?4,nb+(?1-seen)*1.0/?5), hp=CASE WHEN dt<?1 AND ?1-hurt>?6 THEN MIN(1,hp+?7*(?1-seen)/1000.0) ELSE hp END, seen=?1, mt=?1 WHERE user_id=?8 AND gid=?9 AND d=?10').bind(now, VTS.hitBurst, VTS.hitPerSec, VTS.basicBurst, VTS.basicMs, VTS.calmMs, VTS.regen, u, gid, day).run();
    await vtAdvance(env, run); await vtPay(env, run); await vtSave(env, run);
    const all = (await env.DB.prepare('SELECT p.user_id AS id,p.side,p.x,p.y,p.hp,p.dt,p.k,p.seen,COALESCE(r.name,a.username) AS n FROM tk_vtp p JOIN tk_accounts a ON a.id=p.user_id LEFT JOIN tk_rank r ON r.user_id=p.user_id WHERE p.gid=? AND p.d=? AND p.seen>?').bind(gid, day, now - VTS.seenMs).all()).results || [];
    const base = { k: 'vts', ok: true, gid, tier: run.tier, over: s.over, prep: Math.max(0, run.t0 + VTS.prep - now) / 1000, left: (run.t0 + VTS.prep + VTS.run - Math.max(now, run.t0 + VTS.prep)) / 1000, c: s.c.map((c) => [c.d, c.hp, c.dead, c.done, c.v, c.st]) };
    return (uid) => { const me = all.find((p) => p.id === uid); return me && Object.assign({}, base, { side: me.side, me: { hp: me.hp, dt: me.dt, down: Math.max(0, me.dt - now) / 1000, k: me.k }, pl: all.filter((p) => p.id !== uid && p.dt < now).slice(0, 80) }); };
  });
}
async function vtList(env, myGid) {
  await ensureVt(env);
  const rows = (await env.DB.prepare('SELECT id,name,state FROM tk_guilds WHERE state LIKE ?').bind('%"d":"' + tieuVN().day + '"%').all()).results || [];
  return rows.map((g) => ({ g, t: tieuStateOf(g).tieu })).filter((o) => o.t && o.t.d === tieuVN().day && Date.now() - o.t.t < VTS.prep + VTS.run)
    .map((o) => ({ gid: o.g.id, n: o.g.name, t: rwInt(o.t.tier, 0, 2), mine: o.g.id === myGid ? 1 : 0 }));
}
async function tieuRoute(path, b, me, env) {
  if (path === '/tieu/open') return tieuOpen(b, me, env);
  if (path === '/tieu/status') {   // để game biết bang đã mở chưa + có quyền mở không
    await ensureGuild2(env);
    const m = await env.DB.prepare('SELECT guild_id,role FROM tk_gmem WHERE user_id=?').bind(me.id).first();
    if (!m) return J({ ok: true, guild: false, runs: await vtList(env, 0) });
    const g = await env.DB.prepare('SELECT state FROM tk_guilds WHERE id=?').bind(m.guild_id).first();
    const st = tieuStateOf(g), day = tieuVN().day, name = await nameOfUser(env, me.id);
    return J({ ok: true, guild: true, gid: m.guild_id, runs: await vtList(env, m.guild_id), can: m.role === 'chu' || tieuIsPho(st, name), open: !!(st.tieu && st.tieu.d === day), tier: st.tieu && st.tieu.d === day ? rwInt(st.tieu.tier, 0, 2) : 0, xu: Math.floor(num(st.xu)), win: tieuWinOk({}, 0), h0: TIEU.h0, h1: TIEU.h1, cost: TIEU.cost });
  }
  return J({ ok: false, err: 'Không có đường dẫn này' }, 404);
}

async function rewardRoute(path, b, me, env) {
  await ensureRw(env);
  const uid = me.id;
  if (path === '/reward/chest') {
    const bad = await rwGate(env, uid, 'chest', RW_CHEST.minMs, 0);
    if (bad) return J({ ok: false, err: bad });
    const it = rwChestRoll(b.g);
    await svEqGrant(env, uid, it);
    return J({ ok: true, it });
  }
  if (path === '/reward/boss') {
    const rw = RW_BOSS.rw[String(b.map || '')];
    if (!rw) return J({ ok: false, err: 'Map không có boss' });
    // [CHỐNG HACK · BOSS ĐẢO] boss đảo chỉ xuất hiện theo lịch → máy chủ tự kiểm tra giờ VN + mỗi khung giờ chỉ nhận 1 lần (không tin máy khách)
    const bsc = RW_BOSS_SCHED[String(b.map)];
    let bwKey = '';
    if (bsc) {
      const vn = new Date(Date.now() + 7 * 3600000), H = vn.getUTCHours(), mi = vn.getUTCMinutes();
      if (!(H >= bsc.first && H < bsc.until && (H - bsc.first) % bsc.every === 0 && mi < bsc.dur + RW_BOSS_SCHED.grace)) return J({ ok: false, err: 'Ngoài giờ boss đảo, không nhận được thưởng' });
      bwKey = vn.toISOString().slice(0, 10) + '-' + H;
      const bw = await env.DB.prepare('SELECT d FROM tk_rw WHERE user_id=? AND k=?').bind(uid, 'bw:' + b.map).first();
      if (bw && bw.d === bwKey) return J({ ok: false, err: 'Bạn đã nhận thưởng boss khung giờ này rồi' });
      // [THEO DÕI MÁU BOSS ĐẢO] phải có đủ sát thương đã báo (/reward/bhit) trong đúng khung giờ này
      await ensureBHit(env);
      const g = await islGet(env, String(b.map), bwKey);
      if (g.killer !== uid) return J({ ok: false, err: 'Chỉ người ra đòn kết liễu được nhận thưởng boss' });
    }
    // [THEO DÕI MÁU · 3 ẢI HOẠT ĐỘNG] phải có đủ sát thương đã báo (/reward/bhit) so với tổng máu quái + boss của ải theo Lv trong bản lưu
    const isActRun = RW_ACT.includes(String(b.map));
    if (isActRun) {
      await ensureBHit(env);
      const ah = await env.DB.prepare('SELECT k,dmg FROM tk_bhit WHERE user_id=? AND map=?').bind(uid, String(b.map)).first();
      const sv2 = await env.DB.prepare('SELECT data FROM tk_saves WHERE user_id=?').bind(uid).first();
      let S2 = null; try { const t2 = sv2 && (await unpackSave(sv2.data)); const o2 = t2 && JSON.parse(t2); S2 = o2 && JSON.parse(o2['chibi-rpg'] || 'null'); } catch (e) { /* hỏng */ }
      const lv2 = Math.max(1, Math.min(RW_BOSS.maxLv, Math.floor(svNum(S2 && S2.lv)) || 1));
      const run = actSim.get(uid), srv = RW_SRV.includes(String(b.map));
      if (srv ? !(run && run.map === String(b.map) && run.dealt >= run.total * RW_BOSS_HP.need) : (!ah || ah.k !== 'run' || svNum(ah.dmg) < rwActHp(String(b.map), lv2) * RW_BOSS_HP.need)) return J({ ok: false, err: 'Máy chủ chưa ghi nhận đủ sát thương lên quái và boss của ải' });
    }
    const bad = await rwGate(env, uid, 'boss', RW_BOSS.minMs, RW_BOSS.dayMax);
    if (bad) return J({ ok: false, err: bad });
    if (isActRun) actSim.delete(uid);
    if (isActRun) await env.DB.prepare("UPDATE tk_bhit SET k='done',dmg=0 WHERE user_id=? AND map=?").bind(uid, String(b.map)).run();   // mỗi lượt vào ải chỉ nhận rương 1 lần
    if (bsc) { await env.DB.prepare('INSERT INTO tk_rw(user_id,k,t,d,n) VALUES(?,?,?,?,1) ON CONFLICT(user_id,k) DO UPDATE SET t=excluded.t,d=excluded.d').bind(uid, 'bw:' + b.map, Date.now(), bwKey).run(); await env.DB.prepare('UPDATE tk_bhit SET dmg=0 WHERE user_id=? AND map=?').bind(uid, String(b.map)).run(); }
    const L = rwInt(b.L, 1, RW_BOSS.maxLv);
    const isle = b.map === 'mp:act-hs' ? 'bhs' : b.map === 'mp:act-ts' ? 'bts' : null;
    if (isle) await svNvAdd(env, uid, isle, 1);
    await svNvAdd(env, uid, 'iboss', 1);
    if (RW_ACT.includes(String(b.map))) {   // rương cuối 3 ải hoạt động: vàng 100k-200k (+30% nếu đang trong tổ đội 4 người từ 2 thành viên) · 1-3 đá thú cưỡi · 1-3 đùi thú cưng
      await ensureSoc(env);
      const pt = await socPartyOf(env, uid);
      const cap = !!(pt && pt.mode === 4 && (await socMembers(env, pt.id)).length >= 2);
      let g = 100000 + rwI(100001); if (cap) g = Math.round(g * 1.3);
      await rwCredit(env, uid, 'gold', g, 'act');
      await svBalAdd(env, uid, 0, 1, 0);   // rương trắng của 3 ải hoạt động
      const ps = 1 + rwI(3);
      await svPetCredit(env, uid, 0, ps);   // đùi thú cưng: ghi sổ hợp lệ để /save biết
      await hdAdd(env, uid, 20, '', 0);   // [NĂNG ĐỘNG] ải hoạt động +20
      return J({ ok: true, gold: g, gem: 0, xp: 0, ms: 1 + rwI(3), ps, cap: cap ? 1 : 0 });
    }
    const gold = Math.round((8000 + L * 400) * rw), gem = Math.round((30 + (L >> 1)) * rw), xp = Math.round(L * 150 * rw);
    const drop = rwR() < RW_BOSS.drop, wheel = rwR() < RW_BOSS.wheel;
    await rwCredit(env, uid, 'gold', gold + (drop ? RW_BOSS.dropGold : 0), 'boss');   // phần rơi dưới đất (khi trúng) cũng được tính hợp lệ
    await rwCredit(env, uid, 'gem', gem + (drop ? RW_BOSS.dropGem : 0), 'boss');
    await svBalAdd(env, uid, 1, 0, wheel ? 1 : 0);   // rương boss + (nếu trúng) rương vòng quay
    await hdAdd(env, uid, 10, '', 0);   // [NĂNG ĐỘNG] boss đảo +10
    return J({ ok: true, gold, gem, xp, drop, wheel });
  }
  /* [THEO DÕI MÁU BOSS ĐẢO] /reward/bhit {map,d}: máy khách báo tổng sát thương vừa gây lên boss (gộp ~2,5 giây). Máy chủ cộng dồn cho khung giờ hiện tại,
     mỗi lần báo chỉ nhận tối đa Tấn công (bản lưu) × SV_BOSS_DPS_K × số giây kể từ lần báo trước. /reward/boss chỉ phát thưởng khi tổng đã cộng >= RW_BOSS_HP.need × máu boss. */
  if (path === '/reward/astart') {   // [3 ẢI HOẠT ĐỘNG] vào ải: mở sổ sát thương mới (xoá sổ cũ)
    const map = String(b.map || '');
    if (RW_SRV.includes(map)) {
      const S = await thsLoadSave(env, uid), now = Date.now(), c = RW_ACT_HP[map];
      const lv = Math.max(1, Math.min(RW_BOSS.maxLv, Math.floor(svNum(S && S.lv)) || 1)), mob = [];
      for (const q of c.m) for (let i = 0; i < q[2]; i++) mob.push({ hp: Math.round((50 + lv * 16 + q[0] * 20) * c.D * q[1]), armor: lv * 5 });
      mob.push({ hp: Math.round((1500 + lv * 180) * c.D), armor: lv * 7.5 });
      const s = thsLib.thsNew(thsLib.thsStats(S, now), 1, now - 80000); s.hp = mob.map((m) => m.hp);
      actSim.set(uid, { map, s, mob, ids: new Map(), dealt: 0, total: mob.reduce((a, m) => a + m.hp, 0), last: now - 80000 });
    }
    if (RW_ACT.includes(map)) { await ensureBHit(env); await env.DB.prepare('INSERT INTO tk_bhit(user_id,map,k,dmg,t) VALUES(?,?,?,0,?) ON CONFLICT(user_id,map) DO UPDATE SET k=excluded.k,dmg=0,t=excluded.t').bind(uid, map, 'run', Date.now()).run(); }
    return J({ ok: true });
  }
  /* [ẢI DO MÁY CHỦ GIỮ MÁU] ev = [msTrước, loại, hệ số/chiêu, id quái, máu tối đa phía máy khách] */
  if (path === '/reward/ahit') {
    let run = actSim.get(uid); const now = Date.now(), isMob = b.map === 'mob';
    if (isMob && (!run || run.map !== 'mob' || run.mob.length > 400)) {   // quái thường (thử nghiệm)
      const S = await thsLoadSave(env, uid), s0 = thsLib.thsNew(thsLib.thsStats(S, now), 1, now - 80000); s0.hp = [];
      run = { map: 'mob', s: s0, mob: [], ids: new Map(), dealt: 0, total: 0, last: now - 80000 }; actSim.set(uid, run);
    }
    if (!run || run.map !== String(b.map || '')) return J({ ok: false, err: 'Chưa vào ải hoạt động' });
    const s = run.s, hits = [];
    if (isMob && (!run.fac || now - run.fac.t > 20000)) run.fac = await svKillFac(env, uid);
    for (const e of (Array.isArray(b.ev) ? b.ev.slice(0, 160) : [])) {
      if (!Array.isArray(e)) continue;
      const t = Math.max(run.last, now - Math.max(0, Math.min(80000, Number(e[0]) || 0)));
      run.last = t; s.won = false; s.t0 = t;
      if (e[1] === 'c') thsLib.thsCast(s, e[2], t);
      else if (e[1] === 'e') thsLib.thsEagle(s, t);
      else if (e[1] === 'h') {
        const id = String(e[3]), mx = Number(e[4]) || 0;
        let k = run.ids.get(id);
        if (k === undefined && isMob) {   // máu quái tính trên máy chủ từ mã quái (20000 + cấp × 100 + số thứ tự), khớp HP(L) trong game
          const idx = parseInt(id, 10) - 20000, L = Math.floor(idx / 100);
          if (!(L >= 1 && L <= 100 && idx % 100 < 15)) continue;
          const hp = Math.round((60 + 36 * Math.pow(L, 1.75)) * (L > 20 ? 2.2 + 0.09 * (L - 20) : 1));
          k = run.mob.length; run.mob.push({ hp, armor: 0, idx: idx + 20000, g: env.MOB_GET && L <= 68 ? env.MOB_GET(idx + 20000).g : null }); s.hp.push(hp); run.ids.set(id, k);
        }
        if (k === undefined) {   // quái mới: ghép với con chưa dùng có máu gần nhất (lệch tối đa 10%)
          let best = 0.1;
          run.mob.forEach((m, i) => { const d = Math.abs(m.hp - mx) / m.hp; if (!m.used && d <= best) { best = d; k = i; } });
          if (k === undefined) continue;
          run.mob[k].used = true; run.ids.set(id, k);
        }
        s.armor = run.mob[k].armor;
        const sm = run.mob[k], shared = isMob && sm.g != null && env.MOB_GET;
        if (shared) { const q = env.MOB_GET(sm.idx); if (q.g !== sm.g || !(q.hp > 0)) continue; s.hp[k] = q.hp; }   // máu chung: người khác đánh cũng trừ
        const before = s.hp[k], r = thsLib.thsHit(s, k, e[2], t);
        if (!r.ok) continue;
        const d = Math.min(before, Math.round(r.d));
        s.hp[k] = Math.max(0, before - d); run.dealt += d;
        if (shared) env.MOB_SET(sm.idx, s.hp[k]);
        if (before > 0 && s.hp[k] === 0) svKills.set(uid, (svKills.get(uid) || 0) + 1);
        hits.push([id, d, r.crit ? 1 : 0, s.hp[k] / run.mob[k].hp, isMob && before > 0 && s.hp[k] === 0 && sm.idx ? Math.max(1, Math.round(run.fac.k * (1 + Math.floor((sm.idx - 20000) / 100) * 0.25))) : 0]);
      }
    }
    return J({ ok: true, hits });
  }
  if (path === '/reward/bhit') {
    const map = String(b.map || ''); if (RW_SRV.includes(map)) return J({ ok: true });
    const isAct = RW_ACT.includes(map), key = isAct ? 'run' : rwBossWin(map);
    if (!key) return J({ ok: false, err: 'Ngoài giờ boss đảo' });
    await ensureBHit(env); await ensureSv(env);
    const sv = await env.DB.prepare('SELECT data FROM tk_saves WHERE user_id=?').bind(uid).first();
    let o = null, S0 = null;
    try { const t = sv && (await unpackSave(sv.data)); o = t && JSON.parse(t); S0 = o && JSON.parse(o['chibi-rpg'] || 'null'); } catch (e) { /* hỏng */ }
    const atk = Math.max(10, svNum(S0 && S0.atk)), now = Date.now();
    const row = await env.DB.prepare('SELECT k,dmg,t FROM tk_bhit WHERE user_id=? AND map=?').bind(uid, map).first();
    if (isAct && !(row && row.k === 'run')) return J({ ok: false, err: 'Chưa vào ải hoạt động' });
    const same = row && row.k === key, dt = same && row.t ? Math.min(60, Math.max(0.5, (now - row.t) / 1000)) : 3;
    const room = atk * svEnv(env, 'SV_BOSS_DPS_K', 100) * dt;
    let ask = Math.max(0, svNum(b.d)), add = Math.min(ask, room), hits = [];
    if (!isAct) {   // boss đảo: máy chủ tự tính từng đòn, bỏ qua số máy khách báo
      const r = await bossDmg(env, uid, 'is' + key + map, (Array.isArray(b.ev) ? b.ev : []).filter((e) => e && (e[1] !== 'h' || e[2] > 0)), now);
      hits = r.hits; add = r.total; ask = 0;
    }
    if (!isAct) {   // boss đảo: một thanh máu chung; không có await giữa đọc và ghi nên chỉ một người kết liễu
      const g = await islGet(env, map, key);
      const hp = rwBossHp();
      if (g.killer === null) { g.dmg += add; if (g.dmg >= hp) g.killer = uid;
        if (add > 0) await env.DB.prepare('INSERT INTO tk_bhit(user_id,map,k,dmg,t) VALUES(0,?,?,?,?) ON CONFLICT(user_id,map) DO UPDATE SET k=excluded.k,dmg=excluded.dmg,t=excluded.t').bind(map, key, g.dmg, g.killer || 0).run();
      } else hits = [];
      return J({ ok: true, tot: Math.floor(g.dmg), hp, hits, mine: g.killer === uid });
    }
    if (ask > room) await svFlag(env, uid, o ? svCid(o) : 'main', 'boss_dmg', room, ask, room);
    const tot = (same ? svNum(row.dmg) : 0) + add;
    await env.DB.prepare('INSERT INTO tk_bhit(user_id,map,k,dmg,t) VALUES(?,?,?,?,?) ON CONFLICT(user_id,map) DO UPDATE SET k=excluded.k,dmg=excluded.dmg,t=excluded.t').bind(uid, map, key, tot, now).run();
    return J({ ok: true, tot: Math.floor(tot), hp: rwBossHp(), hits });
  }
  /* ═════ [TÀ HỒN · MÁY CHỦ TỰ TÍNH] /reward/thstart · /reward/thwin · /reward/thchest ═════
     thstart {s}      : máy khách báo vừa vào sân Tà Hồn 1 mình → máy chủ ghi giờ vào (không có giờ vào = không nhận thưởng)
     thwin {s,L}      : thắng → máy chủ kiểm tra thời gian đánh (RW_TH.minMs..maxMs) rồi TỰ TUNG vàng / ngọc / XP. Mỗi phiên 1 lần. Tổ đội: chỉ khi máy chủ đã xác nhận đội thắng và mình đã /party/trac/claim
     thchest {slot}   : chơi 1 mình: mở 1 trong 6 rương, máy chủ chọn quà (vàng · đá trang bị · thịt · đùi · đá/mảnh thú cưỡi) và ghi sổ hợp lệ cho /save */
  if (path === '/reward/thstart') {
    await ensureThSolo(env);
    const s0 = rwInt(b.s, 1, 3), now = Date.now();
    await env.DB.prepare('INSERT INTO tk_thsolo(user_id,s,t0,won,tw,ch,pt1) VALUES(?,?,?,0,0,0,0) ON CONFLICT(user_id) DO UPDATE SET s=excluded.s,t0=excluded.t0,won=0,tw=0,ch=0').bind(uid, s0, now).run();
    await ensureBHit(env);   // [TÀ HỒN · THEO DÕI MÁU] mở sổ sát thương mới cho phiên này (map 'th', k = 'th' + giờ vào)
    await env.DB.prepare("INSERT INTO tk_bhit(user_id,map,k,dmg,t) VALUES(?,'th',?,0,?) ON CONFLICT(user_id,map) DO UPDATE SET k=excluded.k,dmg=0,t=excluded.t").bind(uid, 'th' + now, now).run();
    return J({ ok: true });
  }
  /* [TÀ HỒN · THEO DÕI MÁU] /reward/thhit {d}: máy khách báo tổng sát thương vừa gây lên Tà Hồn (máu giảm bao nhiêu báo bấy nhiêu, gộp ~2,5 giây).
     Mỗi lần báo chỉ nhận tối đa Tấn công (bản lưu) × SV_BOSS_DPS_K × số giây kể từ lần báo trước. /reward/thwin (solo) chỉ phát thưởng khi sổ >= RW_TH_NEED × tổng máu. */
  if (path === '/reward/thhit') {
    await ensureThSolo(env); await ensureBHit(env); await ensureSv(env);
    let ts = await env.DB.prepare('SELECT s,t0,won FROM tk_thsolo WHERE user_id=?').bind(uid).first(), now = Date.now(), key = '';
    if (Number(b.p) === 1) {   // [TÀ HỒN TỔ ĐỘI] phiên của đội đang đánh (st=1), mình còn trong phiên (a=1 còn sống · a=3 đã chết nhưng vẫn ghi nhận phần đã đánh)
      await ensureSoc(env);
      const pp = await socPartyOf(env, uid);
      const sh = pp ? await env.DB.prepare('SELECT s,st,t1 FROM tk_ths WHERE pid=?').bind(pp.id).first() : null;
      const me = pp ? await env.DB.prepare('SELECT a FROM tk_thr WHERE pid=? AND user_id=?').bind(pp.id, uid).first() : null;
      if (!sh || sh.st !== 1 || !me || (me.a !== 1 && me.a !== 3) || now > sh.t1 + 330000) return J({ ok: false, err: 'Đội chưa vào sân Tà Hồn' });
      ts = { s: sh.s, t0: sh.t1 }; key = 'thp' + sh.t1;
    } else {
      if (!ts || ts.won !== 0 || !ts.t0 || now - ts.t0 > RW_TH.maxMs) return J({ ok: false, err: 'Chưa vào sân Tà Hồn' });
      key = 'th' + ts.t0;
    }
    const sv = await env.DB.prepare('SELECT data FROM tk_saves WHERE user_id=?').bind(uid).first();
    let o = null, S0 = null;
    try { const t = sv && (await unpackSave(sv.data)); o = t && JSON.parse(t); S0 = o && JSON.parse(o['chibi-rpg'] || 'null'); } catch (e) { /* hỏng */ }
    const atk = Math.max(10, svNum(S0 && S0.atk));
    const row = await env.DB.prepare("SELECT k,dmg,t FROM tk_bhit WHERE user_id=? AND map='th'").bind(uid).first();
    const same = row && row.k === key, dt = same && row.t ? Math.min(60, Math.max(0.5, (now - row.t) / 1000)) : 3;
    if (Number(b.p) !== 1 && thSimFreezes(env, uid, S0, key)) return J({ ok: true, tot: Math.floor(same ? svNum(row.dmg) : 0), hp: rwThHp(ts.s), sim: 1 });   /* [TÀ HỒN · MÔ PHỎNG] máy chủ mô phỏng giữ sổ phiên này: không nhận số máy khách tự báo */
    const room = atk * svEnv(env, 'SV_BOSS_DPS_K', 100) * dt, ask = Math.max(0, svNum(b.d)), add = Math.min(ask, room);
    // [TÀ HỒN] báo vượt trần thì chỉ bị cắt về trần (không ghi cờ cảnh báo nữa)
    const tot = (same ? svNum(row.dmg) : 0) + add;
    await env.DB.prepare("INSERT INTO tk_bhit(user_id,map,k,dmg,t) VALUES(?,'th',?,?,?) ON CONFLICT(user_id,map) DO UPDATE SET k=excluded.k,dmg=excluded.dmg,t=excluded.t").bind(uid, key, tot, now).run();
    return J({ ok: true, tot: Math.floor(tot), hp: rwThHp(ts.s) });
  }
  if (path === '/reward/thwin') {
    await ensureThSolo(env);
    const s0 = rwInt(b.s, 1, 3), now = Date.now(), L = rwInt(b.L, 1, RW_BOSS.maxLv);
    const row = await env.DB.prepare('SELECT s,t0,won,pt1 FROM tk_thsolo WHERE user_id=?').bind(uid).first();
    let mode = '', thLow = false;
    if (row && row.won === 0 && row.s === s0 && now - row.t0 >= RW_TH.minMs && now - row.t0 <= RW_TH.maxMs) {   // chơi một mình
      await ensureBHit(env);   // [TÀ HỒN · THEO DÕI MÁU] chưa đủ sát thương ghi sổ thì không được thắng
      try { await thSimFlushNow(env, uid); } catch (e) { /* bỏ qua */ }   // [TÀ HỒN · MÔ PHỎNG] ghi nốt sổ từ máy chủ mô phỏng
      const hh = await env.DB.prepare("SELECT k,dmg FROM tk_bhit WHERE user_id=? AND map='th'").bind(uid).first();
      if (!hh || hh.k !== 'th' + row.t0 || svNum(hh.dmg) < rwThHp(s0) * RW_TH_NEED) thLow = true;
      else {
        const u = await env.DB.prepare('UPDATE tk_thsolo SET won=1,tw=? WHERE user_id=? AND won=0').bind(now, uid).run();
        if (u.meta && u.meta.changes) mode = 'solo';
      }
    }
    if (!mode) {   // tổ đội: máy chủ đã chốt đội thắng (st=2) và mình đã nhận claim (a=4) → mỗi phiên (t1) chỉ nhận 1 lần
      await ensureSoc(env);
      const p = await socPartyOf(env, uid);
      const sh = p ? await env.DB.prepare('SELECT s,st,t1 FROM tk_ths WHERE pid=?').bind(p.id).first() : null;
      const me = p ? await env.DB.prepare('SELECT a FROM tk_thr WHERE pid=? AND user_id=?').bind(p.id, uid).first() : null;
      if (sh && me && sh.st === 2 && sh.s === s0 && me.a === 4 && (!row || row.pt1 !== sh.t1)) {
        await env.DB.prepare('INSERT INTO tk_thsolo(user_id,s,t0,won,tw,ch,pt1) VALUES(?,?,0,0,0,0,?) ON CONFLICT(user_id) DO UPDATE SET pt1=excluded.pt1').bind(uid, s0, sh.t1).run();
        mode = 'party';
      }
    }
    if (!mode) return J({ ok: false, err: thLow ? 'Máy chủ chưa ghi nhận đủ sát thương lên Tà Hồn' : 'Không có phiên Tà Hồn hợp lệ để nhận thưởng' });
    const base = RW_TH.gold[s0], gold = base + rwI(Math.floor(base * 0.5) + 1), gem = s0 >= 2 ? s0 - 1 : 0, xp = Math.round((8 + L * 3) * RW_TH.xp[s0] * 10);
    await rwCredit(env, uid, 'gold', gold, 'tahon');
    await rwCredit(env, uid, 'gem', gem, 'tahon');
    const hd = await hdAdd(env, uid, 30, 'th', 3);   // [NĂNG ĐỘNG] +30 mỗi lần hạ Tà Hồn, tối đa 3 lần / ngày
    return J({ ok: true, gold, gem, xp, mode, hdp: hd.pts });
  }
  if (path === '/reward/thchest') {
    await ensureThSolo(env);
    const slot = Math.floor(Number(b.slot)), now = Date.now();
    if (!(slot >= 0 && slot <= 5)) return J({ ok: false, err: 'Rương không hợp lệ' });
    const row = await env.DB.prepare('SELECT s,won,tw,ch FROM tk_thsolo WHERE user_id=?').bind(uid).first();
    if (!row || row.won !== 1 || row.ch !== 0 || now - row.tw > RW_TH.chestMs) return J({ ok: false, err: 'Chưa đến lúc mở rương hoặc đã hết giờ mở' });
    const u = await env.DB.prepare('UPDATE tk_thsolo SET ch=1 WHERE user_id=? AND won=1 AND ch=0').bind(uid).run();   // khoá 1 lần trước khi cấp quà
    if (!(u.meta && u.meta.changes)) return J({ ok: false, err: 'Rương đã mở rồi' });
    const pool = RW_TH_L[row.s] || RW_TH_L[1], pk = pool[rwI(pool.length)], o = {};
    if (pk.g) { o.g = pk.g; o.nm = '🪙 ' + o.g.toLocaleString('en-US') + ' vàng'; await rwCredit(env, uid, 'gold', o.g, 'tahon-solo'); }
    if (pk.stn) { const ks = Object.keys(RW_TH_STN), sid = ks[rwI(ks.length)]; o.stn = { id: sid, n: pk.stn }; o.nm = '💎 ' + pk.stn + ' ' + RW_TH_STN[sid]; await ensureSv(env); await svGrant(env, uid, pk.stn); }
    if (pk.meat) { o.meat = pk.meat; o.nm = '🍖 ' + o.meat + ' thịt nhỏ'; await svPetCredit(env, uid, o.meat, 0); }
    if (pk.leg) { o.leg = pk.leg; o.nm = '🍗 ' + o.leg + ' đùi thú cưng'; await svPetCredit(env, uid, 0, o.leg); }
    if (pk.ms) { o.ms = pk.ms; o.nm = '🪨 ' + o.ms + ' đá thú cưỡi'; await mtGrant(env, uid, o.ms, 0); }
    if (pk.frag) { const si = rwI(5), pt = RW_TH_PT[rwI(5)]; o.frag = { s: si + 1, p: pt[0], n: pk.frag }; o.nm = '🧩 ' + pk.frag + ' mảnh ' + pt[1] + ' ' + RW_TH_SN[si] + ' (thú cưỡi)'; await mtGrant(env, uid, 0, pk.frag); }
    return J({ ok: true, slot, rw: o });
  }
  /* [NĂNG ĐỘNG · MÁY CHỦ TỰ TÍNH] /reward/hdclaim {i}: mở hộp quà Năng động thứ i (0..4) — mỗi hộp 1 lần / ngày (giờ VN), vàng + mảnh thú cưỡi do máy chủ quyết và ghi sổ hợp lệ.
     ĐIỂM năng động do máy chủ giữ (hdGet / hdAdd). Muốn đổi vàng / mảnh: sửa RW_HD · muốn đổi mốc điểm: sửa RW_HD_N. */
  if (path === '/reward/hdget') return J({ ok: true, pts: await hdGet(env, uid) });
  if (path === '/reward/hdpts') return J({ ok: true, pts: await hdGet(env, uid) });   // [SỬA] client gọi đường này; điểm do máy chủ giữ, bỏ qua số máy khách gửi

  if (path === '/reward/hdclaim') {
    const i = Math.floor(Number(b.i));
    if (!(i >= 0 && i < RW_HD.length)) return J({ ok: false, err: 'Hộp quà không hợp lệ' });
    const day = new Date(Date.now() + 7 * 3600000).toISOString().slice(0, 10), kk = 'hd' + i;
    if ((await hdGet(env, uid)) < RW_HD_N[i]) return J({ ok: false, err: 'Máy chủ ghi nhận chưa đủ ' + RW_HD_N[i] + ' điểm Năng động' });   // [NĂNG ĐỘNG] điểm do máy chủ giữ
    const r0 = await env.DB.prepare('SELECT d FROM tk_rw WHERE user_id=? AND k=?').bind(uid, kk).first();
    if (r0 && r0.d === day) return J({ ok: false, err: 'Hôm nay bạn đã nhận hộp quà này rồi' });
    await env.DB.prepare('INSERT INTO tk_rw(user_id,k,t,d,n) VALUES(?,?,?,?,1) ON CONFLICT(user_id,k) DO UPDATE SET t=excluded.t,d=excluded.d').bind(uid, kk, Date.now(), day).run();
    const gold = RW_HD[i][0], frags = [];
    for (let q = 0; q < RW_HD[i][1]; q++) frags.push({ s: 1 + rwI(5), p: RW_TH_PT[rwI(5)][0] });
    await rwCredit(env, uid, 'gold', gold, 'nangdong');
    if (frags.length) await mtGrant(env, uid, 0, frags.length);
    return J({ ok: true, gold, frags });
  }
  if (path === '/reward/tieu') {
    await ensureVt(env);
    const day = tieuVN().day, gid = Math.floor(num(b.gid)), run = await env.DB.prepare('SELECT tier,s FROM tk_vt WHERE gid=? AND d=?').bind(gid, day).first();
    const s = run && JSON.parse(run.s), p = run && await env.DB.prepare('SELECT side,stay,hits,claimed FROM tk_vtp WHERE user_id=? AND gid=? AND d=?').bind(uid, gid, day).first();
    if (!s || !s.over || !p) return J({ ok: false, err: 'Chưa có kết quả chuyến tiêu' });
    if (p.claimed) return J({ ok: false, err: 'Bạn đã nhận thưởng chuyến này' });
    if (p.side === 0 ? p.stay < VTS.stayMs : p.hits < 1) return J({ ok: false, err: p.side === 0 ? 'Cần hộ tống ít nhất 1 phút' : 'Bạn chưa đánh xe tiêu nào' });
    const n = s.c.filter((c) => (p.side ? c.dead : c.done)).length;
    const gold = Math.min(RW_TIEU.cap, n * (p.side ? RW_TIEU.goldCuop : RW_TIEU.goldBang)) * RW_TIEU.mult[run.tier];
    const bad = await rwGate(env, uid, 'tieu', RW_TIEU.minMs, RW_TIEU.dayMax);
    if (bad) return J({ ok: false, err: bad });
    const u = await env.DB.prepare('UPDATE tk_vtp SET claimed=1 WHERE user_id=? AND gid=? AND d=? AND claimed=0').bind(uid, gid, day).run();
    if (!u.meta || u.meta.changes !== 1) return J({ ok: false, err: 'Bạn đã nhận thưởng chuyến này' });
    await rwCredit(env, uid, 'gold', gold, 'tieu');
    await hdAdd(env, uid, 20, 'vt', 1);   // [NĂNG ĐỘNG] Vận Tiêu +20, 1 lần / ngày
    return J({ ok: true, gold });
  }
  return J({ ok: false, err: 'Không có đường dẫn này' }, 404);
}

/* ═════ HẢO HỮU + TỔ ĐỘI ONLINE (người thật) ═════ */
let socReady = null;
const SOC = { friendMax: 100, pendMax: 30, invMs: 30000, onlineMs: 45000, staleMs: 150000, leadReqMs: 60000 };
function ensureSoc(env) {
  if (!socReady) socReady = (async () => {
    const q = (s) => env.DB.prepare(s).run();
    await q('CREATE TABLE IF NOT EXISTS tk_fr(a INTEGER NOT NULL,b INTEGER NOT NULL,st INTEGER NOT NULL DEFAULT 0,t INTEGER NOT NULL,PRIMARY KEY(a,b))');   // st 0 = a mời b · st 1 = bạn bè (lưu cả 2 chiều)
    await q('CREATE INDEX IF NOT EXISTS tk_fr_b ON tk_fr(b,st)');
    await q('CREATE TABLE IF NOT EXISTS tk_pt(id INTEGER PRIMARY KEY AUTOINCREMENT,leader INTEGER NOT NULL,mode INTEGER NOT NULL DEFAULT 4,t INTEGER NOT NULL)');
    await q('CREATE TABLE IF NOT EXISTS tk_ptm(user_id INTEGER PRIMARY KEY,pid INTEGER NOT NULL,t INTEGER NOT NULL)');
    await q('CREATE INDEX IF NOT EXISTS tk_ptm_p ON tk_ptm(pid)');
    await q('CREATE TABLE IF NOT EXISTS tk_pti(id INTEGER PRIMARY KEY AUTOINCREMENT,pid INTEGER NOT NULL,frm INTEGER NOT NULL,too INTEGER NOT NULL,st INTEGER NOT NULL DEFAULT 0,t INTEGER NOT NULL)');
    await q('CREATE INDEX IF NOT EXISTS tk_pti_t ON tk_pti(too,st)');
    await q('CREATE TABLE IF NOT EXISTS tk_seen(user_id INTEGER PRIMARY KEY,t INTEGER NOT NULL)');
    await q('CREATE TABLE IF NOT EXISTS tk_gi(id INTEGER PRIMARY KEY AUTOINCREMENT,gid INTEGER NOT NULL,frm INTEGER NOT NULL,too INTEGER NOT NULL,st INTEGER NOT NULL DEFAULT 0,t INTEGER NOT NULL)');   // lời mời vào lãnh địa · st 0 = chờ · 1 = đã vào · 2 = từ chối · 3 = bị thay bằng lời mới
    await q('CREATE INDEX IF NOT EXISTS tk_gi_t ON tk_gi(too,st)');
    await q('CREATE TABLE IF NOT EXISTS tk_ptl(pid INTEGER NOT NULL,frm INTEGER NOT NULL,t INTEGER NOT NULL,PRIMARY KEY(pid,frm))');   // lời xin làm đội trưởng
    // [v24] Tà Hồn tổ đội: 1 phiên / đội. st: 0 = đang hỏi chấp thuận · 1 = đang đánh · 2 = thắng · 3 = huỷ / hết hạn
    await q('CREATE TABLE IF NOT EXISTS tk_ths(pid INTEGER PRIMARY KEY,s INTEGER NOT NULL,k TEXT NOT NULL DEFAULT \'\',st INTEGER NOT NULL DEFAULT 0,t INTEGER NOT NULL,t1 INTEGER NOT NULL DEFAULT 0)');
    // a: 0 = chờ trả lời · 1 = đồng ý (đang trong map) · 2 = từ chối · 3 = chết, bị đẩy ra ngoài (vẫn được thưởng nếu đội thắng) · 4 = đã nhận thưởng
    await q('CREATE TABLE IF NOT EXISTS tk_thr(pid INTEGER NOT NULL,user_id INTEGER NOT NULL,a INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(pid,user_id))');
    // [v25] 6 rương thưởng sau khi hạ Tà Hồn: mỗi người mở đúng 1 rương, cả đội thấy ai mở rương nào + quà gì
    await q('CREATE TABLE IF NOT EXISTS tk_thc(pid INTEGER NOT NULL,t1 INTEGER NOT NULL,slot INTEGER NOT NULL,user_id INTEGER NOT NULL,n TEXT NOT NULL DEFAULT \'\',rw TEXT NOT NULL DEFAULT \'\',PRIMARY KEY(pid,t1,slot))');
    await q('CREATE UNIQUE INDEX IF NOT EXISTS tk_thc_u ON tk_thc(pid,t1,user_id)');
  })().catch((e) => { socReady = null; throw e; });
  return socReady;
}
const SOC_NM = 'COALESCE(r.name,a.username)';
async function socUid(env, name) {
  const u = await env.DB.prepare('SELECT a.id AS id FROM tk_accounts a LEFT JOIN tk_rank r ON r.user_id=a.id WHERE ' + SOC_NM + '=? LIMIT 1').bind(String(name || '').slice(0, 40)).first();
  return u ? u.id : 0;
}
async function socPartyOf(env, uid) {
  const m = await env.DB.prepare('SELECT pid FROM tk_ptm WHERE user_id=?').bind(uid).first();
  if (!m) return null;
  const p = await env.DB.prepare('SELECT id,leader,mode FROM tk_pt WHERE id=?').bind(m.pid).first();
  if (!p) { await env.DB.prepare('DELETE FROM tk_ptm WHERE user_id=?').bind(uid).run(); return null; }
  return p;
}
async function socMembers(env, pid) {   // đội trưởng đứng đầu, rồi theo thứ tự vào đội
  const r = await env.DB.prepare('SELECT m.user_id AS id,m.t AS jt,' + SOC_NM + ' AS n,COALESCE(p.lv,0) AS lv,COALESCE(s.t,0) AS seen,COALESCE(rk.sm,0) AS sm,r.cls AS cls FROM tk_ptm m JOIN tk_accounts a ON a.id=m.user_id LEFT JOIN tk_rank r ON r.user_id=m.user_id LEFT JOIN tk_rank rk ON rk.user_id=m.user_id LEFT JOIN tk_pos p ON p.user_id=m.user_id LEFT JOIN tk_seen s ON s.user_id=m.user_id WHERE m.pid=? ORDER BY m.t,m.user_id').bind(pid).all();
  return r.results || [];
}
async function socDropParty(env, pid) {
  await env.DB.prepare('DELETE FROM tk_ptm WHERE pid=?').bind(pid).run();
  await env.DB.prepare('DELETE FROM tk_pti WHERE pid=?').bind(pid).run();
  await env.DB.prepare('DELETE FROM tk_ptl WHERE pid=?').bind(pid).run();
  await env.DB.prepare('DELETE FROM tk_pt WHERE id=?').bind(pid).run();
}
async function socLeave(env, uid) {      // rời đội; đội trưởng rời thì nhường cho người vào sớm nhất, hết người thì giải tán
  const p = await socPartyOf(env, uid); if (!p) return;
  await env.DB.prepare('DELETE FROM tk_ptm WHERE user_id=?').bind(uid).run();
  await env.DB.prepare('DELETE FROM tk_ptl WHERE pid=? AND frm=?').bind(p.id, uid).run();
  const rest = await socMembers(env, p.id);
  if (!rest.length) return socDropParty(env, p.id);
  if (p.leader === uid) { const nx = rest[Math.floor(Math.random() * rest.length)]; await env.DB.prepare('UPDATE tk_pt SET leader=? WHERE id=?').bind(nx.id, p.id).run(); await env.DB.prepare('DELETE FROM tk_ptl WHERE pid=?').bind(p.id).run(); }   /* [OFFLINE] đội trưởng thoát → nhường NGẪU NHIÊN cho 1 người còn lại */
}
/* [OFFLINE = TỰ THOÁT ĐỘI] server.js gọi khi máy mất kết nối /live quá lâu: trả về danh sách người trong đội (để báo cho họ) */
export async function wsOffline(env, uid) {
  await ensureSoc(env);
  const p = await socPartyOf(env, uid); if (!p) return [];
  const ids = (await socMembers(env, p.id)).map((x) => x.id);
  await socLeave(env, uid);
  return ids;
}
const GINV_MS = 120000;   // lời mời vào lãnh địa còn hiệu lực 2 phút
async function guildInvRoute(path, b, me, env) {
  await ensureSoc(env); await ensurePos(env);
  const DB = env.DB, now = Date.now(), uid = me.id;
  const bad = (err) => J({ ok: false, err });
  if (path === '/guild/invite') {
    const g = await guildOf(env, uid);
    if (!g) return bad('Bạn chưa vào lãnh địa nên không thể mời');
    const to = await socUid(env, b.to);
    if (!to || to === uid) return bad('Không tìm thấy người chơi');
    if (await guildOf(env, to)) return bad('Người này đã có lãnh địa');
    const sn = await DB.prepare('SELECT t FROM tk_seen WHERE user_id=?').bind(to).first();
    if (!sn || sn.t < now - 60000) return bad('Người này không trực tuyến');
    const gg = await DB.prepare('SELECT COALESCE(lvl,1) AS lvl FROM tk_guilds WHERE id=?').bind(g.id).first();
    if (g.count >= 40 + 10 * ((gg && gg.lvl) || 1)) return bad('Bang đã đầy thành viên');
    await DB.prepare('UPDATE tk_gi SET st=3 WHERE gid=? AND too=? AND st=0').bind(g.id, to).run();
    await DB.prepare('INSERT INTO tk_gi(gid,frm,too,st,t) VALUES(?,?,?,0,?)').bind(g.id, uid, to, now).run();
    if (Math.random() < 0.05) await DB.prepare('DELETE FROM tk_gi WHERE t<?').bind(now - 6e5).run();
    return J({ ok: true });
  }
  const iid = Math.floor(Number(b.iid)) || 0;
  const iv = await DB.prepare('SELECT * FROM tk_gi WHERE id=? AND too=? AND st=0').bind(iid, uid).first();
  if (!iv || iv.t < now - GINV_MS - 8000) return bad('Lời mời đã hết hạn');
  if (path === '/guild/idecline') { await DB.prepare('UPDATE tk_gi SET st=2 WHERE id=?').bind(iid).run(); return J({ ok: true }); }
  const res = await guildRoute2('/guild/join', { id: iv.gid }, me, env);   // dùng đúng luật vào bang có sẵn (đã có bang / bang đầy ...)
  let j = null; try { j = await res.clone().json(); } catch (e) {}
  if (j && j.ok) await DB.prepare('UPDATE tk_gi SET st=1 WHERE id=?').bind(iid).run();
  return res;
}
async function socState(env, me, now, withFr) {
  const out = { ok: true, party: null, invs: [], fin: [] };
  let p = await socPartyOf(env, me);
  if (p) {
    let mem = await socMembers(env, p.id);
    const stale = mem.filter((x) => x.id !== me && x.seen < now - SOC.staleMs && x.jt < now - SOC.staleMs);   // người đã thoát game quá lâu → bị gỡ khỏi đội
    for (const x of stale) await socLeave(env, x.id);
    if (stale.length) { p = await socPartyOf(env, me); mem = p ? await socMembers(env, p.id) : []; }
    let lq = [], rq = 0;
    if (p) {
      if (p.leader === me) lq = ((await env.DB.prepare('SELECT ' + SOC_NM + ' AS n FROM tk_ptl l JOIN tk_ptm m ON m.user_id=l.frm AND m.pid=l.pid JOIN tk_accounts a ON a.id=l.frm LEFT JOIN tk_rank r ON r.user_id=l.frm WHERE l.pid=? AND l.t>? ORDER BY l.t LIMIT 5').bind(p.id, now - SOC.leadReqMs).all()).results || []).map((x) => x.n);
      else rq = (await env.DB.prepare('SELECT 1 AS x FROM tk_ptl WHERE pid=? AND frm=? AND t>?').bind(p.id, me, now - SOC.leadReqMs).first()) ? 1 : 0;
    }
    const atm = {};   // [v24] tấn công của từng thành viên (máy chủ đọc từ bản lưu) → máy khách nhớ sẵn, mạng lỗi vẫn tính đúng
    if (p && p.mode !== 12 && mem.length <= 4) { try { await ensurePk3(env); for (const x of mem) if (x.id === me || x.seen > now - SOC.onlineMs) { const sx = await pk3Stats(env, x.id, now); atm[x.id] = Math.max(1, Math.round(Number(sx && sx.at) || 1)); } } catch (e) {} }
    if (p) out.party = { lq, rq, pid: p.id, mode: p.mode, leader: (mem.find((x) => x.id === p.leader) || mem[0] || {}).n || '', mine: p.leader === me ? 1 : 0, m: mem.map((x) => ({ n: x.n, lv: x.lv, sm: x.sm, c: x.cls || '', at: atm[x.id] || 0, on: x.seen > now - SOC.onlineMs ? 1 : 0, me: x.id === me ? 1 : 0, ld: x.id === p.leader ? 1 : 0 })) };   // c = phái của thành viên (để tổ đội vẽ khung trước đúng phái)
  }
  const iv = await env.DB.prepare('SELECT i.id AS id,i.pid AS pid,' + SOC_NM + ' AS n,t.mode AS mode FROM tk_pti i JOIN tk_accounts a ON a.id=i.frm LEFT JOIN tk_rank r ON r.user_id=i.frm JOIN tk_pt t ON t.id=i.pid WHERE i.too=? AND i.st=0 AND i.t>? ORDER BY i.id DESC LIMIT 3').bind(me, now - SOC.invMs).all();
  out.invs = (iv.results || []).map((x) => ({ iid: x.id, from: x.n, mode: x.mode }));
  out.ginv = [];   // lời mời vào lãnh địa gửi tới mình
  try { const gi = await env.DB.prepare('SELECT i.id AS id,g.name AS gn,' + SOC_NM + ' AS n FROM tk_gi i JOIN tk_guilds g ON g.id=i.gid JOIN tk_accounts a ON a.id=i.frm LEFT JOIN tk_rank r ON r.user_id=i.frm WHERE i.too=? AND i.st=0 AND i.t>? ORDER BY i.id DESC LIMIT 3').bind(me, now - GINV_MS).all(); out.ginv = (gi.results || []).map((x) => ({ iid: x.id, from: x.n, g: x.gn })); } catch (e) { /* bảng chưa có → bỏ qua */ }
  const fi = await env.DB.prepare('SELECT ' + SOC_NM + ' AS n FROM tk_fr f JOIN tk_accounts a ON a.id=f.a LEFT JOIN tk_rank r ON r.user_id=f.a WHERE f.b=? AND f.st=0 ORDER BY f.t DESC LIMIT 5').bind(me).all();
  out.fin = (fi.results || []).map((x) => x.n);
  if (withFr) {
    const fr = await env.DB.prepare('SELECT ' + SOC_NM + ' AS n,COALESCE(p.lv,0) AS lv,COALESCE(rk.sm,0) AS sm,COALESCE(s.t,0) AS seen FROM tk_fr f JOIN tk_accounts a ON a.id=f.b LEFT JOIN tk_rank r ON r.user_id=f.b LEFT JOIN tk_rank rk ON rk.user_id=f.b LEFT JOIN tk_pos p ON p.user_id=f.b LEFT JOIN tk_seen s ON s.user_id=f.b WHERE f.a=? AND f.st=1 ORDER BY s.t DESC LIMIT ' + SOC.friendMax).bind(me).all();
    out.fr = (fr.results || []).map((x) => ({ n: x.n, lv: x.lv, sm: x.sm, on: x.seen > now - SOC.onlineMs ? 1 : 0 }));
    const gm = await guildOf(env, me);
    if (gm) {
      const g = await env.DB.prepare('SELECT ' + SOC_NM + ' AS n,COALESCE(p.lv,0) AS lv FROM tk_gmem m JOIN tk_accounts a ON a.id=m.user_id LEFT JOIN tk_rank r ON r.user_id=m.user_id LEFT JOIN tk_pos p ON p.user_id=m.user_id WHERE m.guild_id=? AND m.user_id<>? LIMIT 60').bind(gm.id, me).all();
      out.gm = (g.results || []).map((x) => ({ n: x.n, lv: x.lv }));
    } else out.gm = [];
  }
  return out;
}
async function socRoute(path, b, me, env) {
  await ensureSoc(env); await ensurePos(env); await ensureChat(env);
  const DB = env.DB, now = Date.now(), uid = me.id;
  await DB.prepare('INSERT INTO tk_seen(user_id,t) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET t=excluded.t').bind(uid, now).run();
  const bad = (err) => J({ ok: false, err });

  if (path === '/soc/sync') return J(await socState(env, uid, now, !!b.fr));
  if (path === '/soc/near') {   // người chơi thật đang ở gần (cùng bản đồ chính), chưa vào đội nào → tab "Mời gần"
    const ps = await DB.prepare('SELECT map,x,y,seen FROM tk_pos WHERE user_id=?').bind(uid).first();
    if (!ps || ps.seen < now - CHAT_NEAR.seenMs) return J({ ok: true, list: [] });
    const r = await DB.prepare('SELECT ' + SOC_NM + ' AS n,p.lv AS lv,ABS(p.x-?2)+ABS(p.y-?3) AS d FROM tk_pos p JOIN tk_accounts a ON a.id=p.user_id LEFT JOIN tk_rank r ON r.user_id=p.user_id WHERE p.map=?1 AND p.seen>?4 AND p.user_id<>?5 AND ABS(p.x-?2)<=?6 AND ABS(p.y-?3)<=?6 AND NOT EXISTS (SELECT 1 FROM tk_ptm m WHERE m.user_id=p.user_id) ORDER BY d LIMIT 20').bind(ps.map, ps.x, ps.y, now - CHAT_NEAR.seenMs, uid, CHAT_NEAR.range * 2).all();
    return J({ ok: true, list: (r.results || []).map((x) => ({ n: x.n, lv: x.lv })) });
  }

  /* ── hảo hữu ── */
  if (path === '/friend/req') {
    const to = await socUid(env, b.to);
    if (!to || to === uid) return bad('Không tìm thấy người chơi');
    const have = await DB.prepare('SELECT st FROM tk_fr WHERE a=? AND b=?').bind(uid, to).first();
    if (have && have.st === 1) return bad('Đã là bạn bè');
    const rev = await DB.prepare('SELECT st FROM tk_fr WHERE a=? AND b=? AND st=0').bind(to, uid).first();
    if (rev) {   // người kia đã mời mình từ trước → thành bạn luôn
      await DB.prepare('UPDATE tk_fr SET st=1,t=? WHERE a=? AND b=?').bind(now, to, uid).run();
      await DB.prepare('INSERT INTO tk_fr(a,b,st,t) VALUES(?,?,1,?) ON CONFLICT(a,b) DO UPDATE SET st=1,t=excluded.t').bind(uid, to, now).run();
      return J({ ok: true, done: 1 });
    }
    const mine = await DB.prepare('SELECT COUNT(*) AS c FROM tk_fr WHERE a=? AND st=1').bind(uid).first();
    if (mine && mine.c >= SOC.friendMax) return bad('Danh sách bạn bè đã đầy');
    const pend = await DB.prepare('SELECT COUNT(*) AS c FROM tk_fr WHERE a=? AND st=0').bind(uid).first();
    if (pend && pend.c >= SOC.pendMax && !have) return bad('Bạn đã gửi quá nhiều lời mời đang chờ');
    const tgt = await DB.prepare('SELECT COUNT(*) AS c FROM tk_fr WHERE a=? AND st=1').bind(to).first();
    if (tgt && tgt.c >= SOC.friendMax) return bad('Người này đã đầy danh sách bạn bè');
    await DB.prepare('INSERT INTO tk_fr(a,b,st,t) VALUES(?,?,0,?) ON CONFLICT(a,b) DO UPDATE SET t=excluded.t').bind(uid, to, now).run();
    return J({ ok: true, done: 0 });
  }
  if (path === '/friend/accept' || path === '/friend/decline') {
    const fr = await socUid(env, b.from);
    if (!fr) return bad('Không tìm thấy người chơi');
    if (path === '/friend/decline') { await DB.prepare('DELETE FROM tk_fr WHERE a=? AND b=? AND st=0').bind(fr, uid).run(); return J({ ok: true }); }
    const r = await DB.prepare('UPDATE tk_fr SET st=1,t=? WHERE a=? AND b=? AND st=0').bind(now, fr, uid).run();
    if (!(r.meta && r.meta.changes)) return bad('Lời mời đã hết hạn');
    await DB.prepare('INSERT INTO tk_fr(a,b,st,t) VALUES(?,?,1,?) ON CONFLICT(a,b) DO UPDATE SET st=1,t=excluded.t').bind(uid, fr, now).run();
    return J({ ok: true });
  }
  if (path === '/friend/del') {
    const fr = await socUid(env, b.name);
    if (!fr) return bad('Không tìm thấy người chơi');
    await DB.prepare('DELETE FROM tk_fr WHERE (a=? AND b=?) OR (a=? AND b=?)').bind(uid, fr, fr, uid).run();
    return J({ ok: true });
  }

  /* ── tổ đội ── */
  if (path === '/party/create') {
    const mode = Number(b.mode) === 12 ? 12 : 4;
    const have = await socPartyOf(env, uid);
    if (have) return J({ ok: true, pid: have.id });
    const r = await DB.prepare('INSERT INTO tk_pt(leader,mode,t) VALUES(?,?,?)').bind(uid, mode, now).run();
    const pid = r.meta.last_row_id;
    await DB.prepare('INSERT OR REPLACE INTO tk_ptm(user_id,pid,t) VALUES(?,?,?)').bind(uid, pid, now).run();
    return J({ ok: true, pid });
  }
  if (path === '/party/leave') { await socLeave(env, uid); return J({ ok: true }); }
  /* ── [v25] QUÀ TRONG 6 RƯƠNG TÀ HỒN (MẪU · sẽ thay bằng danh sách thật) ──
     w = trọng số ngẫu nhiên · g = vàng · gem = ngọc xanh · số lượng nhân theo số sao boss (1★ x1 · 2★ x2 · 3★ x3). Thêm/sửa quà: chỉ cần sửa mảng này. */
  const TH_CHEST_RW = [
    { id: 'g1', g: 3000, w: 30 }, { id: 'g2', g: 6000, w: 25 }, { id: 'g3', g: 12000, w: 15 },
    { id: 'e1', gem: 3, w: 15 }, { id: 'e2', gem: 6, w: 10 }, { id: 'g4', g: 30000, w: 5 },
  ];
  const thPickRw = (star) => {
    const k = Math.max(1, Math.min(3, star | 0)); let tot = 0; for (const r of TH_CHEST_RW) tot += r.w;
    let x = Math.random() * tot, pick = TH_CHEST_RW[0];
    for (const r of TH_CHEST_RW) { if ((x -= r.w) < 0) { pick = r; break; } }
    const o = { id: pick.id };
    if (pick.g) { o.g = pick.g * k; o.nm = '🪙 ' + o.g.toLocaleString('en-US') + ' vàng'; }
    if (pick.gem) { o.gem = pick.gem * k; o.nm = '💎 ' + o.gem + ' ngọc xanh'; }
    return o;
  };
  if (path === '/party/trac') {   // [v173] Tà Hồn 1★: chỉ tổ đội tối đa 4 người được vào (đội 12 người bị chặn); trả tấn công của từng thành viên (máy chủ tự đọc từ bản lưu, không tin máy khách) để máy khách tính sát thương Tà Hồn = 1/10 tổng
    await ensurePk3(env);
    const p = await socPartyOf(env, uid);
    if (p && p.mode === 12) return J({ ok: false, mode12: 1, err: 'Quân đoàn 12 người không vào được Tà Hồn · chỉ tổ đội tối đa 4 người' });
    const mem = p ? await socMembers(env, p.id) : [{ id: uid, n: '', lv: 0, seen: now }];
    if (mem.length > 4) return J({ ok: false, mode12: 1, err: 'Tà Hồn chỉ cho tổ đội tối đa 4 người vào' });
    const thDead = new Set();
    if (p) { const sh = await DB.prepare('SELECT st FROM tk_ths WHERE pid=?').bind(p.id).first(); if (sh && sh.st === 1) { const dr = await DB.prepare('SELECT user_id FROM tk_thr WHERE pid=? AND a=3').bind(p.id).all(); for (const r of (dr.results || [])) thDead.add(r.user_id); } }
    const out = [];
    let total = 0;
    for (const x of mem) {
      if (x.id !== uid && !thDead.has(x.id) && !(x.seen > now - SOC.onlineMs)) continue;   // đồng đội đã thoát game thì không có mặt trong map
      // [v25] đồng đội đã chết / bị đẩy ra khỏi map VẪN cộng tấn công (dame boss = tổng cả đội, không giảm khi có người chết)
      const st = await pk3Stats(env, x.id, now);
      const at = Math.max(1, Math.round(Number(st && st.at) || 1));
      total += at;
      out.push({ n: x.n, at, me: x.id === uid ? 1 : 0 });
    }
    return J({ ok: true, n: out.length, total, dmg: Math.max(1, Math.round(total / 10)), m: out });
  }
  /* ── [v24] Tà Hồn tổ đội: chấp thuận · chết bị đẩy ra · thưởng cho cả đội ── */
  if (path === '/party/trac/ask' || path === '/party/trac/poll' || path === '/party/trac/ans' || path === '/party/trac/dead' || path === '/party/trac/win' || path === '/party/trac/claim' || path === '/party/trac/chest') {
    const TH_ASK_MS = 30000, TH_FIGHT_MS = 330000, TH_MIN_WIN_MS = 5000;   /* [CHỐNG HACK] TH_MIN_WIN_MS: báo thắng sớm hơn 5 giây sau khi bắt đầu đánh thì bị bỏ qua */   // 30 giây để trả lời · 5 phút đánh (+30 giây dự phòng)
    const p = await socPartyOf(env, uid);
    if (!p) return J({ ok: true, none: 1 });
    if (p.mode === 12) return J({ ok: false, mode12: 1, err: 'Quân đoàn 12 người không vào được Tà Hồn · chỉ tổ đội tối đa 4 người' });
    const mem = await socMembers(env, p.id);
    if (mem.length > 4) return J({ ok: false, mode12: 1, err: 'Tà Hồn chỉ cho tổ đội tối đa 4 người vào' });
    const online = (x) => x.id === uid || x.seen > now - SOC.onlineMs;
    if (path === '/party/trac/ask') {
      if (p.leader !== uid) return bad('Chỉ đội trưởng mới mở được Tà Hồn');
      const s0 = Math.max(1, Math.min(3, Math.floor(Number(b.s) || 1)));
      await DB.prepare('DELETE FROM tk_thr WHERE pid=?').bind(p.id).run();
      await DB.prepare('DELETE FROM tk_thc WHERE pid=?').bind(p.id).run();
      await DB.prepare('INSERT INTO tk_ths(pid,s,k,st,t,t1) VALUES(?,?,?,0,?,0) ON CONFLICT(pid) DO UPDATE SET s=excluded.s,k=excluded.k,st=0,t=excluded.t,t1=0').bind(p.id, s0, String(b.key || '').slice(0, 40), now).run();
      for (const x of mem) if (online(x)) await DB.prepare('INSERT INTO tk_thr(pid,user_id,a) VALUES(?,?,?)').bind(p.id, x.id, x.id === uid ? 1 : 0).run();
      return J({ ok: true });
    }
    let sh = await DB.prepare('SELECT s,k,st,t,t1 FROM tk_ths WHERE pid=?').bind(p.id).first();
    if (!sh) return J({ ok: true, none: 1 });
    const rows = ((await DB.prepare('SELECT user_id,a FROM tk_thr WHERE pid=?').bind(p.id).all()).results || []);
    const mine = rows.find((r) => r.user_id === uid);
    if (path === '/party/trac/ans') {
      if (!mine || sh.st !== 0 || mine.a !== 0) return bad('Không có lời mời Tà Hồn nào đang chờ bạn');
      await DB.prepare('UPDATE tk_thr SET a=? WHERE pid=? AND user_id=?').bind(b.ok ? 1 : 2, p.id, uid).run();
      return J({ ok: true });
    }
    if (path === '/party/trac/dead') {
      if (mine && sh.st === 1 && mine.a === 1) await DB.prepare('UPDATE tk_thr SET a=3 WHERE pid=? AND user_id=?').bind(p.id, uid).run();
      return J({ ok: true });
    }
    if (path === '/party/trac/win') {
      let thOk = false;   // [TÀ HỒN TỔ ĐỘI · THEO DÕI MÁU] người báo thắng phải có sổ sát thương >= RW_TH_NEED × tổng máu (4 phân thân)
      if (mine && sh.st === 1) { await ensureBHit(env); const hh = await DB.prepare("SELECT k,dmg FROM tk_bhit WHERE user_id=? AND map='th'").bind(uid).first(); thOk = !!(hh && hh.k === 'thp' + sh.t1 && svNum(hh.dmg) >= rwThHp(sh.s) * RW_TH_NEED); }
      if (thOk && mine && sh.st === 1 && (mine.a === 1 || mine.a === 3) && now < sh.t1 + TH_FIGHT_MS && now > sh.t1 + TH_MIN_WIN_MS) await DB.prepare('UPDATE tk_ths SET st=2 WHERE pid=? AND st=1').bind(p.id).run();
      return J({ ok: true });
    }
    if (path === '/party/trac/claim') {   // nhận thưởng đúng 1 lần cho mỗi người, kể cả người đã chết / ở ngoài
      if (sh.st !== 2 || !mine || (mine.a !== 1 && mine.a !== 3)) return J({ ok: true, win: 0 });
      const r = await DB.prepare('UPDATE tk_thr SET a=4 WHERE pid=? AND user_id=? AND a IN (1,3)').bind(p.id, uid).run();
      return J({ ok: true, win: (r.meta && r.meta.changes) ? 1 : 0, s: sh.s, k: sh.k });
    }
    if (path === '/party/trac/chest') {   // [v25] mở 1 trong 6 rương: mỗi người 1 lần · quà ngẫu nhiên do máy chủ chọn
      if (sh.st !== 2 || !mine || ![1, 3, 4].includes(mine.a)) return bad('Chưa đến lúc mở rương');
      if (now > sh.t1 + TH_FIGHT_MS + 180000) return bad('Đã hết giờ mở rương');
      const slot = Math.floor(Number(b.slot));
      if (!(slot >= 0 && slot <= 5)) return bad('Rương không hợp lệ');
      const had = await DB.prepare('SELECT slot,rw FROM tk_thc WHERE pid=? AND t1=? AND user_id=?').bind(p.id, sh.t1, uid).first();
      if (had) { let o = {}; try { o = JSON.parse(had.rw); } catch (e) {} return J({ ok: true, again: 1, slot: had.slot, rw: o }); }
      const rw = thPickRw(sh.s);
      const nmMe = String(((mem.find((x) => x.id === uid) || {}).n) || '').slice(0, 24);
      const r = await DB.prepare('INSERT INTO tk_thc(pid,t1,slot,user_id,n,rw) VALUES(?,?,?,?,?,?) ON CONFLICT DO NOTHING').bind(p.id, sh.t1, slot, uid, nmMe, JSON.stringify(rw)).run();
      if (!(r.meta && r.meta.changes)) return J({ ok: false, taken: 1, err: 'Rương này đã có người mở · chọn rương khác' });
      // [v26] ghi quà vào tk_credits (đã nhận sẵn) để chống-hack /save biết vàng/ngọc này là nguồn hợp lệ; máy khách tự cộng vào bản chơi như /reward/boss
      await rwCredit(env, uid, 'gold', rw.g || 0, 'tahon-chest');
      await rwCredit(env, uid, 'gem', rw.gem || 0, 'tahon-chest');
      return J({ ok: true, slot, rw });
    }
    // poll: cập nhật trạng thái phiên rồi trả về cho cả đội
    if (sh.st === 0) {
      if (rows.some((r) => r.a === 2) || now > sh.t + TH_ASK_MS) { sh.st = 3; await DB.prepare('UPDATE tk_ths SET st=3 WHERE pid=? AND st=0').bind(p.id).run(); }
      else if (rows.length && rows.every((r) => r.a === 1)) { sh.st = 1; sh.t1 = now; await DB.prepare('UPDATE tk_ths SET st=1,t1=? WHERE pid=? AND st=0').bind(now, p.id).run(); }
    } else if (sh.st === 1 && now > sh.t1 + TH_FIGHT_MS) { sh.st = 3; await DB.prepare('UPDATE tk_ths SET st=3 WHERE pid=? AND st=1').bind(p.id).run(); }
    const nm = {}; for (const x of mem) nm[x.id] = x.n;
    let chs = [];
    if (sh.st === 2) {   // [v25] rương đã mở: ai mở rương nào, quà gì (cả đội cùng thấy)
      const cr = ((await DB.prepare('SELECT slot,user_id,n,rw FROM tk_thc WHERE pid=? AND t1=?').bind(p.id, sh.t1).all()).results || []);
      chs = cr.map((x) => { let o = {}; try { o = JSON.parse(x.rw); } catch (e) {} return { s: x.slot, n: x.n || nm[x.user_id] || '', me: x.user_id === uid ? 1 : 0, rw: o }; });
    }
    return J({ ok: true, c: chs, s: sh.s, k: sh.k, st: sh.st, t0: sh.t, t1: sh.t1, lead: (mem.find((x) => x.id === p.leader) || {}).n || '', me: mine ? mine.a : -1, ask: (mine && sh.st === 0 && mine.a === 0) ? 1 : 0,
      m: rows.map((r) => ({ n: nm[r.user_id] || '', a: r.a })) });
  }
  if (path === '/party/mode') {
    const p = await socPartyOf(env, uid);
    if (!p || p.leader !== uid) return bad('Chỉ đội trưởng đổi được chế độ');
    const mode = Number(b.mode) === 12 ? 12 : 4;
    const n = (await socMembers(env, p.id)).length;
    if (n > mode) return bad('Đội đang có ' + n + ' người, hãy mời bớt người ra trước');
    await DB.prepare('UPDATE tk_pt SET mode=? WHERE id=?').bind(mode, p.id).run();
    return J({ ok: true });
  }
  if (path === '/party/reqlead' || path === '/party/give' || path === '/party/leadans') {
    const p = await socPartyOf(env, uid);
    if (!p) return bad('Bạn chưa có đội');
    if (path === '/party/reqlead') {   // thành viên xin làm đội trưởng → chờ đội trưởng duyệt
      if (p.leader === uid) return bad('Bạn đang là đội trưởng');
      await DB.prepare('INSERT INTO tk_ptl(pid,frm,t) VALUES(?,?,?) ON CONFLICT(pid,frm) DO UPDATE SET t=excluded.t').bind(p.id, uid, now).run();
      return J({ ok: true });
    }
    if (p.leader !== uid) return bad('Chỉ đội trưởng mới làm được việc này');
    const t = await socUid(env, b.name);
    if (!t || t === uid) return bad('Không hợp lệ');
    if (!(await DB.prepare('SELECT 1 AS x FROM tk_ptm WHERE user_id=? AND pid=?').bind(t, p.id).first())) return bad('Người này không còn trong đội');
    if (path === '/party/leadans' && !b.ok) { await DB.prepare('DELETE FROM tk_ptl WHERE pid=? AND frm=?').bind(p.id, t).run(); return J({ ok: true }); }
    if (path === '/party/leadans' && !(await DB.prepare('SELECT 1 AS x FROM tk_ptl WHERE pid=? AND frm=? AND t>?').bind(p.id, t, now - SOC.leadReqMs).first())) return bad('Lời xin đã hết hạn');
    await DB.prepare('UPDATE tk_pt SET leader=? WHERE id=? AND leader=?').bind(t, p.id, uid).run();   // nhường thẳng, không cần người nhận duyệt
    await DB.prepare('DELETE FROM tk_ptl WHERE pid=?').bind(p.id).run();
    return J({ ok: true });
  }
  if (path === '/party/kick') {
    const p = await socPartyOf(env, uid);
    if (!p || p.leader !== uid) return bad('Chỉ đội trưởng mới mời người ra khỏi đội');
    const t = await socUid(env, b.name);
    if (!t || t === uid) return bad('Không hợp lệ');
    await DB.prepare('DELETE FROM tk_ptm WHERE user_id=? AND pid=?').bind(t, p.id).run();
    return J({ ok: true });
  }
  if (path === '/party/invite') {
    const to = await socUid(env, b.to);
    if (!to || to === uid) return bad('Không tìm thấy người chơi');
    let p = await socPartyOf(env, uid);
    if (!p) {   // chưa có đội thì tự lập đội 4 người
      const r = await DB.prepare('INSERT INTO tk_pt(leader,mode,t) VALUES(?,4,?)').bind(uid, now).run();
      await DB.prepare('INSERT OR REPLACE INTO tk_ptm(user_id,pid,t) VALUES(?,?,?)').bind(uid, r.meta.last_row_id, now).run();
      p = { id: r.meta.last_row_id, leader: uid, mode: 4 };
    }
    const n = (await socMembers(env, p.id)).length;
    if (n >= p.mode) return bad('Đội đã đầy');
    if (await DB.prepare('SELECT 1 AS x FROM tk_ptm WHERE user_id=?').bind(to).first()) return bad('Người này đang ở trong một đội');
    const sn = await DB.prepare('SELECT t FROM tk_seen WHERE user_id=?').bind(to).first();
    if (!sn || sn.t < now - 60000) return bad('Người này không trực tuyến');
    await DB.prepare('UPDATE tk_pti SET st=3 WHERE pid=? AND too=? AND st=0').bind(p.id, to).run();
    await DB.prepare('INSERT INTO tk_pti(pid,frm,too,st,t) VALUES(?,?,?,0,?)').bind(p.id, uid, to, now).run();
    if (Math.random() < 0.05) await DB.prepare('DELETE FROM tk_pti WHERE t<?').bind(now - 6e5).run();
    return J({ ok: true });
  }
  if (path === '/party/accept' || path === '/party/decline') {
    const iid = Math.floor(Number(b.iid)) || 0;
    const iv = await DB.prepare('SELECT * FROM tk_pti WHERE id=? AND too=? AND st=0').bind(iid, uid).first();
    if (!iv) return bad('Lời mời đã hết hạn');
    if (path === '/party/decline') { await DB.prepare('UPDATE tk_pti SET st=2 WHERE id=?').bind(iid).run(); return J({ ok: true }); }
    if (iv.t < now - SOC.invMs - 8000) return bad('Lời mời đã hết hạn');
    const p = await DB.prepare('SELECT id,mode FROM tk_pt WHERE id=?').bind(iv.pid).first();
    if (!p) return bad('Đội đã giải tán');
    if (await DB.prepare('SELECT 1 AS x FROM tk_ptm WHERE user_id=?').bind(uid).first()) return bad('Bạn đang ở trong một đội, hãy thoát đội trước');
    const n = (await socMembers(env, p.id)).length;
    if (n >= p.mode) return bad('Đội đã đầy');
    await DB.prepare('INSERT OR REPLACE INTO tk_ptm(user_id,pid,t) VALUES(?,?,?)').bind(uid, p.id, now).run();
    await DB.prepare('UPDATE tk_pti SET st=1 WHERE id=?').bind(iid).run();
    return J({ ok: true });
  }
  return bad('Không có đường dẫn này');
}

/* ═════ PK 3 VS 3 · GHÉP ĐỘI THẬT + ĐỒNG BỘ TRẬN THỜI GIAN THỰC (máy chủ giữ máu) ═════
   Máy chủ giữ vị trí + máu của từng người trong trận; mỗi máy gửi vị trí + đòn đánh ~0,6 giây/lần và nhận lại cả 6 người.
   Máu do MÁY CHỦ tính (trừ theo đòn đánh có giới hạn, hồi máu có giới hạn) → không thể tự báo máu đầy để thắng. */
let pk3Ready = null;
/* ═════ BẢNG THÔNG SỐ CHIÊU 13 PHÁI — MÁY CHỦ GIỮ. Sửa số Ở ĐÂY. hm = hệ số sức đánh · cd = hồi chiêu (giây) · giay = [cấp 1, cấp 11] ═════ */
const SKILLS = {
  'phai-1': { ten: 'Kiếm', chieu: [
    { ten: 'Đột Thích Băng Phong', cd: 20, hm: { don: 2 }, hieuUng: 'choáng 1s' },
    { ten: 'Kiếm Trận Băng Nguyệt', cd: 20, hm: { nhip: 0.35 }, hieuUng: 'mỗi 0,5s trong 5s; né 10%, giảm 10% sát thương nhận' },
    { ten: 'Nguyệt Ảnh Kiếm', cd: 25, hm: { don: 2 }, hieuUng: 'choáng 0,5s, chậm 2s, bất tử khi lao' },
    { ten: 'Khiên', cd: 40, cm: 10, atk: 1, hp: 0.10, giay: [10, 20] },
    { ten: 'Susano', cd: 80, atk: 1.10, cm: 0, hp: 0, heal: 0.02, take: 0.98, dmg: 1, giay: [20, 40] },
  ] },
  'phai-2': { ten: 'Hắc Diệm', chieu: [
    { ten: 'Liềm Tím', cd: 20, hm: { don: 2.2 }, hieuUng: 'kéo tối đa 3 mục tiêu, giữ chân 1s' },
    { ten: 'Hổ', cd: 20, hm: { don: 2.4 }, hieuUng: '+20% sát thương, trói 1s' },
    { ten: 'Phun Độc', cd: 25, hm: { phun: 1.8, bai: 0.5 }, hieuUng: 'bãi độc mỗi 0,6s; chậm 30% 2s' },
    { ten: 'Khiên', cd: 40, cm: 0, atk: 1.10, hp: 0.10, giay: [10, 20] },
    { ten: 'Susano', cd: 80, atk: 1.10, cm: 0, hp: 0, heal: 0.02, take: 0.98, dmg: 1, giay: [20, 40] },
  ] },
  'phai-3': { ten: 'Phi tiêu', chieu: [
    { ten: 'Liên Phi', cd: 20, hm: { don: 2.4 }, hieuUng: '' },
    { ten: 'Ưng Nộ', cd: 20, hm: {  }, hieuUng: '+20% tốc đánh, +10% tốc chạy' },
    { ten: 'Địa Tiêu', cd: 25, hm: { don: 2.2 }, hieuUng: 'trói 1s' },
    { ten: 'Khiên', cd: 40, cm: 10, atk: 1, hp: 0.10, giay: [10, 20] },
    { ten: 'Susano', cd: 80, atk: 1.10, cm: 0, hp: 0, heal: 0, take: 1, dmg: 1.02, giay: [20, 40] },
  ] },
  'phai-4': { ten: 'Thương', chieu: [
    { ten: 'Thiên Thương', cd: 20, hm: { don: 2 }, hieuUng: 'choáng 1s' },
    { ten: 'Thương Trận', cd: 20, hm: { don: 2.2 }, hieuUng: 'chậm 30% 3s' },
    { ten: 'Lướt', cd: 25, hm: { don: 2 }, hieuUng: 'trói 1s' },
    { ten: 'Khiên', cd: 40, cm: 0, atk: 1.10, hp: 0.10, giay: [10, 20] },
    { ten: 'Susano', cd: 80, atk: 1.10, cm: 0, hp: 0, heal: 0.02, take: 0.98, dmg: 1, giay: [20, 40] },
  ] },
  'phai-5': { ten: 'Chữa lành', chieu: [
    { ten: 'Kiếm Khí', cd: 20, hm: { tia: 2.2/6 }, hieuUng: '6 tia' },
    { ten: 'Chữa lành', cd: 20, hm: {  }, hieuUng: 'hồi máu 220% sức đánh' },
    { ten: 'Cánh Hồng', cd: 25, hm: {  }, hieuUng: '+30% tốc chạy, xoá khống chế, giáp ảo 5% HP' },
    { ten: 'Khiên', cd: 40, cm: 0, atk: 1.05, hp: 0.15, giay: [10, 20] },
    { ten: 'Susano', cd: 80, atk: 1.10, cm: 0, hp: 0, heal: 0.02, take: 0.98, dmg: 1, giay: [20, 40] },
  ] },
  'phai-6': { ten: 'Thánh quang', chieu: [
    { ten: 'Phượng Hoàng', cd: 20, hm: { no: 1.4, nhip: 0.4 }, hieuUng: '2 nhịp phụ, giữ chân 1s' },
    { ten: 'Mưa Thương', cd: 20, hm: { tia: 0.35, no: 0.9 }, hieuUng: '6 tia, choáng 1s' },
    { ten: 'Quang Bộ', cd: 25, hm: {  }, hieuUng: '+20% tốc chạy, giáp ảo 5% HP' },
    { ten: 'Khiên', cd: 40, cm: 10, atk: 1, hp: 0.10, giay: [10, 20] },
    { ten: 'Susano', cd: 80, atk: 1.10, cm: 0, hp: 0, heal: 0.02, take: 0.98, dmg: 1, giay: [20, 40] },
  ] },
  'phai-7': { ten: 'Chuỳ lửa', chieu: [
    { ten: 'Chùy Bùng Cháy', cd: 20, hm: { vung: 1.7 }, hieuUng: '3 cú vung, chậm 30%' },
    { ten: 'Địa Chấn', cd: 20, hm: { don: 2.2 }, hieuUng: 'choáng 1s' },
    { ten: 'Gai Đất', cd: 25, hm: { don: 2.3 }, hieuUng: 'chậm 30% 3s' },
    { ten: 'Khiên', cd: 40, cm: 10, atk: 1, hp: 0.10, giay: [10, 20] },
    { ten: 'Susano', cd: 80, atk: 1.05, cm: 0, hp: 0.05, heal: 0.02, take: 0.98, dmg: 1, giay: [20, 40] },
  ] },
  'phai-8': { ten: 'Cung lửa', chieu: [
    { ten: 'Hỏa Tinh', cd: 20, hm: { ten: 0.6, dom: 0.45 }, hieuUng: 'tối đa 4 đốm' },
    { ten: 'Mưa Lửa', cd: 20, hm: { ten: 0.275 }, hieuUng: '8 mũi, chậm 30% 3s' },
    { ten: 'Hỏa Tiễn', cd: 25, hm: { don: 2.2 }, hieuUng: 'xuyên thấu, giữ chân 1s' },
    { ten: 'Khiên', cd: 40, cm: 10, atk: 1, hp: 0.10, giay: [10, 20] },
    { ten: 'Susano', cd: 80, atk: 1.12, cm: 0, hp: 0, heal: 0.02, take: 1, dmg: 1, giay: [20, 40] },
  ] },
  'phai-9': { ten: 'Đại đao', chieu: [
    { ten: 'Lướt Chém', cd: 20, hm: { don: 2.2 }, hieuUng: 'chậm 30%' },
    { ten: 'Gồng Khí', cd: 20, hm: {  }, hieuUng: '+20% sát thương, tăng tốc, hút máu' },
    { ten: 'Phá Địa Đao', cd: 25, hm: { don: 2.4 }, hieuUng: 'choáng 1s' },
    { ten: 'Khiên', cd: 40, cm: 0, atk: 1.10, hp: 0.10, giay: [10, 20] },
    { ten: 'Susano', cd: 80, atk: 1.10, cm: 0, hp: 0, heal: 0.02, take: 0.98, dmg: 1, giay: [20, 40] },
  ] },
  'phai-10': { ten: 'Đầu lâu', chieu: [
    { ten: 'Đầu Lâu Lửa Tím', cd: 20, hm: { don: 2.2 }, hieuUng: 'choáng 1s' },
    { ten: 'Cổng Địa Ngục', cd: 20, hm: { dau: 1.9, phu: 0.5 }, hieuUng: 'chậm 30%' },
    { ten: 'Ma Vực Bùng Nổ', cd: 25, hm: { don: 2.4 }, hieuUng: 'giảm 50% hồi máu địch' },
    { ten: 'Khiên', cd: 40, cm: 10, atk: 1, hp: 0.10, giay: [10, 20] },
    { ten: 'Susano', cd: 80, atk: 1.10, cm: 0, hp: 0, heal: 0.02, take: 0.98, dmg: 1, giay: [20, 40] },
  ] },
  'phai-11': { ten: 'Móng vuốt', chieu: [
    { ten: 'Ảnh Độn Trảm', cd: 20, hm: { don: 2.3 }, hieuUng: '' },
    { ten: 'Hoán Ảnh', cd: 20, hm: { chinh: 2.4, lan: 1.2 }, hieuUng: '+50% chí mạng, lan 3 mục tiêu' },
    { ten: 'Ẩn Sát', cd: 25, hm: { chinh: 2.4, lan: 1.44 }, hieuUng: 'tàng hình 3s, +50% chí mạng' },
    { ten: 'Khiên', cd: 40, cm: 10, atk: 1, hp: 0.10, giay: [10, 20] },
    { ten: 'Susano', cd: 80, atk: 1, cm: 10, hp: 0, heal: 0.02, take: 1.02, dmg: 1, giay: [20, 40] },
  ] },
  'phai-12': { ten: 'Găng lửa', chieu: [
    { ten: 'Phân Thân Quyền', cd: 20, hm: { nam: 0.8 }, hieuUng: '3 nắm đấm' },
    { ten: 'Xích Long Câu', cd: 20, hm: { don: 2.4 }, hieuUng: 'chỉ mục tiêu bị câu' },
    { ten: 'Long Phá Địa', cd: 25, hm: { don: 2.2 }, hieuUng: '8 rồng' },
    { ten: 'Khiên', cd: 40, cm: 10, atk: 1, hp: 0.10, giay: [10, 20] },
    { ten: 'Susano', cd: 80, atk: 1.10, cm: 0, hp: 0, heal: 0.02, take: 0.98, dmg: 1, giay: [20, 40] },
  ] },
  'phai-13': { ten: 'Búa sấm', chieu: [
    { ten: 'Lôi Thiểm', cd: 20, hm: { don: 2.2 }, hieuUng: 'trói 1s, tê liệt 2s' },
    { ten: 'Thiên Lôi', cd: 20, hm: { tia: 2.4 }, hieuUng: '3 đợt, tối đa 4 mục tiêu' },
    { ten: 'Búa Sấm', cd: 25, hm: { don: 2.2 }, hieuUng: '3 mục tiêu, choáng 1s' },
    { ten: 'Khiên', cd: 40, cm: 0, atk: 1.10, hp: 0.10, giay: [10, 20] },
    { ten: 'Susano', cd: 80, atk: 1.02, cm: 0, hp: 0.1, heal: 0.02, take: 1, dmg: 1, giay: [20, 40] },
  ] },
};
/* chiêu của đúng phái (cls = 'phai-N') · i: 0..4 */
const chieuOf = (cls, i) => (SKILLS[cls] || SKILLS['phai-1']).chieu[i];
/* cấp chiêu 4, 5 lấy từ bản lưu → thời gian duy trì (ms) */
async function pk3BuffMs(env, uid, cls, i) {
  let lv = 1;
  try { const sv = await env.DB.prepare('SELECT data FROM tk_saves WHERE user_id=?').bind(uid).first(); const t = sv && await unpackSave(sv.data); const s = t && JSON.parse(JSON.parse(t)['chibi-rpg'] || 'null'); lv = Math.max(1, Math.min(11, Math.floor(Number(s && s['skLv' + (i + 1)])) || 1)); } catch (e) { /* không đọc được → cấp 1 */ }
  const g = chieuOf(cls, i).giay;
  return (g[0] + (g[1] - g[0]) * (lv - 1) / 10) * 1000;
}
async function pk3Cls(env, uid) { const r = await env.DB.prepare('SELECT cls FROM tk_rank WHERE user_id=?').bind(uid).first(); return (r && r.cls) || 'phai-1'; }

const PK3 = { qMs: 45000, repMs: 12000, maxMs: 420000, hp0: 200, fightMs: 300000, grace: 25000, staleMs: 20000,
  /* CHỈ SỐ THẬT: máy khách chỉ báo "hệ số đòn" (hm: 1 = đòn đánh thường), máy chủ tự tính sát thương = SỨC ĐÁNH(trong bản lưu) × hm × ngẫu nhiên ±10% × chí mạng × giáp × né.
     hmHit = tối đa hệ số cho 1 mục tiêu / 1 nhịp · hmSync = tối đa mọi mục tiêu / 1 nhịp · hmSec = tối đa / 1 giây · healOncePct, healMaxPct = % máu tối đa hồi / nhịp, / cả trận */
  healBudget: 5, hmHit: 8, hmSync: 18, hmSec: 1e9, healOncePct: 20, healMaxPct: 50, appleGap: 9000, appleMax: 6, critMul: 2, dmgJit: 0.1,
  stunMax: 30, slowMax: 30, immuneMs: 2000, pullCd: 1500,
  /* PHÁI 5 · LƯỚT giải khống chế (tên cờ p4* giữ nguyên vì trùng cờ game gửi lên và cột p4t trong D1; p4 = Phái 5): p4Cd = giãn cách tối thiểu giữa 2 lần (ms, đặt ≤ thời gian hồi chiêu thật của skill), p4Imm = miễn nhiễm choáng/chậm/kéo (ms) */
  p4Cd: 8000, p4Imm: 3000, p4Cls: 'phai-5',
  /* KHIÊN + SUSANO: số riêng của từng phái nằm trong bảng SKILLS. bufShGap / bufSuGap = giãn cách tối thiểu giữa 2 lần bấm (ms) */
  bufShGap: 26000, bufSuGap: 52000, bufHealStep: 5,
  /* [v28] KỸ NĂNG 2 + KỸ NĂNG 3 TRONG PK NGƯỜI THẬT (máy khách chỉ báo bf=2; Tăng tốc dùng cờ p4 sẵn có). Nội tại "Kỹ năng 2/3" nhân tương đối.
     · GỒNG KHÍ (gogCls): gogDur ms · +20% sát thương (gogAtk) · hút gogLs (10%) sát thương gây ra thành máu · miễn khống chế suốt thời gian gồng
     · CHỮA LÀNH (healCls): hồi 220% Sức đánh (healAtk) cho bản thân + đồng đội còn sống trong bán kính allyR (toạ độ chuẩn hoá 0..1), mỗi người tối đa healCapPct % máu tối đa
     · GIÁP ẢO (Tăng tốc, p4Cls): armPct % máu tối đa cộng tạm thời cho bản thân + đồng đội trong allyR, armDur ms
     s2Gap = giãn cách tối thiểu giữa 2 lần bấm kỹ năng 2 (ms, ≤ hồi chiêu 20 giây trừ nội tại giảm tối đa 30%) */
  gogCls: 'phai-9', gogDur: 8000, gogAtk: 1.20, gogLs: 0.10,
  healCls: 'phai-5', healAtk: 2.2, healCapPct: 25, allyR: 0.30, s2Gap: 14000,
  armPct: 0.05, armDur: 3000 };
/* [v27] NỘI TẠI phía máy chủ: 9 dòng như trong game, mỗi bản lưu chỉ được 1 dòng khác 0; ép trần từng dòng (khớp LINES trong game) */
const PK3_NTMAX = [50, 50, 50, 50, 50, 50, 30, 30, 150];
function pk3NtSan(v) {
  const out = [0, 0, 0, 0, 0, 0, 0, 0, 0];
  if (!Array.isArray(v)) return out;
  for (let i = 0; i < 9; i++) {
    const x = Number(v[i]);
    if (Number.isFinite(x) && x > 0) { out[i] = Math.min(PK3_NTMAX[i], Math.round(x)); break; }
  }
  return out;
}
const pk3NtParse = (t) => pk3NtSan(String(t || '').split(',').map(Number));
/* hệ số hiệu quả kỹ năng i (0..4) = 1 + dòng nội tại / 100 */
function pk3Fx(nt, i) { return 1 + ((nt && nt[1 + i]) || 0) / 100; }
/* nhân TƯƠNG ĐỐI phần hiệu ứng: f=1,10 với hệ số 1,2 → 1,12 · f=0,98 → 0,976 */
function pk3Bf(m, f) { return 1 + (f - 1) * m; }
const pk3ShOn = (r, now) => (r.sht || 0) > now;
const pk3SuOn = (r, now) => (r.sut || 0) > now;
/* hệ số sát thương: attacker (tấn công Susano, bạo kích khiên) và target (giảm sát thương Susano) */
function pk3DmgMods(att, tg, now) {
  const su = pk3SuOn(att, now) ? chieuOf(att.cls, 4) : null, sh = pk3ShOn(att, now) ? chieuOf(att.cls, 3) : null;
  const tsu = pk3SuOn(tg, now) ? chieuOf(tg.cls, 4) : null;
  return {
    atk: (su ? pk3Bf(att.sm5 || 1, su.atk) : 1) * (sh ? pk3Bf(att.shm || 1, sh.atk) : 1),   // tấn công: Susano × Khiên
    dmg: ((att.gt || 0) > now ? pk3Bf(att.gm || 1, PK3.gogAtk) : 1) * (su ? pk3Bf(att.sm5 || 1, su.dmg) : 1),   // sát thương
    crit: (sh ? sh.cm * (att.shm || 1) : 0) + (su ? su.cm * (att.sm5 || 1) : 0),
    take: tsu ? 1 - (1 - tsu.take) * (tg.sm5 || 1) : 1,
  };
}

/* hồi máu Susano theo giây trôi qua (không quá bufHealStep giây / nhịp, không vượt quá lúc hết Susano) */
function pk3HealTick(r, now) {
  if (!(r.sut > 0) || !(r.sul > 0) || r.sul >= r.sut) return null;
  const t1 = Math.min(now, r.sut), dt = Math.max(0, Math.min((t1 - r.sul) / 1000, PK3.bufHealStep));
  return { add: r.mx * chieuOf(r.cls, 4).heal * (r.sm5 || 1) * dt, sul: t1 };
}

/* ═ MỨC TRẦN CHỈ SỐ (chống sửa bản lưu để thắng PK) — CHỈNH THEO CÂN BẰNG GAME CỦA BẠN ═
   · tối đa tuyệt đối (khớp giới hạn trong game: HP 1.000.000 · Sức đánh 10.000 · Chí mạng/Né ≤ 50 khi cộng điểm)
   · lần ĐẦU máy chủ thấy người chơi: trần theo cấp = base + cấp × hệ số
   · các lần sau: chỉ cho tăng tối đa = max(burst, ratio × giá trị cũ) + giây trôi qua × perSec */
const PKS = {
  def: { hp: 200, atk: 10 },
  /* Trần TUYỆT ĐỐI = mức tối đa game có thể tạo ra, tính từ công thức trang bị: Vũ khí bậc 15 = 3×2^14 = 49.152 sức đánh (+phẩm chất, +10 nâng cấp ×2,59) ≈ 160.000, cộng điểm tự cộng tối đa 10.000
     · Quần bậc 15 = 819.200 HP → khoảng 2,7 triệu + điểm cộng 1 triệu · Áo/Hộ phù bậc 15 ≈ 5.000 giáp / phá giáp (+ điểm cộng: giáp 50, phá giáp 10.000). Đã nhân dư để chứa sao/thú cưỡi/bang/thú cưng */
  abs: { hp: 10000000, atk: 500000, crit: 100, armor: 20000, eva: 100, critRes: 100, armorBreak: 30000, precision: 100, block: 100, blockBreak: 100 },
  first: { hp0: 2000, hpLv: 400, atk0: 100, atkLv: 40, crit: 30, armor: 900, eva: 30, critRes: 30, armorBreak: 1000, precision: 30, block: 30, blockBreak: 30 },   // armor trên 900 không có thêm tác dụng (giảm tối đa 90%)
  /* tăng tối đa trong 1 NGÀY (tính theo giây trôi qua, không thể "gọi liên tục để tăng dần"): + max(burst, ratio × giá trị cũ). ratio 1.5 = tối đa ×2,5 / ngày, vì lên bậc vũ khí là sức đánh gấp đôi */
  grow: { ratio: 1.5, windowSec: 86400, hp: { burst: 2000 }, atk: { burst: 50 }, crit: { burst: 3 }, armor: { burst: 50 }, eva: { burst: 3 }, critRes: { burst: 3 }, armorBreak: { burst: 100 }, precision: { burst: 3 }, block: { burst: 3 }, blockBreak: { burst: 3 } },
  /* cấp tối đa theo TUỔI TÀI KHOẢN (máy chủ biết ngày tạo, người chơi không sửa được): cấp ≤ base + số ngày × perDay */
  lv: { base: 30, perDay: 30 },
  /* vượt trần gấp "mult" lần = gần như chắc chắn sửa dữ liệu → tính 1 lần cảnh cáo (tối đa 1 lần / 10 phút); đủ "ban" lần trong 1 ngày → khóa PK "hours" giờ */
  strike: { mult: 3, ban: 3, hours: 24, gapMs: 600000 },
  recheckMs: 30000,
};
function ensurePk3(env) {
  if (!pk3Ready) pk3Ready = (async () => {
    const q = (s) => env.DB.prepare(s).run();
    await q('CREATE TABLE IF NOT EXISTS tk_pk3q(leader INTEGER PRIMARY KEY,k TEXT NOT NULL,ids TEXT NOT NULL,names TEXT NOT NULL,tn TEXT NOT NULL,t INTEGER NOT NULL)');
    await q('CREATE INDEX IF NOT EXISTS tk_pk3q_k ON tk_pk3q(k,t)');
    await q('CREATE TABLE IF NOT EXISTS tk_pk3m(id INTEGER PRIMARY KEY AUTOINCREMENT,k TEXT NOT NULL,a_ids TEXT NOT NULL,b_ids TEXT NOT NULL,a_names TEXT NOT NULL,b_names TEXT NOT NULL,a_tn TEXT NOT NULL,b_tn TEXT NOT NULL,t0 INTEGER NOT NULL,win INTEGER NOT NULL DEFAULT -1,ts INTEGER NOT NULL DEFAULT 0)');
    try { await q('ALTER TABLE tk_pk3m ADD COLUMN ts INTEGER NOT NULL DEFAULT 0'); } catch (e) { /* bảng đã có cột ts */ }
    await q('CREATE INDEX IF NOT EXISTS tk_pk3m_k ON tk_pk3m(k)');
    await q('CREATE TABLE IF NOT EXISTS tk_pk3r(mid INTEGER NOT NULL,user_id INTEGER NOT NULL,hp INTEGER NOT NULL,t INTEGER NOT NULL,PRIMARY KEY(mid,user_id))');
    await q('CREATE TABLE IF NOT EXISTS tk_pk3s(mid INTEGER NOT NULL,user_id INTEGER NOT NULL,side INTEGER NOT NULL,x REAL NOT NULL DEFAULT -1,y REAL NOT NULL DEFAULT -1,hp REAL NOT NULL,f INTEGER NOT NULL DEFAULT 0,a INTEGER NOT NULL DEFAULT 0,mv INTEGER NOT NULL DEFAULT 0,t INTEGER NOT NULL,dw REAL NOT NULL DEFAULT 0,dwt INTEGER NOT NULL DEFAULT 0,hl REAL NOT NULL DEFAULT 0,su INTEGER NOT NULL DEFAULT 0,sw INTEGER NOT NULL DEFAULT 0,px REAL NOT NULL DEFAULT 0,py REAL NOT NULL DEFAULT 0,pn INTEGER NOT NULL DEFAULT 0,pt INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(mid,user_id))');
    try { await q('ALTER TABLE tk_pk3s ADD COLUMN kf REAL NOT NULL DEFAULT 1'); } catch (e) { /* [THÊM] thanh Ki trận PK (0..1), đã có cột */ }
    for (const c of ['km REAL NOT NULL DEFAULT 0', 'kr REAL NOT NULL DEFAULT 0', 'kt INTEGER NOT NULL DEFAULT 0', 'kat INTEGER NOT NULL DEFAULT 0', 'ac INTEGER NOT NULL DEFAULT 0']) { try { await q('ALTER TABLE tk_pk3s ADD COLUMN ' + c); } catch (e) { /* [THÊM] Ki tối đa / hồi mỗi 30s (từ bản lưu) / mốc hồi / mốc táo */ } }
    for (const c of ['su INTEGER', 'sw INTEGER', 'px REAL', 'py REAL', 'pn INTEGER', 'pt INTEGER', 'im INTEGER', 'p4t INTEGER', 'td REAL']) { try { await q('ALTER TABLE tk_pk3s ADD COLUMN ' + c + ' NOT NULL DEFAULT 0'); } catch (e) { /* đã có cột */ } }
    // chỉ số thật: mx=máu tối đa · at=sức đánh · cr=chí mạng% · ar=giáp · ev=né% · cs=kháng bạo% · ab=phá giáp · dg/ck=số lần né / bị chí mạng (để máy khách hiện chữ)
    for (const c of ['mx REAL NOT NULL DEFAULT 200', 'at REAL NOT NULL DEFAULT 10', 'cr REAL', 'ar REAL', 'ev REAL', 'cs REAL', 'ab REAL', 'dg INTEGER', 'ck INTEGER', 'pr REAL', 'bk REAL', 'bb REAL']) { try { await q('ALTER TABLE tk_pk3s ADD COLUMN ' + c + (c.startsWith('mx') || c.startsWith('at') ? '' : ' NOT NULL DEFAULT 0')); } catch (e) { /* đã có cột */ } }
    await q('CREATE TABLE IF NOT EXISTS tk_pk3p(user_id INTEGER PRIMARY KEY,mx REAL NOT NULL,at REAL NOT NULL,cr REAL NOT NULL,ar REAL NOT NULL,ev REAL NOT NULL,cs REAL NOT NULL,ab REAL NOT NULL,pr REAL NOT NULL DEFAULT 0,bk REAL NOT NULL DEFAULT 0,bb REAL NOT NULL DEFAULT 0,t INTEGER NOT NULL)');
    for (const c of ['pr', 'bk', 'bb']) { try { await q('ALTER TABLE tk_pk3p ADD COLUMN ' + c + ' REAL NOT NULL DEFAULT 0'); } catch (e) { /* đã có cột */ } }
    for (const c of ['sk INTEGER NOT NULL DEFAULT 0', "skd TEXT NOT NULL DEFAULT ''", 'skt INTEGER NOT NULL DEFAULT 0', 'ban INTEGER NOT NULL DEFAULT 0', "nt TEXT NOT NULL DEFAULT ''"]) { try { await q('ALTER TABLE tk_pk3p ADD COLUMN ' + c); } catch (e) { /* đã có cột */ } }
    // [v27] khiên / Susano: shx=máu cộng thêm đang có · sht=hết khiên · shc=lần bấm khiên cuối · shm=hệ số nội tại khiên · sut=hết Susano · sul=mốc hồi máu cuối · suc=lần bấm Susano cuối · sm5=hệ số nội tại Susano
    for (const c of ['shx REAL', 'sht INTEGER', 'shc INTEGER', 'shm REAL', 'sut INTEGER', 'sul INTEGER', 'suc INTEGER', 'sm5 REAL', 'gt INTEGER', 'gm REAL', 'gcc INTEGER', 'arx REAL', 'art INTEGER', 'swm REAL']) { try { await q('ALTER TABLE tk_pk3s ADD COLUMN ' + c + ' NOT NULL DEFAULT 0'); } catch (e) { /* đã có cột */ } }
  })().catch((e) => { pk3Ready = null; throw e; });
  return pk3Ready;
}
/* Đọc chỉ số thật của người chơi từ BẢN LƯU TRÊN SERVER (không tin số máy khách gửi trong trận), rồi ép trần (xem PKS):
   · lần đầu: trần theo cấp, cấp lại bị giới hạn theo tuổi tài khoản · các lần sau: chỉ tăng theo thời gian · sửa dữ liệu quá lố → cảnh cáo, đủ số lần → khóa PK tạm thời */
const PK3K = ['mx', 'at', 'cr', 'ar', 'ev', 'cs', 'ab', 'pr', 'bk', 'bb'];
async function pk3Stats(env, uid, now) {
  const D = PKS.def, out = { mx: D.hp, at: D.atk, cr: 0, ar: 0, ev: 0, cs: 0, ab: 0, pr: 0, bk: 0, bb: 0, banned: 0, nt: [0, 0, 0, 0, 0, 0, 0, 0, 0] };
  try {
    const DB = env.DB;
    const baseRow = await DB.prepare('SELECT mx,at,cr,ar,ev,cs,ab,pr,bk,bb,t,sk,skd,skt,ban,nt FROM tk_pk3p WHERE user_id=?').bind(uid).first();
    const base = baseRow && baseRow.t > 0 ? baseRow : null;   // hàng do quản trị khóa tay (t=0) chưa có mốc chỉ số
    if (base) PK3K.forEach((k) => { out[k] = base[k]; });
    if (baseRow && baseRow.ban > now) out.banned = baseRow.ban;
    if (baseRow) out.nt = pk3NtParse(baseRow.nt);
    if (base && now - base.t < PKS.recheckMs) return out;      // vừa kiểm tra xong → dùng lại, không đọc lại bản lưu
    const sv = await DB.prepare('SELECT data FROM tk_saves WHERE user_id=?').bind(uid).first();
    const t = sv && await unpackSave(sv.data);
    const s = t && JSON.parse(JSON.parse(t)['chibi-rpg'] || 'null');
    if (!s || typeof s !== 'object') {
      // [NHÂN VẬT MÁY] không có bản lưu → lấy chỉ số từ tk_bot
      const bt = await DB.prepare("SELECT t.atk FROM tk_bot t JOIN tk_accounts a ON a.username=t.name WHERE a.id=? AND a.hash='!'").bind(uid).first().catch(() => null);
      if (bt) { out.at = Math.max(1, Number(bt.atk) || 10); out.mx = Math.max(D.hp, out.at * 15); }
      return out;
    }
    const num = (v, lo, hi) => { v = Number(v); return Number.isFinite(v) ? Math.max(lo, Math.min(hi, v)) : lo; };
    const A = PKS.abs;
    const acc = await DB.prepare('SELECT created FROM tk_accounts WHERE id=?').bind(uid).first();
    let cr0 = Number(acc && acc.created) || now; if (cr0 < 1e11) cr0 *= 1000;
    const lvCap = PKS.lv.base + Math.max(0, (now - cr0) / 864e5) * PKS.lv.perDay;
    const lv = Math.min(num(s.lv, 1, 999), lvCap);
    const raw = { mx: num(s.hp || D.hp, 1, A.hp), at: num(s.atk || D.atk, 1, A.atk), cr: num(s.crit, 0, A.crit), ar: num(s.armor, 0, A.armor), ev: num(s.evasion, 0, A.eva), cs: num(s.critRes, 0, A.critRes), ab: num(s.armorBreak, 0, A.armorBreak), pr: num(s.precision, 0, A.precision), bk: num(s.block, 0, A.block), bb: num(s.blockBreak, 0, A.blockBreak) };
    const F = PKS.first, G = PKS.grow;
    const firstCap = { mx: F.hp0 + lv * F.hpLv, at: F.atk0 + lv * F.atkLv, cr: F.crit, ar: F.armor, ev: F.eva, cs: F.critRes, ab: F.armorBreak, pr: F.precision, bk: F.block, bb: F.blockBreak };
    const gk = { mx: 'hp', at: 'atk', cr: 'crit', ar: 'armor', ev: 'eva', cs: 'critRes', ab: 'armorBreak', pr: 'precision', bk: 'block', bb: 'blockBreak' };
    const frac = base ? Math.min(1, Math.max(0, (now - base.t) / 1000) / G.windowSec) : 0;
    let worst = null;
    for (const k of PK3K) {
      const cap = base ? base[k] + Math.max(G[gk[k]].burst, base[k] * G.ratio) * frac : firstCap[k];
      if (raw[k] > cap * PKS.strike.mult + 1) { if (!worst || raw[k] / (cap + 1) > worst.r) worst = { k, r: raw[k] / (cap + 1), raw: raw[k], cap }; }
      out[k] = Math.max(k === 'mx' || k === 'at' ? 1 : 0, Math.min(raw[k], cap));
    }
    // cảnh cáo / khóa
    const day = new Date(now + 7 * 3600000).toISOString().slice(0, 10), ST = PKS.strike;
    let sk = baseRow && baseRow.skd === day ? baseRow.sk : 0, skt = baseRow ? baseRow.skt : 0, ban = baseRow ? baseRow.ban : 0;
    if (worst && now - skt > ST.gapMs) {
      sk++; skt = now;
      try { await ensureFlags(env); await DB.prepare('INSERT INTO tk_flags(user_id,kind,before,after,allowed,created) VALUES(?,?,?,?,?,?)').bind(uid, 'pk3:' + worst.k, base ? Math.round(base[worst.k]) : 0, Math.round(worst.raw), Math.round(worst.cap), now).run(); } catch (e) {}
      if (sk >= ST.ban) { ban = now + ST.hours * 3600000; sk = 0; }
    }
    out.banned = ban > now ? ban : 0;
    out.nt = pk3NtSan(s.nt && s.nt.v);   // [v27] nội tại từ bản lưu, ép trần + chỉ 1 dòng
    /* [THÊM · NỘI TẠI GỐC Ô SKILL TRÁI] tay dài +% tấn công / tay ngắn +% giáp: 1% + 1% mỗi 5 tỷ sức mạnh (s.sm), tối đa 5% — giống hệt máy khách (__cbA/__cbR), để trận PK do máy chủ tính cũng có. Chỉ thêm đúng chỗ này, không đụng code khác. */
    try { const ph = /^phai-(\d+)$/.exec(String(s.cls || '')), pn = ph ? +ph[1] : 0, pp = Math.min(5, 1 + Math.floor(num(s.sm, 0, 1e15) / 5e9));
      if ([3, 5, 6, 8, 10].includes(pn)) out.at = out.at * (1 + pp / 100); else if ([1, 2, 4, 7, 9, 11, 12, 13].includes(pn)) out.ar = out.ar * (1 + pp / 100); } catch (e) {}
    await DB.prepare('INSERT INTO tk_pk3p(user_id,mx,at,cr,ar,ev,cs,ab,pr,bk,bb,t,sk,skd,skt,ban,nt) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET mx=excluded.mx,at=excluded.at,cr=excluded.cr,ar=excluded.ar,ev=excluded.ev,cs=excluded.cs,ab=excluded.ab,pr=excluded.pr,bk=excluded.bk,bb=excluded.bb,t=excluded.t,sk=excluded.sk,skd=excluded.skd,skt=excluded.skt,ban=excluded.ban,nt=excluded.nt').bind(uid, out.mx, out.at, out.cr, out.ar, out.ev, out.cs, out.ab, out.pr, out.bk, out.bb, now, sk, day, skt, ban, out.nt.join(',')).run();
  } catch (e) { /* lỗi đọc → dùng chỉ số đang có, không làm hỏng trận */ }
  return out;
}
function pk3Day(now) { return new Date(now + 7 * 3600000).toISOString().slice(0, 10); }
const pk3Ids = (s) => String(s || '').split(',').map(Number).filter(Boolean);
async function pk3MyMatch(env, uid, k) {
  const like = '%,' + uid + ',%';
  return env.DB.prepare("SELECT * FROM tk_pk3m WHERE k=? AND (','||a_ids||',' LIKE ? OR ','||b_ids||',' LIKE ?) ORDER BY id DESC LIMIT 1").bind(k, like, like).first();
}
function pk3View(m, uid) {
  const A = pk3Ids(m.a_ids), side = A.includes(uid) ? 0 : 1;
  const ids = side ? pk3Ids(m.b_ids) : A;
  const mine = side ? m.b_names : m.a_names, en = side ? m.a_names : m.b_names;
  return { ok: true, st: 'match', mid: m.id, side, mi: ids.indexOf(uid), my: mine.split('|'), en: en.split('|'), et: side ? m.a_tn : m.b_tn };
}
async function pk3Decide(env, m, now) {      // chốt kết quả: hết máu một đội, hoặc hết giờ (so tổng máu); chỉ ghi 1 lần
  if (m.win >= 0) return m.win;
  const A = pk3Ids(m.a_ids), B = pk3Ids(m.b_ids);
  const st = (await env.DB.prepare('SELECT user_id,hp,mx FROM tk_pk3s WHERE mid=?').bind(m.id).all()).results || [];
  let sa = 0, sb = 0, la = 0, lb = 0, w = -1;
  if (st.length) {
    st.forEach((r) => { const hp = Math.max(0, r.hp); const fr = Math.max(0, r.hp) / Math.max(1, r.mx || PK3.hp0); if (A.includes(r.user_id)) { sa += fr; if (hp > 0) la++; } else if (B.includes(r.user_id)) { sb += fr; if (hp > 0) lb++; } });
    const started = m.ts > 0;
    if (started && la === 0 && lb > 0) w = 1;
    else if (started && lb === 0 && la > 0) w = 0;
    else if (started && la === 0 && lb === 0) w = m.id % 2;
    else if ((started && now - m.ts > PK3.fightMs) || now - m.t0 > PK3.maxMs) w = sa !== sb ? (sa > sb ? 0 : 1) : la !== lb ? (la > lb ? 0 : 1) : (m.id % 2);
    if (w < 0) return -1;
  } else {                                     // trận cũ không có dữ liệu máy chủ: dùng máu tự báo (tương thích)
    const rs = (await env.DB.prepare('SELECT user_id,hp,t FROM tk_pk3r WHERE mid=?').bind(m.id).all()).results || [];
    const first = rs.reduce((x, r) => Math.min(x, r.t), now);
    if (!rs.length || !(rs.length >= A.length + B.length || now - first > PK3.repMs || now - m.t0 > PK3.maxMs)) return -1;
    rs.forEach((r) => { const hp = Math.max(0, Math.min(PK3.hp0, r.hp | 0)); if (A.includes(r.user_id)) { sa += hp; if (hp > 0) la++; } else if (B.includes(r.user_id)) { sb += hp; if (hp > 0) lb++; } });
    w = sa !== sb ? (sa > sb ? 0 : 1) : la !== lb ? (la > lb ? 0 : 1) : (m.id % 2);
  }
  await env.DB.prepare('UPDATE tk_pk3m SET win=? WHERE id=? AND win=-1').bind(w, m.id).run();
  const m2 = await env.DB.prepare('SELECT win FROM tk_pk3m WHERE id=?').bind(m.id).first();
  return m2 ? m2.win : w;
}
async function pk3Route(path, b, me, env) {
  await ensureSoc(env); await ensurePk3(env); await ensurePk3s(env);
  const DB = env.DB, now = Date.now(), uid = me.id;
  const bad = (err) => J({ ok: false, err });
  const rd = Math.floor(Number(b.rd)) || 0;
  const k = pk3Day(now) + ':' + rd;
  const nn = (v, lo, hi) => { v = Number(v); return Number.isFinite(v) ? Math.max(lo, Math.min(hi, v)) : lo; };

  if (path === '/pk3/match') {                 // thành viên nào vào hoạt động cũng được: gọi lặp lại để xếp hàng chờ + ghép cho cả đội (không cần đội trưởng)
    if (rd < 1 || rd > 10) return bad('Trận không hợp lệ');
    const have = await pk3MyMatch(env, uid, k);
    if (have) return J(pk3View(have, uid));
    const p = await socPartyOf(env, uid);
    if (p && p.mode === 12) return bad('Quân đoàn 12 người không tham gia PK 3 vs 3');
    const qid = p ? p.leader : uid;               // khóa hàng chờ của cả đội (không phụ thuộc ai bấm vào)
    const mem = p ? await socMembers(env, p.id) : [];
    const ordered = p ? [mem.find((x) => x.id === uid)].concat(mem.filter((x) => x.id !== uid)).filter(Boolean).slice(0, 3) : null;
    const ids = ordered ? ordered.map((x) => x.id) : [uid];
    let names;
    if (ordered) names = ordered.map((x) => x.n);
    else { const r = await DB.prepare('SELECT COALESCE(r.name,a.username) AS n FROM tk_accounts a LEFT JOIN tk_rank r ON r.user_id=a.id WHERE a.id=?').bind(uid).first(); names = [r ? r.n : 'Người chơi']; }
    names = names.map((n) => String(n).replace(/[|,]/g, ' '));
    for (let i = 0; i < ids.length; i++) {       // kiểm tra chỉ số + khóa PK (dùng lại kết quả trong 30 giây nên không nặng)
      const g = await pk3Stats(env, ids[i], now);
      if (g.banned) return bad((ids[i] === uid ? 'Chỉ số tài khoản bất thường · tạm khóa PK đến ' : names[i] + ' bị tạm khóa PK đến ') + new Date(g.banned + 7 * 3600000).toISOString().slice(0, 16).replace('T', ' ') + ' (giờ VN)');
    }
    const tn = String(b.tn || 'Chiến đội').replace(/[|]/g, ' ').slice(0, 16);
    const bye0 = await DB.prepare('SELECT id FROM tk_pk3by WHERE qid=? AND k=? AND t>? ORDER BY id DESC LIMIT 1').bind(qid, k, now - 180000).first();
    if (bye0) return J({ ok: true, st: 'bye', bid: bye0.id });   // [MÙA GIẢI] đội lẻ đã được xếp thắng luôn
    await DB.prepare('INSERT INTO tk_pk3q(leader,k,ids,names,tn,t,t0) VALUES(?,?,?,?,?,?,?) ON CONFLICT(leader) DO UPDATE SET k=excluded.k,ids=excluded.ids,names=excluded.names,tn=excluded.tn,t0=CASE WHEN tk_pk3q.k=excluded.k AND tk_pk3q.t>? THEN tk_pk3q.t0 ELSE excluded.t0 END,t=excluded.t').bind(qid, k, ids.join(','), names.join('|'), tn, now, now, now - 15000).run();
    // chỉ bên có id lớn hơn chủ động ghép → không bao giờ tạo 2 trận cho cùng 2 đội
    const cand = await DB.prepare('SELECT * FROM tk_pk3q WHERE k=? AND leader<? AND t>? ORDER BY t LIMIT 12').bind(k, qid, now - PK3.qMs).all();
    /* [MÙA GIẢI] 80% ghép đội có tổng sức mạnh GẦN NHẤT, 20% ghép đội LỆCH NHIỀU NHẤT trong hàng chờ */
    const pk3sPw = async (idStr) => { let t = 0; for (const u of pk3Ids(idStr)) { const rr = await DB.prepare('SELECT sm FROM tk_rank WHERE user_id=?').bind(u).first(); t += rr ? Number(rr.sm) || 0 : 0; } return t; };
    try { await pk3sTouchFp(env, me); } catch (e) { /* bỏ qua */ }
    let candL = (cand.results || []).filter((c) => c.ids.split(',').length === ids.length);
    { const okc = []; for (const c of candL) { if (!(await pk3sLinked(env, ids.join(','), c.ids))) okc.push(c); } candL = okc; }   // bỏ đội cùng máy/cùng mạng
    const myPw = candL.length ? await pk3sPw(ids.join(',')) : 0;
    for (const c of candL) c.dpw = Math.abs((await pk3sPw(c.ids)) - myPw);
    candL.sort((a, c2) => a.dpw - c2.dpw);
    if (candL.length > 1 && Math.random() >= PK3S.near) candL.reverse();
    for (const c of candL) {
      if (c.ids.split(',').length !== ids.length) continue;            // cùng số người
      const del = await DB.prepare('DELETE FROM tk_pk3q WHERE leader=? AND k=?').bind(c.leader, k).run();
      if (!(del.meta && del.meta.changes)) continue;
      await DB.prepare('DELETE FROM tk_pk3q WHERE leader=?').bind(qid).run();
      const r = await DB.prepare('INSERT INTO tk_pk3m(k,a_ids,b_ids,a_names,b_names,a_tn,b_tn,t0,ts) VALUES(?,?,?,?,?,?,?,?,0)').bind(k, ids.join(','), c.ids, names.join('|'), c.names, tn, c.tn, now).run();
      const mid = r.meta.last_row_id;
      const st = [], mk = async (u, sd) => { const q = await pk3Stats(env, u, now); st.push(DB.prepare('INSERT OR REPLACE INTO tk_pk3s(mid,user_id,side,hp,t,mx,at,cr,ar,ev,cs,ab,pr,bk,bb) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(mid, u, sd, q.mx, now, q.mx, q.at, q.cr, q.ar, q.ev, q.cs, q.ab, q.pr, q.bk, q.bb)); };
      for (const u of ids) await mk(u, 0);
      for (const u of pk3Ids(c.ids)) await mk(u, 1);
      await DB.batch(st);
      if (Math.random() < 0.05) {
        await DB.prepare('DELETE FROM tk_pk3q WHERE t<?').bind(now - 6e5).run();
        await DB.prepare('DELETE FROM tk_pk3s WHERE mid IN(SELECT id FROM tk_pk3m WHERE t0<?)').bind(now - 864e5).run();
        await DB.prepare('DELETE FROM tk_pk3m WHERE t0<?').bind(now - 864e5).run();
        await DB.prepare('DELETE FROM tk_pk3r WHERE t<?').bind(now - 864e5).run();
      }
      return J(pk3View({ id: mid, a_ids: ids.join(','), b_ids: c.ids, a_names: names.join('|'), b_names: c.names, a_tn: tn, b_tn: c.tn }, uid));
    }
    /* [MÙA GIẢI] đội lẻ: chờ quá byeMs, không còn đội nào trong hàng chờ nhưng máy chủ vẫn đang có trận → thắng luôn (tối đa byeDay lần/ngày) */
    const q0 = await DB.prepare('SELECT t0 FROM tk_pk3q WHERE leader=?').bind(qid).first();
    if (q0 && q0.t0 && now - q0.t0 >= PK3S.byeMs) {
      const tk0 = pk3sKey(ids), day0 = pk3Day(now);
      const oth = await DB.prepare('SELECT COUNT(*) AS n FROM tk_pk3q WHERE k=? AND leader<>? AND t>?').bind(k, qid, now - PK3.qMs).first();
      const act = await DB.prepare('SELECT COUNT(*) AS n FROM tk_pk3m WHERE k=? AND t0>?').bind(k, now - 240000).first();
      const bd = await DB.prepare('SELECT n FROM tk_pk3bd WHERE tk=? AND d=?').bind(tk0, day0).first();
      if (!((oth && oth.n) || 0) && ((act && act.n) || 0) >= 1 && (!bd || bd.n < PK3S.byeDay)) {
        const del = await DB.prepare('DELETE FROM tk_pk3q WHERE leader=? AND k=?').bind(qid, k).run();
        if (del.meta && del.meta.changes) {
          const ib = await DB.prepare('INSERT INTO tk_pk3by(qid,k,ids,names,tn,t) VALUES(?,?,?,?,?,?)').bind(qid, k, ids.join(','), names.join('|'), tn, now).run();
          await DB.prepare('INSERT INTO tk_pk3bd(tk,d,n) VALUES(?,?,1) ON CONFLICT(tk,d) DO UPDATE SET n=n+1').bind(tk0, day0).run();
          return J({ ok: true, st: 'bye', bid: ib.meta.last_row_id });
        }
      }
    }
    return J({ ok: true, st: 'wait', role: 'leader' });
  }
  if (path === '/pk3/cancel') { const pc = await socPartyOf(env, uid); await DB.prepare('DELETE FROM tk_pk3q WHERE leader=?').bind(pc ? pc.leader : uid).run(); return J({ ok: true }); }

  if (path === '/pk3/sync') {                  // nhịp trận: gửi vị trí + đòn đánh + hồi máu, nhận lại cả 6 người
    const mid = Math.floor(Number(b.mid)) || 0;
    const m = await DB.prepare('SELECT * FROM tk_pk3m WHERE id=?').bind(mid).first();
    if (!m) return bad('Không có trận này');
    const A = pk3Ids(m.a_ids), B = pk3Ids(m.b_ids), side = A.includes(uid) ? 0 : B.includes(uid) ? 1 : -1;
    if (side < 0) return bad('Bạn không thuộc trận này');
    const myNames = side ? m.b_names.split('|') : m.a_names.split('|');
    if (m.win < 0) {
      if (!m.ts) { await DB.prepare('UPDATE tk_pk3m SET ts=? WHERE id=? AND ts=0').bind(now, mid).run(); m.ts = now; }
      const all = (await DB.prepare('SELECT user_id,side,hp,mx,at,cr,ar,ev,cs,ab,pr,bk,bb,dw,dwt,hl,x,y,f,a,t,im,p4t,shx,sht,shc,shm,sut,sul,suc,sm5,gt,gm,gcc,arx,art,kf,km,kr,kt,kat,ac,td FROM tk_pk3s WHERE mid=?').bind(mid).all()).results || [];
      const mine = all.find((r) => r.user_id === uid);
      for (const r of all) r.cls = await pk3Cls(env, r.user_id);
      if (mine && b.v === 3) {
        /* Gồng khí / Khiên / Susano: máy chủ ghi mốc hiệu lực để đòn trực tiếp tính đúng theo phái (máu do máy người chơi tự tính) */
        if (mine.hp > 0 && (b.bf === 2 || b.bf === 3 || b.bf === 4)) {
          const st = await pk3Stats(env, uid, now);
          if (b.bf === 2 && mine.cls === PK3.gogCls && now - (mine.gcc || 0) >= PK3.s2Gap) await DB.prepare('UPDATE tk_pk3s SET gt=?,gm=?,gcc=? WHERE mid=? AND user_id=?').bind(now + PK3.gogDur, pk3Fx(st.nt, 1), now, mid, uid).run();
          if (b.bf === 3 && now - (mine.shc || 0) >= PK3.bufShGap) await DB.prepare('UPDATE tk_pk3s SET sht=?,shc=?,shm=? WHERE mid=? AND user_id=?').bind(now + await pk3BuffMs(env, uid, mine.cls, 3), now, pk3Fx(st.nt, 3), mid, uid).run();
          if (b.bf === 4 && now - (mine.suc || 0) >= PK3.bufSuGap) await DB.prepare('UPDATE tk_pk3s SET sut=?,suc=?,sm5=? WHERE mid=? AND user_id=?').bind(now + await pk3BuffMs(env, uid, mine.cls, 4), now, pk3Fx(st.nt, 4), mid, uid).run();
        }
        /* [BƯỚC 3 · TRỰC TIẾP] máu, máu tối đa, hồi máu, khiên, Susano, khống chế, Ki… đều do MÁY NGƯỜI CHƠI tự tính. Máy chủ CHỈ GHI máu + máu tối đa để chốt thắng/thua:
           · máu tối đa kẹp ≤ 1,6 × máu tối đa theo chỉ số thật trong bản lưu (khiên +10%, giáp ảo +5% vẫn nằm trong mức này) · máu kẹp ≤ máu tối đa
           · đã ngã (hp=0) thì không thể "sống lại" (UPDATE chỉ chạy khi hp>0) */
        if (mine.hp > 0) {
          const st3 = await pk3Stats(env, uid, now);
          const mxc = nn(b.mx, 1, Math.max(1, st3.mx * 1.6));
          /* [MỤC 6 · CHỐNG BẤT TỬ] sát thương do MÁY CHỦ tính và trừ thẳng vào hp (cột td = tổng đã trừ). Máy khách báo ta = tổng nó đã nhận; phần chưa nhận (td - ta) bị trừ khỏi máu báo lên,
             nên máy sửa lờ tin trúng đòn / báo đầy máu cũng không thoát; phần máu "tăng" còn lại chỉ được hồi trong ngân sách hồi máu. Bản game cũ không gửi ta → coi như đã nhận hết. */
          const unack = b.ta === undefined ? 0 : Math.max(0, (mine.td || 0) - nn(b.ta, 0, mine.td || 0));
          let hpc = Math.max(0, nn(b.hp, 0, mxc) - unack), gain = 0;
          /* TRỌNG TÀI NHẸ · NGÂN SÁCH HỒI MÁU: máu tăng lên (không tính phần máu tối đa cộng thêm của khiên / giáp ảo) được cộng vào tổng đã hồi của trận (cột hl);
             vượt PK3.healBudget × máu tối đa → phần dư bị cắt. Người chơi thật (táo ≤6 quả, Chữa lành, Susano, hút máu) không chạm mức này; máy sửa để máu không bao giờ cạn thì bị chặn. */
          const rise = hpc - mine.hp - Math.max(0, mxc - mine.mx);
          if (rise > 0) {
            const room = Math.max(0, mxc * PK3.healBudget - (mine.hl || 0));
            gain = Math.min(rise, room);
            hpc -= rise - gain;
          }
          if (Math.round(hpc) !== Math.round(mine.hp) || Math.round(mxc) !== Math.round(mine.mx)) await DB.prepare('UPDATE tk_pk3s SET hp=?,mx=?,hl=hl+? WHERE mid=? AND user_id=? AND hp>0').bind(hpc, mxc, gain, mid, uid).run();
        }
        const px3 = nn(b.x, 0, 1), py3 = nn(b.y, 0, 1), pf3 = b.f ? 1 : 0, pa3 = b.a ? 1 : 0;
        if (px3 !== mine.x || py3 !== mine.y || pf3 !== mine.f || pa3 !== mine.a || now - mine.t > 5000) await DB.prepare('UPDATE tk_pk3s SET x=?,y=?,f=?,a=?,mv=?,t=? WHERE mid=? AND user_id=?').bind(px3, py3, pf3, pa3, 0, now, mid, uid).run();
      } else if (mine) {
        /* [TRỰC TIẾP] sát thương do MÁY NGƯỜI BỊ ĐÁNH tự tính và báo (tk = tổng máu mất từ nhịp trước): máy chủ chỉ ghi lại, không tính lại, không chỉnh lại */
        if (b.tk > 0 && mine.hp > 0) { const tkv = Math.min(mine.hp, nn(b.tk, 0, 1e12)); await DB.prepare('UPDATE tk_pk3s SET hp=MAX(0,hp-?) WHERE mid=? AND user_id=? AND hp>0').bind(tkv, mid, uid).run(); mine.hp = Math.max(0, mine.hp - tkv); }
        const alive = mine.hp > 0;
        // [v27] hết khiên: trả máu tối đa cộng thêm (mọi người trong trận, xử lý lười theo nhịp sync)
        for (const r of all) {
          if ((r.shx || 0) > 0 && (r.sht || 0) <= now) {
            const nm0 = Math.max(1, r.mx - r.shx);
            await DB.prepare('UPDATE tk_pk3s SET mx=?,hp=MIN(hp,?),shx=0 WHERE mid=? AND user_id=? AND shx>0 AND sht<=?').bind(nm0, nm0, mid, r.user_id, now).run();
            r.mx = nm0; r.hp = Math.min(r.hp, nm0); r.shx = 0;
          }
          if ((r.arx || 0) > 0 && (r.art || 0) <= now) {   // [v28] hết giáp ảo (Tăng tốc)
            const nm1 = Math.max(1, r.mx - r.arx);
            await DB.prepare('UPDATE tk_pk3s SET mx=?,hp=MIN(hp,?),arx=0 WHERE mid=? AND user_id=? AND arx>0 AND art<=?').bind(nm1, nm1, mid, r.user_id, now).run();
            r.mx = nm1; r.hp = Math.min(r.hp, nm1); r.arx = 0;
          }
        }
        // [v27] bấm Khiên (bf=3) / Susano (bf=4): phải còn sống và đủ giãn cách; số liệu + nội tại do máy chủ tính
        if (alive && (b.bf === 2 || b.bf === 3 || b.bf === 4)) {
          const st = await pk3Stats(env, uid, now);
          if (b.bf === 2 && now - (mine.gcc || 0) >= PK3.s2Gap) {   // [v28] kỹ năng 2: Gồng khí (phái gogCls) / Chữa lành (phái healCls)
            const rk2 = await DB.prepare('SELECT cls FROM tk_rank WHERE user_id=?').bind(uid).first(), cls2 = rk2 && rk2.cls, M2 = pk3Fx(st.nt, 1);
            if (cls2 === PK3.gogCls) {
              await DB.prepare('UPDATE tk_pk3s SET gt=?,gm=?,gcc=?,su=0,sw=0,im=MAX(im,?) WHERE mid=? AND user_id=? AND hp>0').bind(now + PK3.gogDur, M2, now, now + PK3.gogDur, mid, uid).run();
              mine.gt = now + PK3.gogDur; mine.gm = M2; mine.gcc = now; mine.im = Math.max(mine.im || 0, now + PK3.gogDur);
            } else if (cls2 === PK3.healCls) {
              await DB.prepare('UPDATE tk_pk3s SET gcc=? WHERE mid=? AND user_id=?').bind(now, mid, uid).run(); mine.gcc = now;
              for (const r of all) {
                if (r.side !== mine.side || !(r.hp > 0) || (r !== mine && (!(r.x >= 0) || !(mine.x >= 0) || Math.hypot(r.x - mine.x, r.y - mine.y) > PK3.allyR))) continue;
                const add = Math.min(mine.at * PK3.healAtk * M2, r.mx * PK3.healCapPct / 100);
                await DB.prepare('UPDATE tk_pk3s SET hp=MIN(mx,hp+?) WHERE mid=? AND user_id=? AND hp>0').bind(add, mid, r.user_id).run();
                r.hp = Math.min(r.mx, r.hp + add);
              }
            }
          }
          if (b.bf === 3 && now - (mine.shc || 0) >= PK3.bufShGap && !(mine.shx > 0)) {
            const M = pk3Fx(st.nt, 3), ex = Math.round(mine.mx * chieuOf(mine.cls, 3).hp * M), shMs = await pk3BuffMs(env, uid, mine.cls, 3);
            await DB.prepare('UPDATE tk_pk3s SET mx=mx+?,hp=hp+?,shx=?,sht=?,shc=?,shm=? WHERE mid=? AND user_id=? AND hp>0').bind(ex, ex, ex, now + shMs, now, M, mid, uid).run();
            mine.mx += ex; mine.hp += ex; mine.shx = ex; mine.sht = now + shMs; mine.shc = now; mine.shm = M;
          }
          if (b.bf === 4 && now - (mine.suc || 0) >= PK3.bufSuGap) {
            const M = pk3Fx(st.nt, 4), suMs = await pk3BuffMs(env, uid, mine.cls, 4);
            await DB.prepare('UPDATE tk_pk3s SET sut=?,sul=?,suc=?,sm5=? WHERE mid=? AND user_id=? AND hp>0').bind(now + suMs, now, now, M, mid, uid).run();
            mine.sut = now + suMs; mine.sul = now; mine.suc = now; mine.sm5 = M;
          }
        }
        // [v27] hồi máu Susano theo giây trôi qua
        if (alive) {
          const ht = pk3HealTick(mine, now);
          if (ht) {
            await DB.prepare('UPDATE tk_pk3s SET hp=MIN(mx,hp+?),sul=? WHERE mid=? AND user_id=? AND hp>0').bind(ht.add, ht.sul, mid, uid).run();
            mine.hp = Math.min(mine.mx, mine.hp + ht.add); mine.sul = ht.sul;
          }
        }
        // Phái 5 · Lướt: xoá choáng/chậm đang dính + miễn nhiễm khống chế (chỉ nhận khi người chơi đúng là Phái 5 và đủ giãn cách)
        if (alive && b.p4 && now - (mine.p4t || 0) >= PK3.p4Cd) {
          const rk4 = await DB.prepare('SELECT cls FROM tk_rank WHERE user_id=?').bind(uid).first();
          if (rk4 && rk4.cls === PK3.p4Cls) { await DB.prepare('UPDATE tk_pk3s SET su=0,sw=0,im=?,p4t=? WHERE mid=? AND user_id=?').bind(now + PK3.p4Imm, now, mid, uid).run(); mine.im = now + PK3.p4Imm;
            // [v28] giáp ảo = armPct % máu tối đa (nhân nội tại Kỹ năng 3) cho bản thân + đồng đội trong allyR
            const M3 = pk3Fx((await pk3Stats(env, uid, now)).nt, 2);
            for (const r of all) {
              if (r.side !== mine.side || !(r.hp > 0) || (r.arx || 0) > 0 || (r !== mine && (!(r.x >= 0) || !(mine.x >= 0) || Math.hypot(r.x - mine.x, r.y - mine.y) > PK3.allyR))) continue;
              const ex = Math.round(r.mx * PK3.armPct * M3);
              await DB.prepare('UPDATE tk_pk3s SET mx=mx+?,hp=hp+?,arx=?,art=? WHERE mid=? AND user_id=? AND hp>0 AND arx=0').bind(ex, ex, ex, now + PK3.armDur, mid, r.user_id).run();
              r.mx += ex; r.hp += ex; r.arx = ex; r.art = now + PK3.armDur;
            }
          }
        }
        let kiAcc = 0;   // [THÊM] tổng sát thương gây ra trong nhịp này (để hút Ki từ sao pha lê)
        if (alive && Array.isArray(b.hits) && b.hits.length) {           // đòn đánh: tên mục tiêu phải thuộc ĐỘI ĐỐI PHƯƠNG; máy khách chỉ báo HỆ SỐ ĐÒN (hm), sát thương do máy chủ tính từ chỉ số thật
          const enIds = side ? A : B, enNames = (side ? m.a_names : m.b_names).split('|');
          let win = mine.dwt > now - 1000 ? mine.dw : 0, tot = 0, lsAcc = 0;
          const aMul = pk3DmgMods(mine, {}, now);   // [v27] tấn công Susano + bạo kích khiên của người đánh
          for (const h of b.hits.slice(0, 12)) {   // [v31] tối đa 12 mục (mỗi mục tiêu có thể kèm nhiều nguồn skill)
            const i = enNames.indexOf(String(h && h.to)); if (i < 0) continue;
            const tg = all.find((r) => r.user_id === enIds[i]); if (!tg) continue;
            const tMul = pk3DmgMods({}, tg, now).take;   // [v27] giảm sát thương Susano của người bị đánh
            let hm = nn(h.hm, 0, PK3.hmHit), isPet = false;
            if (h.pet) { hm = 0; const pp = await petInfo(env, uid, now); if (pp && pp.dmg && petReady(uid, now) && tg.hp > 0) { petCd.set(uid, now); hm = pp.dmg; isPet = true; } }
            /* [v31] game mới gửi hệ số GỐC (nb=1) + nguồn skill (si: -1 = đánh thường, 0..4 = skill 1..5); máy chủ tự nhân NỘI TẠI từ bản lưu (không tin số máy khách). Game cũ không có nb → giữ cách cũ. */
            if (h.nb === 1 && hm > 0) {
              const si0 = Math.floor(Number(h.si)), ntq = (await pk3Stats(env, uid, now)).nt || [];
              const nm0 = si0 < 0 ? 1 + (ntq[0] || 0) / 100 : (si0 <= 4 ? pk3Fx(ntq, si0) : 1);
              hm = Math.min(hm * nm0, PK3.hmHit * 1.5);
            }
            if (!isPet && hm > 0) hm = pk3Allow(env, mid, uid, tg.user_id, await pk3Cls(env, uid), (await pk3Stats(env, uid, now)).nt, hm, now);
            hm = Math.min(hm, PK3.hmSync - tot, Number(env.PK_HM_SEC || 60) - win);
            if (hm > 0 && tg.hp > 0) {
              tot += hm; win += hm;
              const n = Math.min(12, Math.max(1, Math.ceil(hm / 1.5))), per = hm / n;
              // khớp pkResolve của game: thừa Chính xác/Phá giáp/Phá đỡ so với Né/Giáp/Đỡ → cộng sát thương; né, giáp, đỡ mỗi loại tối đa 90%
              const sur = (o, d, per) => 1 + Math.floor(Math.max(0, o - d) / 10) * per / 100;
              const mulS = sur(mine.pr, tg.ev, 0.1) * sur(mine.ab, tg.ar, 0.1) * sur(mine.bb, tg.bk, 0.05);
              const critP = isPet ? 0 : Math.max(0, Math.min(100, mine.cr + aMul.crit - tg.cs)) / 100, evaP = isPet ? 0 : Math.min(0.9, Math.max(0, tg.ev - mine.pr) / 100);
              const red = Math.min(0.9, Math.max(0, tg.ar - mine.ab) * 0.001), blkP = Math.min(0.9, Math.max(0, tg.bk - mine.bb) / 100);
              let dmg = 0, dg = 0, ck = 0;
              for (let j = 0; j < n; j++) {
                if (Math.random() < evaP) { dg++; continue; }
                let d = mine.at * per * mulS * aMul.atk * aMul.dmg * (1 + (Math.random() * 2 - 1) * PK3.dmgJit);
                if (Math.random() < critP) { d *= PK3.critMul; ck++; }
                d *= (1 - red) * tMul;
                if (Math.random() < blkP) d *= 0.5;
                dmg += Math.max(1, d);
              }
              dmg = Math.round(dmg); kiAcc += Math.min(dmg, tg.hp);
              if ((mine.gt || 0) > now) lsAcc += Math.min(dmg, tg.hp) * PK3.gogLs * (mine.gm || 1);   // [v28] hút máu Gồng khí
              if (dmg > 0 || dg > 0) await DB.prepare('UPDATE tk_pk3s SET hp=MAX(0,hp-?),dg=dg+?,ck=ck+? WHERE mid=? AND user_id=? AND hp>0').bind(dmg, dg, ck, mid, tg.user_id).run();
              tg.hp = Math.max(0, tg.hp - dmg);
            }
            const stn = nn(h.st, 0, PK3.stunMax), slw = nn(h.sl, 0, PK3.slowMax);   // choáng / làm chậm: KHÔNG cộng dồn, luôn lấy mức lớn nhất (đang dính 1 giây + dính thêm 3 giây = 3 giây; dính 2 giây khi còn 3 giây = vẫn 3 giây); miễn nhiễm 2 giây sau khi hết
            if (stn > 0) await DB.prepare('UPDATE tk_pk3s SET su=MAX(su,?) WHERE mid=? AND user_id=? AND hp>0 AND (su>? OR su<?) AND im<?').bind(now + Math.round(stn * 1000), mid, enIds[i], now, now - PK3.immuneMs, now).run();
            if (slw > 0) {
              // [v30] % làm chậm nhân theo nội tại của skill người đánh (si = 0..4, máy chủ đọc nội tại từ bản bản lưu); swm = hệ số hiệu quả đang áp lên người bị chậm
              const si = Math.floor(Number(h.si)), slM = (si >= 0 && si <= 4) ? pk3Fx((await pk3Stats(env, uid, now)).nt, si) : 1;
              await DB.prepare('UPDATE tk_pk3s SET swm=CASE WHEN sw>? THEN MAX(swm,?) ELSE ? END,sw=MAX(sw,?) WHERE mid=? AND user_id=? AND hp>0 AND (sw>? OR sw<?) AND im<?').bind(now, slM, slM, now + Math.round(slw * 1000), mid, enIds[i], now, now - PK3.immuneMs, now).run();
            }
            if (Array.isArray(h.pl) && h.pl.length === 2) await DB.prepare('UPDATE tk_pk3s SET px=?,py=?,pn=pn+1,pt=? WHERE mid=? AND user_id=? AND hp>0 AND pt<? AND im<?').bind(nn(h.pl[0], 0, 1), nn(h.pl[1], 0, 1), now, mid, enIds[i], now - PK3.pullCd, now).run();   // kéo (lưỡi hái): kéo người bị trúng về điểm đến, tối đa 1 lần / 1,5 giây
          }
          if (lsAcc > 0) { await DB.prepare('UPDATE tk_pk3s SET hp=MIN(mx,hp+?) WHERE mid=? AND user_id=? AND hp>0').bind(lsAcc, mid, uid).run(); mine.hp = Math.min(mine.mx, mine.hp + lsAcc); }
          if (tot > 0) await DB.prepare('UPDATE tk_pk3s SET dw=?,dwt=? WHERE mid=? AND user_id=?').bind(win, mine.dwt > now - 1000 ? mine.dwt : now, mid, uid).run();
        }
        /* [THÊM · KI TRONG PK 3v3] Ki tối đa + Ngọc bội (hồi KI mỗi 30 giây) đọc từ BẢN LƯU trên máy chủ; Táo (b.ka) và Sao pha lê hút KI (b.hk %, trần 30%) máy khách chỉ báo, máy chủ ép trần. Chỉ thêm đúng chỗ này, không đụng code khác. */
        if (alive) {
          try {
            let km = mine.km, kr = mine.kr;
            if (!(km > 0)) {
              const sv = await DB.prepare('SELECT data FROM tk_saves WHERE user_id=?').bind(uid).first();
              const tt = sv && await unpackSave(sv.data), ss = tt && JSON.parse(JSON.parse(tt)['chibi-rpg'] || 'null');
              km = Math.max(1, Math.min(1e12, Number(ss && ss.mp) || 200)); kr = Math.max(0, Math.min(km * 3, Number(ss && ss.mpRegen) || 0));
              await DB.prepare('UPDATE tk_pk3s SET km=?,kr=?,kt=? WHERE mid=? AND user_id=?').bind(km, kr, now, mid, uid).run(); mine.kt = now;
            }
            const dts = Math.max(0, Math.min(5, (now - (mine.kt || now)) / 1000));
            let add = kr / 30 * dts + Math.max(3, km * 0.015) * dts;   // [v33] hồi Ki nền giống ngoài trận (max(3, 1,5% Ki tối đa)/giây) + Ngọc bội
            // [v33] KI TIÊU HAO: máy khách báo tổng Ki đã dùng (skill/đánh) kể từ nhịp trước; máy chủ ép trần ≤ 1,5 lần Ki tối đa / nhịp rồi trừ vào thanh Ki
            const spend = nn(b.kc, 0, km * 1.5);
            // [v33] TÁO TRONG PK: 1 quả hồi HP (b.ah) + Ki (b.ka); giãn cách 9 giây, tối đa PK3.appleMax quả / trận, mỗi quả hồi tối đa 50% máu / Ki tối đa; chỉ khi còn sống
            const kaIn = nn(b.ka, 0, 1e12), ahIn = nn(b.ah, 0, 1e12);
            // [CÂM LẶNG] đang bị câm lặng (tk_sil) → máy chủ không hồi máu / Ki từ táo, dù máy khách có báo (bảng chưa tạo hoặc lỗi → coi như không bị câm lặng)
            let silApple = false;
            try { const sr = await DB.prepare('SELECT until FROM tk_sil WHERE user_id=?').bind(uid).first(); silApple = !!(sr && sr.until > now); } catch (e) { silApple = false; }
            let apOk = !silApple && (kaIn > 0 || ahIn > 0) && now - (mine.kat || 0) >= PK3.appleGap && (mine.ac | 0) < PK3.appleMax;
            if (apOk) { try { apOk = await appleTakePk(env, uid); } catch (e) { apOk = true; } }   // máy chủ không còn táo của người này → không hồi; lỗi bảng → không chặn trận
            if (apOk) {
              add += Math.min(kaIn, km * 0.5);
              if (ahIn > 0 && mine.hp > 0) {
                const hh = Math.min(ahIn, mine.mx * 0.5);
                await DB.prepare('UPDATE tk_pk3s SET hp=MIN(mx,hp+?) WHERE mid=? AND user_id=? AND hp>0').bind(hh, mid, uid).run();
                mine.hp = Math.min(mine.mx, mine.hp + hh);
              }
              await DB.prepare('UPDATE tk_pk3s SET kat=?,ac=ac+1 WHERE mid=? AND user_id=?').bind(now, mid, uid).run(); mine.kat = now; mine.ac = (mine.ac | 0) + 1;
            }
            add += Math.min(kiAcc, km * 3) * nn(b.hk, 0, 30) / 100;
            if (add > 0 || dts > 0 || spend > 0) await DB.prepare('UPDATE tk_pk3s SET kf=MAX(0,MIN(1,COALESCE(kf,1)+?)),kt=? WHERE mid=? AND user_id=?').bind((add - spend) / km, now, mid, uid).run();
          } catch (e) { /* lỗi Ki không làm hỏng trận */ }
        }
        // hồi máu (thú cưng): máy khách báo % máu tối đa; máy chủ ép theo % và tổng cả trận
        const hlP = nn(b.heal, 0, PK3.healOncePct), hlMaxAbs = mine.mx * PK3.healMaxPct / 100;
        if (alive && hlP > 0 && mine.hl < hlMaxAbs) {
          const add = Math.min(mine.mx * hlP / 100, hlMaxAbs - mine.hl);
          await DB.prepare('UPDATE tk_pk3s SET hp=MIN(mx,hp+?),hl=hl+? WHERE mid=? AND user_id=? AND hp>0').bind(add, add, mid, uid).run();
        }
        const px = nn(b.x, 0, 1), py = nn(b.y, 0, 1), pf = b.f ? 1 : 0, pa = b.a ? 1 : 0;
        // đứng yên, không đổi gì → bỏ qua ghi D1 (chỉ làm tươi mốc "còn online" mỗi 5 giây)
        if (px !== mine.x || py !== mine.y || pf !== mine.f || pa !== mine.a || now - mine.t > 5000) await DB.prepare('UPDATE tk_pk3s SET x=?,y=?,f=?,a=?,mv=?,t=? WHERE mid=? AND user_id=?').bind(px, py, pf, pa, b.mv ? 1 : 0, now, mid, uid).run();
      }
      if (m.ts && now - m.ts > PK3.grace && Math.random() < 0.34) await DB.prepare('UPDATE tk_pk3s SET hp=0 WHERE mid=? AND t<? AND hp>0').bind(mid, now - PK3.staleMs).run();   // bỏ trận / mất mạng quá lâu → coi như hạ
    }
    const rows = (await DB.prepare('SELECT user_id,side,x,y,hp,mx,f,a,mv,su,sw,px,py,pn,dg,ck,im,sht,sut,shx,swm,kf FROM tk_pk3s WHERE mid=?').bind(mid).all()).results || [];
    const nm = {}; A.forEach((u, i) => { nm[u] = m.a_names.split('|')[i]; }); B.forEach((u, i) => { nm[u] = m.b_names.split('|')[i]; });
    const w = await pk3Decide(env, m, now);
    if (w >= 0) { try { await pk3sSettle(env, m, w, now); } catch (e) { /* [MÙA GIẢI] chốt điểm ngay lúc trận phân thắng bại → thời gian trận chính xác */ } }
    const out = { ok: true, t: now, p: rows.map((r) => ({ n: nm[r.user_id] || '?', s: r.side, x: r.x, y: r.y, hp: Math.round(r.hp), mx: Math.round(r.mx), dg: r.dg | 0, ck: r.ck | 0, f: r.f, a: r.a, mv: r.mv, su: Math.max(0, r.su - now), sw: Math.max(0, r.sw - now), im: Math.max(0, (r.im || 0) - now), sm: (r.swm || 0) > 0 ? r.swm : 1, bs: (r.shx || 0) > 0 ? Math.max(0, (r.sht || 0) - now) : 0, bu: Math.max(0, (r.sut || 0) - now), px: r.px, py: r.py, pn: r.pn, kf: Math.round((r.kf == null ? 1 : r.kf) * 1000) / 1000, me: r.user_id === uid ? 1 : 0 })) };
    if (w >= 0) { out.done = 1; out.win = w === side ? 1 : 0; }
    return J(out);
  }
  if (path === '/pk3/end' || path === '/pk3/result') {
    const mid = Math.floor(Number(b.mid)) || 0;
    const m = await DB.prepare('SELECT * FROM tk_pk3m WHERE id=?').bind(mid).first();
    if (!m || !(pk3Ids(m.a_ids).includes(uid) || pk3Ids(m.b_ids).includes(uid))) return bad('Không có trận này');
    if (path === '/pk3/end') {
      let hp = Math.max(0, Math.min(PK3.hp0, Math.round(Number(b.hp) || 0)));
      await DB.prepare('INSERT OR IGNORE INTO tk_pk3r(mid,user_id,hp,t) VALUES(?,?,?,?)').bind(mid, uid, hp, now).run();   // chỉ dùng cho trận cũ không có dữ liệu máy chủ
    }
    const w = await pk3Decide(env, m, now);
    if (w < 0) return J({ ok: true, done: 0 });
    try { await pk3sSettle(env, m, w, now); } catch (e) { /* [MÙA GIẢI] ghi điểm lỗi không được chặn kết quả trận */ }
    const side = pk3Ids(m.a_ids).includes(uid) ? 0 : 1;
    if (w === side) {   // mỗi trận thắng chỉ tính 1 lần cho mỗi người
      await DB.prepare('CREATE TABLE IF NOT EXISTS tk_nvw(mid INTEGER,user_id INTEGER,PRIMARY KEY(mid,user_id))').run();
      const ins = await DB.prepare('INSERT OR IGNORE INTO tk_nvw VALUES(?,?)').bind(mid, uid).run();
      if (ins.meta.changes > 0) await svNvAdd(env, uid, 'duel', 1);
    }
    await hdAdd(env, uid, 10, 'pk', 1);   // [NĂNG ĐỘNG] trận PK 3v3 đã chốt kết quả → +10, 1 lần / ngày
    return J({ ok: true, done: 1, win: w === side ? 1 : 0 });
  }
  return bad('Không có đường dẫn này');
}

/* ═════ MÁY CHỦ TỰ TÍNH: TIỀM NĂNG · NÂNG CẤP/ĐÚC SAO TRANG BỊ · RƠI ĐÁ/SAO (sv) ═════
   · /sv/stat  {k,n}        : máy chủ tự TRỪ tiềm năng và TĂNG chỉ số khi bấm cộng (n lần, tối đa 100)
   · /sv/equip {id,kind,n}  : máy chủ tự trừ nguyên liệu + tung tỉ lệ Nâng cấp +N (kind:'upg') / Đúc sao (kind:'star')
   · /sv/drop  {k,b}        : máy chủ tung rơi Đá nâng cấp + Sao pha lê theo số quái thường (k) / boss (b) vừa hạ
   · /save                  : chặn bản lưu cũ ghi đè lên thay đổi do máy chủ (svV) + trần tăng Sức mạnh (S.sm) giữa 2 lần lưu
   Biến môi trường (không bắt buộc): SV_MODE = 'block' (mặc định, từ chối) | 'log' (chỉ ghi tk_ach) · SV_SM_BASE · SV_SM_RATE · SV_TN_SLACK */
const SV = {
  cats: ['ao', 'quan', 'giay', 'vuKhi', 'lenhBai', 'nhan', 'ngocBoi', 'gangTay', 'dayChuyen', 'hoPhu'],
  upgRate: [50, 30, 20, 15, 10, 7, 5, 3, 2, 1], upgMax: 10,
  star: [{ g: 5e6, gem: 0, p: 50 }, { g: 1e7, gem: 0, p: 20 }, { g: 2e7, gem: 0, p: 10 }, { g: 4e7, gem: 0, p: 5 }, { g: 8e7, gem: 0, p: 2.5 }, { g: 1.6e8, gem: 0, p: 1.25 }, { g: 3.2e8, gem: 70, p: 0.6 }, { g: 5e8, gem: 80, p: 0.3 }, { g: 5e8, gem: 90, p: 0.2 }, { g: 6e8, gem: 100, p: 0.1 }],
  statMax: { hp: 1e6, mp: 1e6, atk: 1e4, crit: 50, critRes: 50, armor: 50, precision: 50, evasion: 50, armorBreak: 1e4, block: 50, blockBreak: 50 },
  dec: { crit: 1, critRes: 1, armor: 1, precision: 1, evasion: 1, armorBreak: 1, block: 1, blockBreak: 1 },
  stepMax: 100,
  drop: { stone: 0.001, stoneBoss: 0.1, sao: 0.004, saoBoss: 0.5, killBase: 60, killRate: 15, bossBase: 3, bossEverySec: 5, maxPerCall: 400, maxDt: 120 },
  smBase: 2e8, smRate: 2e6, smAnchorSec: 600, tnSlack: 2e8,
  vnGold: { p: 0.005, base: 15, max: 22000, lmax: 68, bua: 1.5, rateBua: 2, ntMax: 150, saoK: 4, saoV: 5 }, goldKill: 1e5, goldBoss: 2e7, goldHoard: 1e8, goldSlack: 5e6, goldRate: 2000,   // [NHÓM 4] vàng rơi: tối đa/quái thường, /boss, trần dồn hạn mức, nới cho nguồn nhỏ khác (nhiệm vụ, nhặt), nới theo giây
  stoneBase: 2000, stoneRate: 0.3,   // đá + sao tăng thêm ngoài phần máy chủ đã cấp (quà bang tuần... vẫn do máy cộng)
  tuiGia: 199, tui: [['vuKhi', 3], ['nhan', 4], ['ao', 10], ['lenhBai', 6], ['ngocBoi', 8], ['quan', 1], ['giay', 2], ['dayChuyen', 5], ['hoPhu', 9], ['gangTay', 7]],   // [đá, sao] của Túi 1..10
  wheel: ['sao1', 'stone:ao', 'black', 'sao2', 'stone:vuKhi', 'sao3', 'stone:nhan', 'gem', 'sao4', 'white', 'stone:quan', 'sao5', 'stone:lenhBai', 'sao6', 'stone:giay', 'sao7', 'stone:ngocBoi', 'sao8', 'stone:gangTay', 'sao9', 'stone:dayChuyen', 'gold', 'sao10', 'stone:hoPhu'],
  wheelGold: 2e7, wheelGem: 100, wheelStone: 10, tuiGold: 1e7, tuiStone: 10,
};
// Rương Trắng: bảng tỉ lệ + lượng cộng + Sức mạnh kèm theo (khớp DEF / SMV trong game); máy chủ tự tung và tự cộng vào save
const SV_WHITE = {
  hp: { a: 20, r: 5, sm: 50000 }, atk: { a: 1, r: 10, sm: 500000 }, mp: { a: 20, r: 5, sm: 50000 }, crit: { a: 0.1, r: 5, sm: 1e6 }, critRes: { a: 0.1, r: 5, sm: 1e6 },
  precision: { a: 0.1, r: 5, sm: 1e6 }, evasion: { a: 0.1, r: 5, sm: 1e6 }, armor: { a: 0.1, r: 5, sm: 1e6 }, armorBreak: { a: 0.1, r: 5, sm: 1e6 }, block: { a: 0.1, r: 10, sm: 5e5 }, blockBreak: { a: 0.1, r: 10, sm: 5e5 },
};
function svWhiteRoll() {
  const ks = Object.keys(SV_WHITE); let tot = 0; for (const k of ks) tot += SV_WHITE[k].r;
  let x = rwR() * tot; for (const k of ks) { x -= SV_WHITE[k].r; if (x < 0) return { k, a: SV_WHITE[k].a }; }
  return { k: ks[ks.length - 1], a: SV_WHITE[ks[ks.length - 1]].a };
}
function svWhiteApply(S, k, a) {   // y hệt apply() của rương trắng trong game
  const arm = () => svNum(S._equipBonus && S._equipBonus.armor) + svNum(S._saoBonus && S._saoBonus.armor) + svNum(S._mtBonus && S._mtBonus.armor);
  const cur = (q) => { let v = S[q]; v = v == null ? (q === 'hp' || q === 'mp' ? 200 : q === 'atk' ? 10 : 0) : svNum(v); return q === 'armor' ? v - arm() : v; };
  const before = cur(k);
  if (k === 'hp') S.hp = (svNum(S.hp) || 200) + a;
  else if (k === 'mp') S.mp = (svNum(S.mp) || 200) + a;
  else if (k === 'atk') S.atk = (svNum(S.atk) || 10) + a;
  else if (k === 'armor') S.armor = arm() + Math.round((before + a) * 10) / 10;
  else S[k] = Math.round((svNum(S[k]) + a) * 10) / 10;
  const gain = Math.round((cur(k) - before) * 10) / 10;
  if (gain > 0) { if (!S._wcBonus || typeof S._wcBonus !== 'object') S._wcBonus = {}; S._wcBonus[k] = Math.round((svNum(S._wcBonus[k]) + gain) * 10) / 10; }
  S.sm = svNum(S.sm) + Math.round(SV_WHITE[k].sm * Math.max(0, gain) / SV_WHITE[k].a);
}
const svNum = (v) => { v = Number(v); return Number.isFinite(v) ? v : 0; };
const svEnv = (env, k, d) => { const v = Number(env && env[k]); return Number.isFinite(v) && v > 0 ? v : d; };
const svBlock = (env) => !AC_OFF && String(env.SV_MODE || 'block') === 'block';   // mặc định chỉ ghi log; đặt SV_MODE=block khi muốn chặn thật

let svReady = null;
function ensureSv(env) {
  if (!svReady) svReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_sv(user_id INTEGER NOT NULL,cid TEXT NOT NULL,ver INTEGER NOT NULL DEFAULT 0,spent REAL NOT NULL DEFAULT 0,sm REAL NOT NULL DEFAULT 0,t INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(user_id,cid))').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_svdrop(user_id INTEGER PRIMARY KEY,t INTEGER NOT NULL,bt INTEGER NOT NULL DEFAULT 0)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_svgold(user_id INTEGER PRIMARY KEY,a REAL NOT NULL DEFAULT 0,t INTEGER NOT NULL DEFAULT 0,kc REAL NOT NULL DEFAULT 0)').run();
    try { await env.DB.prepare('ALTER TABLE tk_svgold ADD COLUMN kc REAL NOT NULL DEFAULT 0').run(); } catch (e) { /* đã có cột */ }
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_svfx(user_id INTEGER PRIMARY KEY,gb INTEGER NOT NULL DEFAULT 0,gr INTEGER NOT NULL DEFAULT 0,nt REAL NOT NULL DEFAULT -1)').run();   // sổ riêng của máy chủ: hạn bùa Vàng / bùa Rơi Vàng + dòng nội tại vàng. Chỉ /sv/bua và /sv/nt được ghi → sửa file lưu không làm giả được   // [NHÓM 4] hạn mức vàng rơi từ quái = số quái máy chủ đã ghi nhận × vàng tối đa/quái
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_svg(user_id INTEGER PRIMARY KEY,g REAL NOT NULL DEFAULT 0)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_svbal(user_id INTEGER PRIMARY KEY,ac REAL NOT NULL DEFAULT 0,aw REAL NOT NULL DEFAULT 0,av REAL NOT NULL DEFAULT 0)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_sveq(user_id INTEGER NOT NULL,t INTEGER NOT NULL,id TEXT NOT NULL,lv INTEGER NOT NULL,q REAL NOT NULL DEFAULT 0,s INTEGER NOT NULL DEFAULT 0)').run();   // sổ trang bị máy chủ vừa cấp (quái rơi, rương) — chỉ để /save biết món đồ mới là hợp lệ, hết hạn sau 2 giờ
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_sveq_u ON tk_sveq(user_id,t)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_svsl(user_id INTEGER NOT NULL,kind TEXT NOT NULL,v REAL NOT NULL DEFAULT 0,t INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(user_id,kind))').run();   // thùng nới hạn mức (vàng / ngọc nhận từ nguồn nhỏ do máy khách cộng: nhiệm vụ...) — hồi dần theo giờ nên không nhích từng chút mỗi lần lưu được
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_svfk(user_id INTEGER PRIMARY KEY,d TEXT NOT NULL)').run();   // ngày (giờ VN) đã nhận ngọc xanh quái đầu tiên
    for (const c of ['stn REAL NOT NULL DEFAULT -1', 'gr REAL NOT NULL DEFAULT 0']) { try { await env.DB.prepare('ALTER TABLE tk_sv ADD COLUMN ' + c).run(); } catch (e) { /* đã có cột */ } }
    await ensureAc(env);   // bảng tk_ach để ghi cảnh báo
  })().catch((e) => { svReady = null; throw e; });
  return svReady;
}
/* Thùng nới hạn mức: mỗi (người, loại) có sức chứa cap, hồi cap mỗi giờ. Dùng `need` → true nếu đủ (và trừ), false nếu không đủ (không trừ).
   Thay cho "slack cố định mỗi lần lưu" — cách cũ cho phép kẻ gian lưu liên tục, mỗi lần nhích thêm đúng mức nới. */
async function svSlack(env, uid, kind, need, cap) {
  try {
    await ensureSv(env);
    const now = Date.now();
    const r = await env.DB.prepare('SELECT v,t FROM tk_svsl WHERE user_id=? AND kind=?').bind(uid, kind).first();
    const v = Math.min(cap, (r ? svNum(r.v) : cap) + (r ? Math.max(0, now - svNum(r.t)) / 3600e3 * cap : 0));
    if (need > v) { await env.DB.prepare('INSERT INTO tk_svsl(user_id,kind,v,t) VALUES(?,?,?,?) ON CONFLICT(user_id,kind) DO UPDATE SET v=excluded.v,t=excluded.t').bind(uid, kind, v, now).run(); return false; }
    await env.DB.prepare('INSERT INTO tk_svsl(user_id,kind,v,t) VALUES(?,?,?,?) ON CONFLICT(user_id,kind) DO UPDATE SET v=excluded.v,t=excluded.t').bind(uid, kind, v - Math.max(0, need), now).run();
    return true;
  } catch (e) { return true; }   // lỗi CSDL → không chặn oan
}
async function svFlag(env, uid, cid, what, old, nw, lim) {
  try { await env.DB.prepare('INSERT INTO tk_ach(user_id,k,t,what,old,nw,lim) VALUES(?,?,?,?,?,?,?)').bind(uid, 'sv:' + cid, Date.now(), what, old, nw, lim).run(); } catch (e) {}
}
const svSum = (o) => { let n = 0; if (o && typeof o === 'object') for (const i of Object.keys(o)) n += Math.max(0, svNum(o[i])); return n; };
const svInv = (S) => svSum(S.stones) + svSum(S.sao);   // tổng đá nâng cấp + sao pha lê đang có
async function svGr(env, uid) { const r = await env.DB.prepare('SELECT g FROM tk_svg WHERE user_id=?').bind(uid).first(); return r ? svNum(r.g) : 0; }
async function svGrant(env, uid, n) {   // ghi nhận số đá/sao máy chủ vừa cấp (để lúc lưu biết phần tăng nào là hợp lệ)
  if (!(n > 0)) return;
  await env.DB.prepare('INSERT INTO tk_svg(user_id,g) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET g=g+?').bind(uid, n, n).run();
}
// ghi nhận số rương (boss / trắng / vòng quay) máy chủ vừa cấp → lúc lưu, số rương trong save chỉ được tăng đúng bằng phần này
async function svBalAdd(env, uid, c, wt, v) {
  if (!(c > 0 || wt > 0 || v > 0)) return;
  try {
    await ensureSv(env);
    await env.DB.prepare('INSERT INTO tk_svbal(user_id,ac,aw,av) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET ac=ac+?,aw=aw+?,av=av+?').bind(uid, c, wt, v, c, wt, v).run();
  } catch (e) { /* không chặn thưởng */ }
}
function svCid(outer) {
  try { const c = JSON.parse(outer['mp-chars'] || 'null'); if (c && c.active) return String(c.active).slice(0, 40); } catch (e) {}
  return 'main';
}

/* ── công thức tiềm năng: khớp statCost / upgradeStat trong game ── */
function svBon(S, k) {
  const g = (o) => (o && typeof o === 'object' ? svNum(o[k]) : 0);
  return { eq: g(S._equipBonus), sao: g(S._saoBonus), mt: g(S._mtBonus), wc: g(S._wcBonus) };
}

/* ── [MÁY CHỦ TỰ TÍNH THƯỞNG TRANG BỊ / SAO] khớp STAT · scaledSt · upSt (rèn đồ) và SAO · apply (sao pha lê) trong game ──
   Trước đây _equipBonus / _saoBonus do máy khách ghi nên kẻ sửa file lưu có thể cộng thêm vào chỉ số RỒI khai khống thưởng cùng số đó để sổ cái vẫn "khớp".
   Giờ máy chủ tính lại thưởng từ danh sách trang bị + sao đang mặc; số máy khách khai KHÔNG được vượt số máy chủ tính (chỉ so mức trần: thưởng khai thấp hơn thì phần "tự cộng" tăng lên và sổ cái cũ đã bắt). */
const SV_EQ_ARMOR = [25, 50, 100, 200, 300, 400, 500, 600, 700, 1000, 1100, 1200, 1300, 1500, 1800];
const SV_EQ_STAT = {
  ao: (i) => ({ armor: SV_EQ_ARMOR[i - 1] }), quan: (i) => ({ hp: 50 * Math.pow(2, i - 1) }), giay: (i) => ({ mp: 50 * Math.pow(2, i - 1) }), vuKhi: (i) => ({ atk: 3 * Math.pow(2, i - 1) }),
  lenhBai: (i) => ({ evasion: i }), nhan: (i) => ({ crit: i }), ngocBoi: (i) => ({ mpRegen: 50 * i * i }), gangTay: (i) => ({ precision: i }),
  dayChuyen: (i) => ({ hpRegen: 50 * i * i }), hoPhu: (i) => ({ armorBreak: SV_EQ_ARMOR[i - 1] }),
};
const SV_EQ_MAXT = 15, SV_EQ_UPG = 0.1, SV_EQ_QCAP = 0.5, SV_EQ_PCT = { crit: 1, evasion: 1, precision: 1 };
function svEqScaled(st, q, id, lv) {   // scaledSt
  q = q && q > 1 ? q : 1;
  if (q === 1) return st;
  const f = Math.min(1, q - 1), nx = lv < SV_EQ_MAXT + 1 ? SV_EQ_STAT[id](lv + 1) : null, pv = lv > 1 ? SV_EQ_STAT[id](lv - 1) : null, o = {};
  for (const k in st) {
    let n = nx ? +nx[k] : NaN;
    if (!isFinite(n) || n <= st[k]) { const d = pv && isFinite(pv[k]) && pv[k] < st[k] ? st[k] - pv[k] : Math.max(1, st[k] * 0.5); n = st[k] + d; }
    o[k] = Math.round(st[k] + (n - st[k]) * SV_EQ_QCAP * f);
  }
  return o;
}
function svEqBonus(S) {   // thưởng từ trang bị đang mặc, theo từng chỉ số
  const out = {}, eq = sv2Obj(S.equip), eU = sv2Obj(S.equipU), eR = sv2Obj(S.equipR), eQ = sv2Obj(S.equipQ);
  for (const id of SV.cats) {
    const lv = Math.floor(svNum(eq[id]));
    if (lv < 1 || lv > SV_EQ_MAXT) continue;
    let st = svEqScaled(SV_EQ_STAT[id](lv), svNum(eQ[id]), id, lv);
    const u = Math.max(0, Math.min(SV.upgMax, Math.floor(svNum(eU[id])))), r = Math.max(0, Math.min(SV.star.length, Math.floor(svNum(eR[id]))));
    if (u || r) { const m = Math.pow(1 + SV_EQ_UPG, u), o = {}; for (const k in st) { const v = st[k] * m; o[k] = SV_EQ_PCT[k] ? Math.round(v * 10) / 10 : Math.round(v); } st = o; }
    for (const k in st) out[k] = (out[k] || 0) + st[k];
  }
  return out;
}
const SV_SAO = [   // khớp SAO trong game: t = loại (flat cộng thẳng · pct % chỉ số hiện có, tối thiểu min · sp hiệu ứng đặc biệt, không cộng chỉ số)
  { t: 'sp' }, { t: 'pct', k: 'mp', v: 5, min: 50 }, { t: 'pct', k: 'hp', v: 5, min: 50 }, { t: 'sp' }, { t: 'flat', k: 'crit', v: 3 },
  { t: 'pct', k: 'atk', v: 3, min: 3 }, { t: 'flat', k: 'critRes', v: 3 }, { t: 'sp' }, { t: 'sp' }, { t: 'sp' },
];
// số sao đang ép trên đồ ĐANG MẶC, theo từng loại (1..10)
function svSaoCount(S) {
  const cnt = {}, eq = sv2Obj(S.equip), es = sv2Obj(S.equipS), eR = sv2Obj(S.equipR);
  for (const id of SV.cats) {
    if (!(svNum(eq[id]) > 0)) continue;
    const u = saoUnpack(es[id]), H = Math.min(SAO_MAXH, u.holes + Math.max(0, Math.floor(svNum(eR[id]))));
    for (const x of u.g.slice(0, H)) if (x >= 1 && x <= 10) cnt[x] = (cnt[x] || 0) + 1;
  }
  return cnt;
}
/* Mức TRẦN thưởng sao cho chỉ số k. pre = giá trị chỉ số lúc game tính phần %: đã gồm gốc + trang bị + rương trắng, chưa gồm sao / thú cưỡi.
   Lấy pre từ chính bản lưu (S[k] trừ thưởng sao / thú cưỡi đã khai) rồi nới thêm phần % trên mốc ấy → kẻ khai khống thưởng sao không làm trần nhích theo,
   vì thưởng sao khai khống bị trừ ra khỏi pre cùng lúc. */
function svSaoCap(S, k, cnt) {
  const def = k === 'hp' || k === 'mp' ? 200 : k === 'atk' ? 10 : 0;
  const pre = (S[k] == null ? def : svNum(S[k])) - svNum(sv2Obj(S._saoBonus)[k]) - svNum(sv2Obj(S._mtBonus)[k]);
  let cap = 0;
  for (const x of Object.keys(cnt)) {
    const d = SV_SAO[x - 1], n = cnt[x];
    if (d.t === 'flat' && d.k === k) cap += d.v * n;
    else if (d.t === 'pct' && d.k === k) cap += Math.max(d.min * n, Math.round(Math.max(0, pre) * d.v * n / 100));
  }
  return cap;
}
function svStatCost(S, k) {
  if (k === 'hp' || k === 'mp') return 220 + Math.max(0, ((svNum(S[k]) || 200) - 200) / 20) * 20;
  if (k === 'atk') return 400 + Math.max(0, (svNum(S.atk) || 10) - 10) * 40;
  if (k === 'crit' || k === 'armor' || k === 'critRes') {
    const b = svBon(S, k);
    const lv = Math.floor(Math.max(0, Math.round(((svNum(S[k]) || 0) - b.eq - b.sao - b.mt) * 10) / 10) + 1e-9);
    return Math.round(500000 * Math.pow(2, lv) / 10);
  }
  if (k === 'precision' || k === 'evasion' || k === 'armorBreak') return 100000;
  if (k === 'block' || k === 'blockBreak') return 50000;
  return 0;
}
// chạy n lần cộng điểm trên S (sửa tại chỗ) → {done,cost,d,why}
function svStatRun(S, k, n) {
  let done = 0, cost = 0, why = '';
  const before = svNum(S[k]);
  for (let i = 0; i < n; i++) {
    const b = svBon(S, k);
    const bb = (k === 'armor' ? b.eq + b.sao : 0) + b.wc + b.mt;
    const def = k === 'hp' || k === 'mp' ? 200 : k === 'atk' ? 10 : 0;
    const v = (S[k] == null ? def : svNum(S[k])) - bb, mx = SV.statMax[k];
    if (v >= mx) { why = 'max'; break; }
    const c = svStatCost(S, k);
    if (svNum(S.tn) < c) { why = 'tn'; break; }
    S.tn = svNum(S.tn) - c;
    if (k === 'hp' || k === 'mp') S[k] = bb + Math.min(mx, v + 20);
    else if (SV.dec[k]) S[k] = bb + Math.min(mx, Math.round((v + 0.1) * 10) / 10);
    else S[k] = bb + Math.min(mx, v + 1);
    done++; cost += c;
  }
  return { done, cost, d: Math.round((svNum(S[k]) - before) * 10) / 10, why };
}

// sửa bản lưu NHÂN VẬT ĐANG CHƠI trên máy chủ (khóa lạc quan theo cột updated, thử lại tối đa 4 lần)
async function svEdit(env, uid, fn) {
  await ensureSv(env);
  for (let i = 0; i < 4; i++) {
    const sv = await env.DB.prepare('SELECT data,updated FROM tk_saves WHERE user_id=?').bind(uid).first();
    if (!sv) return { err: 'Chưa có dữ liệu nhân vật trên máy chủ' };
    const t = await unpackSave(sv.data);
    if (!t) return { err: 'Dữ liệu nhân vật lỗi' };
    let o, S;
    try { o = JSON.parse(t); S = JSON.parse(o['chibi-rpg'] || 'null'); } catch (e) { return { err: 'Dữ liệu nhân vật lỗi' }; }
    if (!S || typeof S !== 'object') return { err: 'Chưa có nhân vật' };
    const cid = svCid(o);
    const led = await env.DB.prepare('SELECT ver,spent,sm,t FROM tk_sv WHERE user_id=? AND cid=?').bind(uid, cid).first();
    const sm0 = svNum(S.sm), inv0 = svInv(S), gr0 = led ? 0 : await svGr(env, uid);
    const res = await fn(S, cid, led);
    if (!res || res.err || !res.changed) return res || { err: 'Lỗi máy chủ' };
    const ver = (led ? led.ver : 0) + 1;
    S.svV = ver;
    o['chibi-rpg'] = JSON.stringify(S);
    const packed = await packSave(JSON.stringify(o));
    const now = Date.now();
    const u = await env.DB.prepare('UPDATE tk_saves SET data=?,updated=? WHERE user_id=? AND updated=?').bind(packed, Math.max(now, (sv.updated || 0) + 1), uid, sv.updated).run();
    if (u && u.meta && u.meta.changes > 0) {
      // chỉ nâng phiên bản + cộng dồn TN đã tiêu; KHÔNG dời mốc Sức mạnh/đá (để gọi lệnh liên tục không làm mới hạn mức)
      await env.DB.prepare('INSERT INTO tk_sv(user_id,cid,ver,spent,sm,t,stn,gr) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(user_id,cid) DO UPDATE SET ver=excluded.ver,spent=spent+?')
        .bind(uid, cid, ver, res.spent || 0, sm0, now, inv0, gr0, res.spent || 0).run();
      if (res.grant) await svGrant(env, uid, res.grant);
      if (typeof res.after === 'function') await res.after();
      return { ...res, svV: ver, st: svSnap(S) };   // [MÁY CHỦ CẤP] số dư chuẩn sau lệnh — máy khách chép đúng số này
    }
  }
  return { err: 'Máy chủ đang bận, hãy thử lại' };
}

async function svStat(b, me, env) {
  const k = String(b.k || '');
  if (!(k in SV.statMax)) return J({ ok: false, err: 'Chỉ số không hợp lệ' });
  const n = rwInt(b.n, 1, SV.stepMax);
  const now = Date.now();
  const r = await svEdit(env, me.id, async (S, cid, led) => {
    // chống sửa tiềm năng: tiềm năng đang có + đã tiêu (máy chủ ghi) không thể vượt tổng Sức mạnh kiếm được (S.sm tăng đúng bằng TN mỗi đòn đánh)
    const spent = led ? svNum(led.spent) : 0, slack = svEnv(env, 'SV_TN_SLACK', SV.tnSlack);
    if (svNum(S.tn) < 0 || svNum(S.tn) + spent > svNum(S.sm) + slack) {
      await svFlag(env, me.id, cid, 'tn_over', spent, svNum(S.tn), svNum(S.sm) + slack);
      if (svBlock(env)) return { err: 'Tiềm năng bất thường, hãy đăng nhập lại' };
    }
    const x = svStatRun(S, k, n);
    if (!x.done) return { err: x.why === 'max' ? 'Chỉ số đã đạt tối đa' : 'Không đủ tiềm năng' };
    return { changed: true, spent: x.cost, ok: true, k, done: x.done, cost: x.cost, d: x.d, v: S[k], tn: S.tn };
  });
  if (r.err) return J({ ok: false, err: r.err });
  r.ok = true; delete r.changed; delete r.spent;
  return J(r);
}

async function svEquip(b, me, env) {
  const id = String(b.id || '');
  if (!SV.cats.includes(id)) return J({ ok: false, err: 'Trang bị không hợp lệ' });
  const star = b.kind === 'star';
  const n = 1; // mỗi lần đập chỉ 1 lần (đã bỏ x10 / x100)
  const r = await svEdit(env, me.id, async (S) => {
    for (const f of ['equip', 'equipU', 'equipR', 'stones']) if (!S[f] || typeof S[f] !== 'object') S[f] = {};
    if (!(svNum(S.equip[id]) > 0)) return { err: 'Chưa mặc trang bị này' };
    let done = 0, ok = false, why = '';
    const sp = { gold: 0, gem: 0, stone: 0 };
    for (let i = 0; i < n; i++) {
      let p;
      if (star) {
        const rr = Math.floor(svNum(S.equipR[id]));
        if (rr >= SV.star.length) { why = 'Đã đạt ★' + SV.star.length + ' tối đa'; break; }
        const t = SV.star[rr];
        if (svNum(S.gold) < t.g || (t.gem && svNum(S.gem) < t.gem)) { why = 'Không đủ nguyên liệu'; break; }
        S.gold = svNum(S.gold) - t.g; sp.gold += t.g;
        if (t.gem) { S.gem = svNum(S.gem) - t.gem; sp.gem += t.gem; }
        p = t.p;
        done++;
        if (rwR() * 100 < p) { S.equipR[id] = rr + 1; ok = true; break; }
      } else {
        const cu = Math.floor(svNum(S.equipU[id]));
        if (cu >= SV.upgMax) { why = 'Đã đạt cấp tối đa +' + SV.upgMax; break; }
        const need = cu + 1, have = Math.floor(svNum(S.stones[id]));
        if (have < need) { why = 'Không đủ nguyên liệu'; break; }
        S.stones[id] = have - need; sp.stone += need;
        p = SV.upgRate[cu];
        done++;
        if (rwR() * 100 < p) { S.equipU[id] = cu + 1; ok = true; break; }
      }
    }
    if (!done) return { err: why || 'Không đủ nguyên liệu' };
    return { changed: true, ok, done, sp, u: Math.floor(svNum(S.equipU[id])), r: Math.floor(svNum(S.equipR[id])) };
  });
  if (r.err) return J({ ok: false, err: r.err });
  delete r.changed;
  await svNvAdd(env, me.id, 'up', r.u, true); await svNvAdd(env, me.id, 'star', r.r, true);
  return J({ ...r, ok: true, success: !!r.ok });
}


// [VỊ TRÍ BÃI QUÁI] 68 bãi quái của map 34 tỉnh: [cấp, x, y, rx, ry, rot, p1, p2, w1, w2] — trích từ chính game (cố định, sinh từ hạt giống). Máy chủ dùng để kiểm tra người khai hạ quái cấp L có thật sự đang đứng ở bãi cấp L.
// Nếu sau này đổi cách sinh bãi trong game (RADS, SEPV, rng(424242), shp...) thì phải trích lại bảng này.
const SV_BAI = [[1,33045.1,144618.2,290.8,176.5,-0.6996,2.1428,4.2235,0.1526,0.1094],[2,31665.7,144650.7,290.9,254.5,-0.7678,1.9547,2.4173,0.1668,0.0835],[3,38977.3,136300.6,290.9,242.5,0.764,1.7667,0.6111,0.181,0.1576],[4,37597.4,136295.4,290.9,230.5,0.6959,1.5786,5.0849,0.1952,0.1316],[5,41990.4,134637.5,291.0,218.5,0.6277,1.3906,3.2787,0.2094,0.1057],[6,40611.0,134665.5,291.0,206.6,0.5595,1.2025,1.4725,0.2236,0.1798],[7,33986.7,133652.5,291.1,194.6,0.4914,1.0145,5.9463,0.2378,0.1538],[8,32607.4,133634.9,291.1,182.6,0.4232,0.8264,4.1401,0.252,0.1279],[9,37753.1,131693.7,291.1,170.6,0.3551,0.6383,2.3339,0.1263,0.102],[10,36374.2,131734.7,291.2,248.6,0.2869,0.4503,0.5277,0.1405,0.176],[11,47639.8,128948.0,291.2,236.7,0.2187,0.2622,5.0014,0.1547,0.1501],[12,46260.1,128950.4,291.2,224.7,0.1506,0.0742,3.1952,0.1689,0.1241],[13,51406.3,125818.1,291.3,212.7,0.0824,6.1661,1.389,0.1831,0.0982],[14,50027.0,125852.7,291.3,200.7,0.0142,5.9781,5.8628,0.1973,0.1723],[15,42461.2,124357.7,291.4,188.8,-0.0539,5.79,4.0566,0.2115,0.1463],[16,41081.8,124334.0,291.4,176.8,-0.1221,5.602,2.2504,0.2257,0.1204],[17,64023.8,117595.6,291.4,254.8,-0.1903,5.4139,0.4442,0.2399,0.0945],[18,62644.1,117584.5,291.5,242.8,-0.2584,5.2258,4.918,0.2541,0.1685],[19,70049.1,114050.0,291.5,230.8,-0.3266,5.0378,3.1118,0.1283,0.1426],[20,68671.4,114113.6,291.5,218.9,-0.3948,4.8497,1.3056,0.1426,0.1167],[21,60351.1,110472.6,291.6,206.9,-0.4629,4.6617,5.7794,0.1568,0.0907],[22,58971.6,110459.3,291.6,194.9,-0.5311,4.4736,3.9732,0.171,0.1648],[23,70237.4,99415.0,291.7,182.9,-0.5993,4.2856,2.167,0.1852,0.1389],[24,68859.8,99350.9,291.7,170.9,-0.6674,4.0975,0.3608,0.1994,0.1129],[25,67130.4,86440.2,291.7,249.0,-0.7356,3.9095,4.8346,0.2136,0.087],[26,65751.8,86435.9,291.8,237.0,0.7962,3.7214,3.0284,0.2278,0.1611],[27,61293.1,77364.5,291.8,225.0,0.7281,3.5333,1.2222,0.242,0.1351],[28,59913.3,77365.8,291.8,213.0,0.6599,3.3453,5.696,0.2562,0.1092],[29,56020.2,73336.5,291.9,201.0,0.5918,3.1572,3.8898,0.1304,0.0833],[30,54640.3,73335.1,291.9,189.1,0.5236,2.9692,2.0836,0.1446,0.1573],[31,45285.6,63141.3,292.0,177.1,0.4554,2.7811,0.2774,0.1588,0.1314],[32,43907.4,63197.1,292.0,255.1,0.3873,2.5931,4.7512,0.1731,0.1054],[33,40107.2,54936.9,292.0,243.1,0.3191,2.405,2.9449,0.1873,0.1795],[34,38727.3,54922.8,292.1,231.1,0.2509,2.217,1.1387,0.2015,0.1536],[35,36811.0,51428.8,292.1,219.2,0.1828,2.0289,5.6125,0.2157,0.1276],[36,35432.4,51378.7,292.1,207.2,0.1146,1.8408,3.8063,0.2299,0.1017],[37,38223.6,40163.9,292.2,195.2,0.0464,1.6528,2.0001,0.2441,0.1758],[38,36844.0,40150.3,292.2,183.2,-0.0217,1.4647,0.1939,0.2583,0.1498],[39,40766.2,36240.7,292.3,171.3,-0.0899,1.2767,4.6677,0.1325,0.1239],[40,39387.2,36261.4,292.3,249.3,-0.1581,1.0886,2.8615,0.1467,0.098],[41,42931.8,32595.2,292.3,237.3,-0.2262,0.9006,1.0553,0.1609,0.172],[42,41552.8,32579.2,292.4,225.3,-0.2944,0.7125,5.5291,0.1751,0.1461],[43,47451.7,30255.8,292.4,213.3,-0.3626,0.5245,3.7229,0.1893,0.1202],[44,46071.8,30246.8,292.4,201.4,-0.4307,0.3364,1.9167,0.2036,0.0942],[45,39636.4,28590.8,292.5,189.4,-0.4989,0.1483,0.1105,0.2178,0.1683],[46,38256.9,28615.6,292.5,177.4,-0.5671,6.2403,4.5843,0.232,0.1424],[47,50935.2,28380.8,292.6,255.4,-0.6352,6.0522,2.7781,0.2462,0.1164],[48,49556.6,28363.8,292.6,243.4,-0.7034,5.8642,0.9719,0.1204,0.0905],[49,42649.2,27041.3,292.6,231.5,-0.7715,5.6761,5.4457,0.1346,0.1646],[50,41270.0,27003.6,292.7,219.5,0.7603,5.4881,3.6395,0.1488,0.1386],[51,35398.5,25730.8,292.7,207.5,0.6921,5.3,1.8333,0.163,0.1127],[52,34020.2,25719.8,292.7,195.5,0.624,5.112,0.0271,0.1772,0.0868],[53,21368.8,25674.8,292.8,183.5,0.5558,4.9239,4.5009,0.1914,0.1608],[54,19989.6,25640.4,292.8,171.6,0.4876,4.7358,2.6946,0.2056,0.1349],[55,14212.6,24949.3,292.9,249.6,0.4195,4.5478,0.8884,0.2199,0.1089],[56,12833.2,24964.2,292.9,237.6,0.3513,4.3597,5.3622,0.2341,0.083],[57,39447.8,23124.2,292.9,225.6,0.2831,4.1717,3.556,0.2483,0.1571],[58,38068.1,23108.2,293.0,213.6,0.215,3.9836,1.7498,0.1225,0.1311],[59,47639.1,22006.1,293.0,201.7,0.1468,3.7956,6.2236,0.1367,0.1052],[60,46260.0,22028.8,293.0,189.7,0.0786,3.6075,4.4174,0.1509,0.1793],[61,20803.9,15747.0,293.1,177.7,0.0105,3.4195,2.6112,0.1651,0.1533],[62,19425.1,15738.8,293.1,255.7,-0.0577,3.2314,0.805,0.1793,0.1274],[63,17131.4,15154.9,293.2,243.8,-0.1259,3.0434,5.2788,0.1935,0.1015],[64,15752.7,15153.5,293.2,231.8,-0.194,2.8553,3.4726,0.2077,0.1755],[65,31161.4,12709.0,293.2,219.8,-0.2622,2.6672,1.6664,0.2219,0.1496],[66,29782.2,12745.5,293.3,207.8,-0.3303,2.4792,6.1402,0.2361,0.1237],[67,43402.6,12546.2,293.3,195.8,-0.3985,2.2911,4.334,0.2504,0.0977],[68,42023.5,12561.6,293.4,183.9,-0.4667,2.1031,2.5278,0.1246,0.1718]];
const SV_BAI_BY_L = {}; for (const r of SV_BAI) SV_BAI_BY_L[r[0]] = { x: r[1], y: r[2], rx: r[3], ry: r[4], rot: r[5], p1: r[6], p2: r[7], w1: r[8], w2: r[9] };
// [VÒNG BO] số tỉnh tối thiểu phải mở (S.nvq.o) mới đặt chân tới được bãi cấp L (L=1..68) — tính từ đúng luật vòng bo của game: giới hạn = tỉnh xa nhất đang mở + 640px về phía Bắc.
const SV_BAI_MINO = [0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13,14,14,15,15,16,16,17,17,18,18,19,19,20,20,21,21,22,22,23,23,23,23,25,25,26,26,26,26,26,26,29,29,30,30,31,31,31,31,33,33,33,33];
// số tỉnh tối đa mà Sức mạnh cho phép mở: mở tỉnh thứ o+1 cần Sức mạnh >= round(o × TỔNG / 33) (TỔNG mặc định 4e10 như NV_TOTAL của game; đổi bằng biến SV_NV_TOTAL, game tự lấy theo qua /config)
function svOpenBySm(sm, total) { let o = 1; while (o < 34 && sm >= Math.round(o * total / 33)) o++; return o; }
function svBaiOK(L, x, y) {   // (x,y) nằm trong bãi cấp L (nới 1,7 lần: quái bị đẩy ra tối đa ~1,25 lần bãi rồi tự quay về)
  const b = SV_BAI_BY_L[L]; x = Number(x); y = Number(y);
  if (!b || !Number.isFinite(x) || !Number.isFinite(y)) return false;
  const dx = x - b.x, dy = y - b.y, cs = Math.cos(b.rot), sn = Math.sin(b.rot), u = (dx * cs + dy * sn) / b.rx, v = (-dx * sn + dy * cs) / b.ry, th = Math.atan2(v, u);
  return Math.hypot(u, v) <= (1 + b.w1 * Math.sin(2 * th + b.p1) + b.w2 * Math.sin(3 * th + b.p2)) * 1.7;
}
// [SỔ MỞ TỈNH] máy chủ tự giữ số tỉnh đã duyệt (o) và số quái đã xác minh (k). Chỉ tăng o khi đủ: Sức mạnh, số quái nhiệm vụ 'Hạ quái' của mốc, và có lãnh địa ở mốc 2.
// SV_NV_KILLK = tỉ lệ số quái phải được máy chủ xác minh so với nhiệm vụ (mặc định 0.5, chừa cho quái hạ ở map khác / báo cáo bị mất mạng).
// Tài khoản tạo TRƯỚC khi bật sổ này được công nhận số tỉnh đang có (không bắt cày lại); tài khoản tạo sau bắt đầu từ 1 tỉnh.
function svNvTasks(i){var T=[],r=100*i;
 T.push({t:'k',m:Math.round(30+6*i*i+20*i),r:r});
 var st=Math.min(5,i<=6?2:i<=14?3:i<=24?4:5),du=Math.min(40,Math.round(3+i*1.5)),go=200*i*(i+1);
 var E={duel:{t:'duel',m:du,r:r},star:{t:'star',m:st,r:r},g:{t:'g',m:go,r:r}};
 if(i===2)T.push({t:'guild',m:1,r:r});
 var e1=i%3===0?'duel':i%3===1?'star':'g',e2=e1==='g'?'duel':'g';
 if(i<12){T.push(E[e1]);if(i!==2)T.push(E[e2]);if(i>=6){var e3=(e1==='star'||e2==='star')?'duel':'star';if(E[e3]&&T.every(function(x){return x.t!==e3}))T.push(E[e3])}}
 else{T.push(E[e1==='g'?'star':e1]);
  var H=['bhs','pboss','kn','bts'],h1=H[i%4],h2=H[(i+2)%4];
  var mk=function(t){return {t:t,m:t==='kn'?1000:t==='bhs'||t==='bts'?Math.max(1,Math.round((i-8)/4)):Math.max(1,Math.round((i-8)/3)),r:r}};
  if(i<18&&!(i%2)){T.push({t:'iboss',m:Math.max(1,i-10),r:r})}else T.push(mk(h1));
  if(i>=18)T.push(mk(h2));
 }
 var up={t:'up',m:Math.min(5,i<=4?1:i<=8?2:i<=14?3:i<=22?4:5),r:r};/* nâng cấp trang bị: chỉ +1..+5 (các cấp sau quá khó) */
 if(i<12){if(T.length<4)T.splice(1,0,up);else T[3]=up}else if(i%2===1&&T.length>1)T[1]=up;
/* tiêu vàng: mốc 2,5,8,… (5 tr, tăng dần) · tiêu ngọc xanh: mốc 7,10,13,… (100 ngọc, tăng dần) — cách vài mốc mới có 1 lần cho đỡ lặp */
 var sp=(i>=2&&(i-2)%3===0)?{t:'sg',m:Math.round(5e6*Math.pow(1.7,(i-2)/3)/1e5)*1e5,r:r}:(i>=7&&(i-7)%3===0)?{t:'sgem',m:Math.round(100*Math.pow(1.5,(i-7)/3)/50)*50,r:r}:null;
 if(sp){var gi=T.findIndex(function(x){return x.t==='g'}),ix=gi;if(ix<1){for(var z=T.length-1;z>=1;z--){if(/^(duel|star|up)$/.test(T[z].t)){ix=z;break}}}if(ix>=1)T[ix]=sp;else if(T.length<4)T.push(sp)}
 /* [v192] mốc 1 (người chơi đang tiến tới ~200tr Sức mạnh để vào đảo): thêm 2 nhiệm vụ cuối — hạ 1 boss Hoàng Sa, rồi hạ 1 boss Trường Sa (phải hạ gục boss mới tính) */
 if(i===1){T=T.slice(0,4);T.push({t:'bhs',m:1,r:r});T.push({t:'bts',m:1,r:r});return T}
 return T.slice(0,4)}
// bộ đếm nhiệm vụ do MÁY CHỦ tự ghi (mode 'max' = mốc cao nhất từng đạt)
async function svNvAdd(env, uid, t, v, max) {
  try {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_nvc(user_id INTEGER,t TEXT,v REAL,PRIMARY KEY(user_id,t))').run();
    await env.DB.prepare('INSERT INTO tk_nvc(user_id,t,v) VALUES(?,?,?) ON CONFLICT(user_id,t) DO UPDATE SET v=' + (max ? 'MAX(v,excluded.v)' : 'v+excluded.v')).bind(uid, t, v).run();
  } catch (e) { console.error('svNvAdd', e && e.message); }
}
async function svNvLoad(env, uid, saveO, oSm, now, S, out) {
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_nvc(user_id INTEGER,t TEXT,v REAL,PRIMARY KEY(user_id,t))').run();
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_nvq(user_id INTEGER PRIMARY KEY,o INTEGER NOT NULL DEFAULT 1,k REAL NOT NULL DEFAULT 0)').run();
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_nvmeta(id INTEGER PRIMARY KEY,since INTEGER NOT NULL)').run();
  await env.DB.prepare('INSERT OR IGNORE INTO tk_nvmeta(id,since) VALUES(1,?)').bind(now).run();
  let r = await env.DB.prepare('SELECT o,k FROM tk_nvq WHERE user_id=?').bind(uid).first();
  if (!r) {
    const m = await env.DB.prepare('SELECT since FROM tk_nvmeta WHERE id=1').first();
    const a = await env.DB.prepare('SELECT created FROM tk_accounts WHERE id=?').bind(uid).first();
    const old = false;   // game chưa phát hành: không công nhận tiến độ từ bản lưu
    await env.DB.prepare('INSERT OR IGNORE INTO tk_nvq(user_id,o,k) VALUES(?,?,0)').bind(uid, old ? Math.max(1, Math.min(saveO, oSm)) : 1).run();
    if (old && S) {   // người chơi cũ: công nhận mốc nâng cấp / đúc sao đã đạt
      const top1 = (x) => Math.max(0, ...Object.values(x && typeof x === 'object' ? x : {}).map(svNum));
      await svNvAdd(env, uid, 'up', Math.min(10, top1(S.equip)), true); await svNvAdd(env, uid, 'star', Math.min(5, top1(S.equipR)), true);
    }
    r = await env.DB.prepare('SELECT o,k FROM tk_nvq WHERE user_id=?').bind(uid).first();
  }
  let o = Math.max(1, Math.floor(svNum(r.o)) || 1), k = svNum(r.k), used = 0;
  const o0 = o, kk = svEnv(env, 'SV_NV_KILLK', 0.5), top = Math.min(34, oSm), c = {}, use = {};
  for (const x of (await env.DB.prepare('SELECT t,v FROM tk_nvc WHERE user_id=?').bind(uid).all()).results) c[x.t] = svNum(x.v);
  const inGuild = !!(await env.DB.prepare('SELECT 1 AS x FROM tk_gmem WHERE user_id=?').bind(uid).first());
  const NAME = { k: 'hạ quái', kn: 'quái vùng mới', duel: 'thắng PK', pboss: 'boss tỉnh', iboss: 'boss đảo', bhs: 'boss Hoàng Sa', bts: 'boss Trường Sa', up: 'nâng cấp +', star: 'đúc sao', guild: 'lãnh địa' };
  let miss = [], gold = 0;
  while (o < 34) {
    miss = []; const take = {};
    for (const q of svNvTasks(o)) {
      if (!NAME[q.t]) continue;   // tiêu vàng / kiếm vàng / tiêu ngọc: máy chủ chưa có nguồn để xác minh
      const need = q.t === 'k' || q.t === 'kn' ? Math.ceil(q.m * kk) : q.m;
      const keep = q.t === 'up' || q.t === 'star';
      const have = q.t === 'guild' ? (inGuild ? 1 : 0) : q.t === 'k' ? k - (use.k || 0) : (c[q.t] || 0) - (use[q.t] || 0);
      if (have < need) miss.push(NAME[q.t] + ' ' + Math.max(0, Math.floor(have)) + '/' + need);
      else if (!keep && q.t !== 'guild') take[q.t] = need;
    }
    if (o >= top || miss.length) break;
    for (const t in take) use[t] = (use[t] || 0) + take[t];
    o++;
  }
  if (o > o0) {
    const u = await env.DB.prepare('UPDATE tk_nvq SET o=?,k=MAX(0,k-?) WHERE user_id=? AND o=?').bind(o, use.k || 0, uid, o0).run();
    if (u.meta.changes > 0) {
      for (const t in use) if (t !== 'k') await svNvAdd(env, uid, t, -use[t]);
      for (let i = o0; i < o; i++) gold += svNvTasks(i).length * 100 * i;   // thưởng nhiệm vụ do máy chủ cấp
      await rwCredit(env, uid, 'gold', gold, 'nv');
    }
  }
  if (out) out.nv = { o, miss, gold };
  return o;
}

// [NHÓM 4] máy chủ tự tung vàng rơi khi hạ quái ở map 34 tỉnh. lv = { cấp quái: số con } do máy khách báo (kẹp 1..68, tổng ≤ số quái đã được duyệt)
/* [MÁY CHỦ TUNG TRANG BỊ RƠI TỪ QUÁI] khớp __vnDrop trong game: tỉ lệ VN_DROP, bậc = ⌈cấp quái/10⌉ (tối đa 15) rồi tụt dần theo VN_DROP_LOW, phẩm chất q, 1-3 lỗ sao hiếm.
   Máy khách không còn tự tung; máy chủ trả món đồ về, máy khách chỉ hiện ra đất để nhặt. */
function svEqRoll(env, L, gender) {
  const low = svEnv(env, 'SV_EQ_LOW', 0.5), qmax = svEnv(env, 'SV_EQ_QMAX', 1.5), pw = svEnv(env, 'SV_EQ_QPOW', 4);
  let t = Math.min(15, Math.max(1, Math.ceil(L / 10)));
  while (t > 1 && rwR() < low) t--;
  const id = RW_TYPES[rwI(RW_TYPES.length)], it = { id, lv: t };
  if (id === 'ao' || id === 'quan' || id === 'giay') it.g = gender === 'nu' ? 'nu' : 'nam';
  const q = Math.round((1 + (qmax - 1) * Math.pow(rwR(), pw)) * 1000) / 1000;
  if (q > 1) it.q = q;
  const r = rwR(), p3 = svEnv(env, 'SV_EQ_STAR3', 0.00001), p2 = svEnv(env, 'SV_EQ_STAR2', 0.0001), p1 = svEnv(env, 'SV_EQ_STAR1', 0.001);
  const sk = r < p3 ? 3 : r < p2 ? 2 : r < p1 ? 1 : 0;
  if (sk) it.s = sk;
  return it;
}
async function svEqGrant(env, uid, it) {
  try {
    await ensureSv(env);
    const now = Date.now();
    await env.DB.prepare('DELETE FROM tk_sveq WHERE user_id=? AND t<?').bind(uid, now - 2 * 3600e3).run();
    await env.DB.prepare('INSERT INTO tk_sveq(user_id,t,id,lv,q,s) VALUES(?,?,?,?,?,?)').bind(uid, now, String(it.id), Math.floor(svNum(it.lv)), svNum(it.q), svNum(it.s)).run();
  } catch (e) { console.error('[eqgrant]', e && e.message); }
}
async function svGoldRoll(env, uid, lv, maxN, now, dt, pl, ki, out) {
  if (!lv || typeof lv !== 'object' || !(maxN > 0)) return 0;
  const G = SV.vnGold;
  // [KHÓA VÀNG RƠI] khai sai vị trí bãi / khai vượt sức chứa bãi nhiều lần trong 24 giờ → máy chủ không tính vàng rơi từ quái của tài khoản đó cho đến khi các lần vi phạm trôi khỏi cửa sổ 24 giờ.
  // Người chơi thật không bao giờ gửi sai vị trí (đã thử 1.020/1.020 quái đúng bãi), nên chặn kiểu "thử dần để tìm ngưỡng lọt". SV_GOLD_LOCKN = số lần vi phạm để khóa (mặc định 3; đặt 0 để tắt).
  try {
    const lockN = env.SV_GOLD_LOCKN == null ? 3 : Number(env.SV_GOLD_LOCKN);
    if (lockN > 0) {
      const q = await env.DB.prepare("SELECT COUNT(*) AS n FROM tk_ach WHERE user_id=? AND k='sv:drop' AND t>? AND ((what LIKE 'gold_lvpos:%' AND old=1) OR (what LIKE 'gold_cap:%' AND nw-old>10) OR what LIKE 'gold_zone:%')").bind(uid, now - 86400000).first();
      if ((Number(q && q.n) || 0) >= lockN) {
        try {   // mỗi giờ ghi 1 dòng, tránh đầy bảng log
          const lk = await env.DB.prepare("SELECT 1 AS x FROM tk_ach WHERE user_id=? AND k='sv:drop' AND what='gold_locked' AND t>? LIMIT 1").bind(uid, now - 3600000).first();
          if (!lk) await svFlag(env, uid, 'drop', 'gold_locked', Number(q.n) || 0, lockN, lockN);
        } catch (e) { /* chỉ ghi log */ }
        return 0;
      }
    }
  } catch (e) { /* lỗi kiểm tra → không chặn người chơi */ }
  let S = null;
  try {
    const r = await env.DB.prepare('SELECT data FROM tk_saves WHERE user_id=?').bind(uid).first();
    const t = r && (await unpackSave(r.data));
    if (t) { const o = JSON.parse(t); S = JSON.parse(o['chibi-rpg'] || 'null'); }
  } catch (e) { S = null; }
  S = S && typeof S === 'object' ? S : {};
  // bùa + nội tại lấy từ SỔ CỦA MÁY CHỦ (tk_svfx), không đọc từ bản lưu của người chơi. Tài khoản chưa có sổ: lập sổ 1 lần từ bản lưu hiện có.
  let fx = await env.DB.prepare('SELECT gb,gr,nt FROM tk_svfx WHERE user_id=?').bind(uid).first();
  if (!fx) {
    const bu = S.bua && typeof S.bua === 'object' ? S.bua : {};
    fx = { gb: Math.min(svNum(bu.b_gold), now + 30 * 60000), gr: Math.min(svNum(bu.b_goldrate), now + 30 * 60000), nt: S.nt && Array.isArray(S.nt.v) ? Math.max(0, Math.min(G.ntMax, svNum(S.nt.v[8]))) : 0 };
    await env.DB.prepare('INSERT OR IGNORE INTO tk_svfx(user_id,gb,gr,nt) VALUES(?,?,?,?)').bind(uid, Math.floor(fx.gb), Math.floor(fx.gr), fx.nt).run();
  }
  if (svNum(fx.nt) < 0) {   // dòng sổ được lập bởi /sv/bua trước khi có nội tại: lấy mốc nội tại từ bản lưu hiện có (1 lần)
    fx.nt = S.nt && Array.isArray(S.nt.v) ? Math.max(0, Math.min(G.ntMax, svNum(S.nt.v[8]))) : 0;
    await env.DB.prepare('UPDATE tk_svfx SET nt=? WHERE user_id=? AND nt<0').bind(fx.nt, uid).run();
  }
  const buaGold = svNum(fx.gb) > now ? G.bua : 1, rate = G.p * (svNum(fx.gr) > now ? G.rateBua : 1);
  const nv = Math.max(0, Math.min(G.ntMax, svNum(fx.nt)));   // nội tại dòng "Vàng nhặt được": 50–150%
  // cấp quái tối đa được tính: quái cấp L đánh ATK(L) (20 → 55.000); người chơi có tổng HP quá thấp so với đó thì không thể đang cày cấp ấy
  const hpTot = Math.max(200, svNum(S.hp) || 200), hpK = svEnv(env, 'SV_GOLD_HPK', 5);
  let Lcap = 1; for (let L = 2; L <= G.lmax; L++) { if (20 + (55000 - 20) * (L - 1) / 67 <= hpTot * hpK) Lcap = L; else break; }
  let sp = 0;   // sao pha lê Vàng đang ép trên đồ ĐANG MẶC: +5% mỗi viên
  const eq = sv2Obj(S.equip), es = sv2Obj(S.equipS);
  for (const id of SV.cats) if (svNum(eq[id]) > 0) for (const gk of saoUnpack(es[id]).g) if (gk === G.saoK) sp += G.saoV;
  const goldM = (1 + nv / 100) * (1 + sp / 100);
  // ngân sách sát thương: hạ 1 quái cấp L cần HP(L) sát thương (khớp HP() trong game). Máy chủ chỉ tính số quái mà sức đánh của người chơi kịp hạ trong khoảng thời gian từ lần báo trước.
  const HPf = (L) => Math.round((60 + 36 * Math.pow(L, 1.75)) * (L > 20 ? 2.2 + 0.09 * (L - 20) : 1));
  let budget = Math.max(10, svNum(S.atk) || 10) * svEnv(env, 'SV_GOLD_DPSK', 80) * (Math.max(1, dt || 1) + 5);
  let left = Math.floor(maxN), total = 0;
  const oSm = svOpenBySm(Math.max(0, svNum(S.sm)), svEnv(env, 'SV_NV_TOTAL', 4e10));
  const saveO = Math.max(1, Math.floor(svNum(S.nvq && S.nvq.o)) || 1);
  let oNv = Math.min(saveO, oSm);   // lỗi CSDL → tạm chỉ kiểm tra Sức mạnh, không chặn oan
  try { oNv = await svNvLoad(env, uid, saveO, oSm, now, S, out); } catch (e) { console.error('svNvLoad', e && e.message); }
  const oEff = Math.max(1, Math.min(saveO, oSm, oNv));
  let nvKills = 0, nvNew = 0;
  const SVB = { cap: 15, rate: 15 / 8, gcap: 30 };   // sức chứa bãi, tốc độ sinh lại (con/giây), trần chung
  let bkt = {}, gb = SVB.gcap, gt = now, bktDirty = false, km = {};
  try {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_svbai(user_id INTEGER PRIMARY KEY,j TEXT NOT NULL DEFAULT \'{}\')').run();
    const r0 = await env.DB.prepare('SELECT j FROM tk_svbai WHERE user_id=?').bind(uid).first();
    const j0 = r0 && JSON.parse(r0.j || '{}');
    if (j0 && typeof j0 === 'object') { km = j0.m && typeof j0.m === 'object' ? j0.m : {}; bkt = j0.b && typeof j0.b === 'object' ? j0.b : {}; if (Array.isArray(j0.g)) { gb = Math.min(SVB.gcap, svNum(j0.g[0])); gt = svNum(j0.g[1]) || now; } }
  } catch (e) { bkt = {}; }
  // [TỪNG CON QUÁI] máy khách báo từng lần hạ theo mã quái [mã, tuổi_ms]. Mã quái = 20000 + cấp×100 + số thứ tự trong bãi (0..14) nên gắn thẳng với cấp thật. Mỗi con chỉ được tính 1 lần / 8 giây (đúng thời gian hồi sinh trong game).
  // Không gửi danh sách này (máy khách cũ hoặc cố ý bỏ) thì không được tính vàng; muốn tạm nới đặt SV_GOLD_KI=0.
  let lvE = lv;
  if (Array.isArray(ki)) {
    lvE = {};
    const lastK = km;
    for (const e of ki.slice(0, 200)) {
      if (!Array.isArray(e)) continue;
      const id = Math.floor(svNum(e[0])), L = Math.floor((id - 20000) / 100), ix = (id - 20000) % 100;
      if (!(L >= 1 && L <= G.lmax && ix >= 0 && ix < 15)) continue;
      const kt = now - Math.max(0, Math.min(20000, svNum(e[1])));
      if (kt < svNum(lastK[id]) + 7000) { try { await svFlag(env, uid, 'drop', 'gold_dupkill:' + L, 0, 1, 0); } catch (e2) { /* chỉ ghi log */ } continue; }   // con này vừa chết chưa đủ 8 giây
      lastK[id] = Math.max(svNum(lastK[id]), kt);
      lvE[L] = (lvE[L] | 0) + 1; bktDirty = true;
    }
    for (const id of Object.keys(lastK)) if (svNum(lastK[id]) < now - 60000) delete lastK[id];
  } else if (String(env.SV_GOLD_KI == null ? '1' : env.SV_GOLD_KI) !== '0') {
    lvE = {};
    try { await svFlag(env, uid, 'drop', 'gold_noki', 0, 0, 0); } catch (e) { /* chỉ ghi log */ }
  }
  const keys = Object.keys(lvE).slice(0, 80).sort((a, c) => Number(a) - Number(c));   // cấp thấp trước: khai cấp cao quá sức thì phần dư bị bỏ, không bị ăn mất phần cấp thấp
  for (const key of keys) {
    const L0 = Math.floor(Number(key)), n = Math.min(left, Math.max(0, Math.floor(svNum(lvE[key]))));
    if (!(L0 >= 1 && L0 <= G.lmax) || n <= 0) continue;
    // [VÒNG BO] chưa đủ điều kiện mở tỉnh chứa bãi cấp L thì không thể đứng ở đó → không tính vàng. Thiếu Sức mạnh = gian lận (tính vào khóa); chỉ do bản lưu chưa kịp cập nhật số tỉnh = chờ, không tính vào khóa.
    if (oEff < (SV_BAI_MINO[L0] || 99)) {
      const hard = oSm < (SV_BAI_MINO[L0] || 99);
      try { await svFlag(env, uid, 'drop', (hard ? 'gold_zone:' : 'gold_zonewait:') + L0, oEff, SV_BAI_MINO[L0] || 99, n); } catch (e) { /* chỉ ghi log */ }
      left -= n; continue;
    }
    // [VỊ TRÍ] khai hạ quái cấp L thì vị trí quái cuối cùng (pl[cấp]) phải nằm trong bãi cấp L. Sai vị trí = khai cấp cao hơn tỉnh mình đứng → bỏ phần đó (không tính vàng).
    // Không gửi pl (máy khách cũ hoặc cố ý bỏ) cũng không được tính vàng; muốn tạm nới cho máy khách cũ thì đặt SV_GOLD_POS=0 (chỉ ghi log).
    const pp = pl && typeof pl === 'object' && Array.isArray(pl[key]) ? pl[key] : null;
    if (!(pp && svBaiOK(L0, pp[0], pp[1]))) {
      try { await svFlag(env, uid, 'drop', 'gold_lvpos:' + L0, pp ? 1 : 0, n, 0); } catch (e) { /* chỉ ghi log */ }
      if (pp || String(env.SV_GOLD_POS == null ? '1' : env.SV_GOLD_POS) !== '0') { left -= n; continue; }
    }
    // [SỨC CHỨA BÃI] mỗi bãi chỉ có 15 con, hạ xong 8 giây mới sinh lại → 1 người chơi tối đa 15 + 1,875/giây ở 1 bãi; và 1 người chỉ đứng ở 1 chỗ nên tổng mọi bãi cũng bị 1 trần chung. Khai quá thì bỏ phần dư.
    let bk = bkt[L0] || [SVB.cap, now];
    bk = [Math.min(SVB.cap, bk[0] + Math.max(0, now - bk[1]) / 1000 * SVB.rate), now];
    gb = Math.min(SVB.gcap, gb + Math.max(0, now - gt) / 1000 * SVB.rate); gt = now;
    const nEff = Math.max(0, Math.min(n, Math.floor(bk[0]), Math.floor(gb)));
    if (nEff < n) { try { await svFlag(env, uid, 'drop', 'gold_cap:' + L0, nEff, n, nEff); } catch (e) { /* chỉ ghi log */ } }
    bk[0] -= nEff; gb -= nEff; bkt[L0] = bk; bktDirty = true;
    if (nEff <= 0) { left -= n; continue; }
    if (oEff >= 2 && SV_BAI_MINO[L0] === oEff) nvNew += nEff;
    nvKills += nEff;   // quái đã qua kiểm tra vòng bo + vị trí + sức chứa bãi → tính cho nhiệm vụ mở tỉnh
    const L = Math.min(L0, Lcap);   // khai cấp cao hơn khả năng thì chỉ được tính theo cấp tối đa hợp lý
    const nb = Math.min(nEff, Math.floor(budget / HPf(L)));
    budget -= nb * HPf(L); left -= n;
    if (nb <= 0) continue;
    const base = Math.round(G.base * Math.pow(G.max / G.base, Math.max(0, Math.min(1, (L - 1) / (G.lmax - 1)))));
    const each = Math.round(Math.round(base * buaGold) * goldM);
    for (let i = 0; i < nb; i++) if (rwR() < rate) total += each;
    if (out) {   // trang bị rơi: chỉ tính trên số quái đã qua đủ kiểm tra (vòng bo · vị trí · sức chứa bãi · ngân sách sát thương)
      if (!out.eq) out.eq = [];
      const pEq = svEnv(env, 'SV_EQ_DROP', 0.002), gen = S.gender === 'nu' ? 'nu' : 'nam';
      for (let i = 0; i < nb && out.eq.length < 6; i++) if (rwR() < pEq) out.eq.push(svEqRoll(env, L, gen));
    }
  }
  if (nvNew > 0) await svNvAdd(env, uid, 'kn', nvNew);
  if (nvKills > 0) {
    try { await env.DB.prepare('UPDATE tk_nvq SET k=k+? WHERE user_id=?').bind(nvKills, uid).run(); } catch (e) { /* chỉ là sổ đếm */ }
  }
  if (bktDirty) {
    try {
      for (const k2 of Object.keys(bkt)) { const q = bkt[k2]; if (!Array.isArray(q) || q[0] >= SVB.cap - 0.5) delete bkt[k2]; }   // bãi đã đầy lại thì khỏi lưu
      await env.DB.prepare('INSERT INTO tk_svbai(user_id,j) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET j=excluded.j').bind(uid, JSON.stringify({ b: bkt, g: [gb, gt], m: km })).run();
    } catch (e) { /* không chặn rơi đồ */ }
  }
  return total;
}

// rơi đá nâng cấp + sao pha lê: máy khách chỉ báo SỐ quái hạ được, máy chủ giới hạn theo thời gian rồi tự tung
async function svDrop(b, me, env) {
  await ensureSv(env);
  const now = Date.now(), D = SV.drop;
  const row = await env.DB.prepare('SELECT t,bt FROM tk_svdrop WHERE user_id=?').bind(me.id).first();
  const dt = row ? Math.min(D.maxDt, Math.max(1, (now - row.t) / 1000)) : D.maxDt;
  let k = rwInt(b.k, 0, D.maxPerCall), bs = rwInt(b.b, 0, 50);
  const maxK = Math.floor(D.killBase + D.killRate * dt), maxB = Math.floor(D.bossBase + dt / D.bossEverySec);
  if (k > maxK) { await svFlag(env, me.id, 'drop', 'kills', maxK, k, maxK); k = maxK; }
  if (bs > maxB) { await svFlag(env, me.id, 'drop', 'boss', maxB, bs, maxB); bs = maxB; }
  if (String(env.SV_MOB_ONLY || '1') !== '0') {   // chỉ tung đồ cho quái máy chủ đã xác nhận chết
    const have = svKills.get(me.id) || 0; k = Math.min(k, have); svKills.set(me.id, have - k);
  }
  await env.DB.prepare('INSERT INTO tk_svdrop(user_id,t,bt) VALUES(?,?,0) ON CONFLICT(user_id) DO UPDATE SET t=excluded.t').bind(me.id, now).run();
  const stones = {}, sao = {};
  const give = (m, id) => { m[id] = (m[id] || 0) + 1; };
  for (let i = 0; i < k + bs; i++) {
    const boss = i >= k;
    if (rwR() < (boss ? D.stoneBoss : D.stone)) { const sid = SV.cats[rwI(SV.cats.length)]; give(stones, sid); if (boss && rwR() < 0.5) give(stones, sid); }   // boss rơi 1-2 viên cùng loại
    if (rwR() < (boss ? D.saoBoss : D.sao)) give(sao, 1 + rwI(10));
  }
  await svGrant(env, me.id, svSum(stones) + svSum(sao));
  let ms = 0;   // đá nâng cấp thú cưỡi: máy chủ tung (0,3% mỗi quái), phần này được cộng vào hạn mức tăng đá ở /save
  for (let i = 0; i < k + bs; i++) if (rwR() < svEnv(env, 'SV_MT_DROP', 0.003)) ms++;
  if (ms > 0) await mtGrant(env, me.id, ms, 0);
  let meat = 0;   // thịt nhỏ: máy chủ tung (0,1% mỗi quái, khớp MEAT_DROP trong game), ghi sổ để /save biết
  for (let i = 0; i < k + bs; i++) if (rwR() < svEnv(env, 'SV_MEAT_DROP', 0.001)) meat++;
  if (meat > 0) await svPetCredit(env, me.id, meat, 0);
  let gold = 0; const nvOut = {};
  try {   // [NHÓM 4 · MÁY CHỦ TUNG VÀNG] khớp công thức rơi vàng ở map 34 tỉnh trong game; hệ số vàng máy chủ tự tính lại từ bản lưu
    gold = await svGoldRoll(env, me.id, b.lv, k + bs, now, dt, b.pl, b.ki, nvOut);
    if (gold > 0) await rwCredit(env, me.id, 'gold', gold, 'kill');   // ghi sổ hợp lệ để /save biết đây là nguồn vàng chính đáng
  } catch (e) { gold = 0; }
  try {   // đếm số quái đã qua giới hạn tốc độ (đối chiếu S.kills khi lưu — nhiệm vụ 'hạ quái')
    const add = 0;
    if (k + bs > 0) await env.DB.prepare('INSERT INTO tk_svgold(user_id,a,t,kc) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET t=excluded.t,kc=MIN(kc+?,?)').bind(me.id, add, now, k + bs, k + bs, 5000).run();
  } catch (e) { /* không chặn rơi đồ */ }
  let fk = 0;   // [NGỌC QUÁI ĐẦU NGÀY] máy chủ giữ mốc ngày (giờ VN), mỗi ngày 1 lần khi có quái hạ được; trước đây máy khách tự ghi S.firstKillGem nên sửa file là nhận lại được
  if (k > 0) {
    try {
      const day = new Date(now + 7 * 3600000).toISOString().slice(0, 10);
      const u = await env.DB.prepare('INSERT INTO tk_svfk(user_id,d) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET d=excluded.d WHERE d<>excluded.d').bind(me.id, day).run();
      if (u && u.meta && u.meta.changes > 0) { fk = Math.max(1, Math.floor(svEnv(env, 'SV_FK_GEM', 1))); await rwCredit(env, me.id, 'gem', fk, 'firstkill'); }
    } catch (e) { fk = 0; }
  }
  const eq = Array.isArray(nvOut.eq) ? nvOut.eq.slice(0, 6) : [];
  for (const it of eq) await svEqGrant(env, me.id, it);
  return J({ ok: true, stones, sao, ms, meat, k, b: bs, gold, eq, fk, nv: nvOut.nv });
}

// Túi thú 1..10 (mua bằng ngọc): máy chủ trừ ngọc + cất túi vào hành trang; khi dùng thì máy chủ trừ túi và phát vàng/đá/sao
async function svTui(b, me, env) {
  const m = /^tui_(\d+)$/.exec(String(b.id || '')), idx = m ? Number(m[1]) : 0;
  if (!(idx >= 1 && idx <= SV.tui.length)) return J({ ok: false, err: 'Túi không hợp lệ' });
  const id = 'tui_' + idx, [sid, sk] = SV.tui[idx - 1];
  const use = b.a === 'use';
  const r = await svEdit(env, me.id, async (S) => {
    if (!S.shopInv || typeof S.shopInv !== 'object') S.shopInv = {};
    if (!use) {
      if (svNum(S.gem) < SV.tuiGia) return { err: 'Không đủ ngọc xanh' };
      S.gem = svNum(S.gem) - SV.tuiGia;
      S.shopInv[id] = Math.floor(svNum(S.shopInv[id])) + 1;
      return { changed: true, gem: SV.tuiGia };
    }
    if (Math.floor(svNum(S.shopInv[id])) < 1) return { err: 'Bạn không có túi này' };
    S.shopInv[id] = Math.floor(svNum(S.shopInv[id])) - 1;
    if (S.shopInv[id] <= 0) delete S.shopInv[id];
    if (!S.stones || typeof S.stones !== 'object') S.stones = {};
    if (!S.sao || typeof S.sao !== 'object') S.sao = {};
    S.gold = svNum(S.gold) + SV.tuiGold;
    S.stones[sid] = Math.floor(svNum(S.stones[sid])) + SV.tuiStone;
    S.sao[sk] = Math.floor(svNum(S.sao[sk])) + 1;
    return { changed: true, gold: SV.tuiGold, sid, stones: SV.tuiStone, k: sk, grant: SV.tuiStone + 1 };
  });
  if (r.err) return J({ ok: false, err: r.err });
  delete r.changed; delete r.grant;
  return J({ ...r, ok: true, a: use ? 'use' : 'buy' });
}

// Vòng quay: máy chủ trừ rương vòng quay (S.wheelBox), chọn ô, phát vàng/ngọc/đá/sao; ô rương đen/trắng máy khách tự mở như cũ
async function svWheel(b, me, env) {
  const r = await svEdit(env, me.id, async (S) => {
    if (Math.floor(svNum(S.wheelBox)) < 1) return { err: 'Bạn không có Rương Vòng Quay' };
    S.wheelBox = Math.floor(svNum(S.wheelBox)) - 1;
    const tgt = rwI(SV.wheel.length), c = SV.wheel[tgt];
    let grant = 0;
    if (c === 'gold') S.gold = svNum(S.gold) + SV.wheelGold;
    else if (c === 'gem') S.gem = svNum(S.gem) + SV.wheelGem;
    else if (c.startsWith('stone:')) {
      if (!S.stones || typeof S.stones !== 'object') S.stones = {};
      const sid = c.slice(6); S.stones[sid] = Math.floor(svNum(S.stones[sid])) + SV.wheelStone; grant = SV.wheelStone;
    } else if (c === 'black') { S.chestBox = Math.floor(svNum(S.chestBox)) + 1;
    } else if (c === 'white') { S.whiteBox = Math.floor(svNum(S.whiteBox)) + 1;
    } else if (c.startsWith('sao')) {
      if (!S.sao || typeof S.sao !== 'object') S.sao = {};
      const k = Number(c.slice(3)); S.sao[k] = Math.floor(svNum(S.sao[k])) + 1; grant = 1;
    }
    return { changed: true, tgt, grant };
  });
  if (r.err) return J({ ok: false, err: r.err });
  delete r.changed; delete r.grant;
  return J({ ...r, ok: true });
}

// Mở Rương Boss / Rương Trắng trong hành trang: máy chủ kiểm tra có rương, trừ 1, và (rương boss) tung luôn món đồ
async function svBox(b, me, env) {
  const k = String(b.k || ''), key = k === 'chest' ? 'chestBox' : k === 'white' ? 'whiteBox' : null;
  if (!key) return J({ ok: false, err: 'Rương không hợp lệ' });
  const r = await svEdit(env, me.id, async (S) => {
    if (Math.floor(svNum(S[key])) < 1) return { err: 'Bạn không có rương này' };
    S[key] = Math.floor(svNum(S[key])) - 1;
    if (k === 'white') { const x = svWhiteRoll(); svWhiteApply(S, x.k, x.a); return { changed: true, wk: x.k, wa: x.a }; }
    const it = rwChestRoll(b.g);
    await svEqGrant(env, me.id, it);
    return { changed: true, it };
  });
  if (r.err) return J({ ok: false, err: r.err });
  delete r.changed;
  return J({ ...r, ok: true });
}

// ───────── CỬA HÀNG (/sv/shop): máy chủ giữ BẢNG GIÁ + tự trừ vàng/ngọc, bỏ món vào Hành trang (S.shopInv). Máy khách không còn tự đặt giá. ─────────
// Bùa (ngọc xanh), Đĩa Bay (vàng), Túi Bạch Tuộc / Túi Ếch (ngọc). Túi 1-10 vẫn đi qua /sv/tui. Muốn đổi giá / thêm hàng: sửa SV_SHOP (nhớ sửa cả giá trong game cho khớp phần hiển thị).
const SV_SHOP = {
  b_x2: { cur: 'gem', p: 30 }, b_x3: { cur: 'gem', p: 60 }, b_x4: { cur: 'gem', p: 100 }, b_tough: { cur: 'gem', p: 50 }, b_dmg: { cur: 'gem', p: 50 },
  b_gold: { cur: 'gem', p: 40 }, b_stun: { cur: 'gem', p: 60 }, b_revive: { cur: 'gem', p: 60 }, b_speed: { cur: 'gem', p: 40 }, b_goldrate: { cur: 'gem', p: 50 },
  g_ufo: { cur: 'gold', p: 200000 },
  tui_11: { cur: 'gem', p: 199 }, tui_12: { cur: 'gem', p: 199 },
};
async function svShop(b, me, env) {
  const id = String(b.id || '');
  const it = Object.prototype.hasOwnProperty.call(SV_SHOP, id) ? SV_SHOP[id] : null;
  if (!it) return J({ ok: false, err: 'Vật phẩm không bán' });
  const n = rwInt(b.n, 1, 1);   // mỗi lần mua 1 món (khớp nút Mua trong game)
  const cost = it.p * n, K = it.cur;
  const r = await svEdit(env, me.id, async (S) => {
    if (svNum(S[K]) < cost) return { err: 'Không đủ ' + (K === 'gem' ? 'ngọc xanh' : 'vàng') };
    if (!S.shopInv || typeof S.shopInv !== 'object') S.shopInv = {};
    S[K] = svNum(S[K]) - cost;
    S.shopInv[id] = Math.floor(svNum(S.shopInv[id])) + n;
    return { changed: true, ok: true, id, cur: K, cost, n };
  });
  if (r.err) return J({ ok: false, err: r.err });
  delete r.changed;
  return J({ ...r, ok: true });
}

// ───────── BÙA (/sv/bua): máy chủ trừ 1 bùa trong Hành trang, tự đặt hạn 30 phút và ghi sổ bùa Vàng / Rơi Vàng ─────────
const SV_BUA_IDS = ['b_x2', 'b_x3', 'b_x4', 'b_tough', 'b_dmg', 'b_gold', 'b_stun', 'b_revive', 'b_speed', 'b_goldrate'], SV_BUA_DUR = 30 * 60 * 1000;
async function svBua(b, me, env) {
  const id = String(b.id || '');
  if (SV_BUA_IDS.indexOf(id) < 0) return J({ ok: false, err: 'Bùa không hợp lệ' });
  const r = await svEdit(env, me.id, async (S) => {
    if (!S.shopInv || typeof S.shopInv !== 'object' || !(Math.floor(svNum(S.shopInv[id])) >= 1)) return { err: 'Bạn không còn bùa này' };
    S.shopInv[id] = Math.floor(svNum(S.shopInv[id])) - 1; if (S.shopInv[id] <= 0) delete S.shopInv[id];
    if (!S.bua || typeof S.bua !== 'object') S.bua = {};
    const now = Date.now();
    if (id === 'b_x2' || id === 'b_x3' || id === 'b_x4') for (const k of ['b_x2', 'b_x3', 'b_x4']) if (k !== id) delete S.bua[k];   // bùa EXP: chỉ 1 loại cùng lúc (khớp game)
    S.bua[id] = Math.max(svNum(S.bua[id]), now) + SV_BUA_DUR;
    return { changed: true, ok: true, id, until: S.bua[id], xp: id.startsWith('b_x') ? 1 : 0 };
  });
  if (r.err) return J({ ok: false, err: r.err });
  delete r.changed;
  if (id === 'b_gold' || id === 'b_goldrate') {   // ghi sổ máy chủ
    try { await env.DB.prepare('INSERT INTO tk_svfx(user_id,gb,gr,nt) VALUES(?,?,?,-1) ON CONFLICT(user_id) DO UPDATE SET ' + (id === 'b_gold' ? 'gb' : 'gr') + '=?').bind(me.id, id === 'b_gold' ? r.until : 0, id === 'b_goldrate' ? r.until : 0, r.until).run(); } catch (e) { /* sổ sẽ được lập lại ở lần rơi vàng sau */ }
  }
  return J({ ...r, ok: true });
}

// ───────── NỘI TẠI (/sv/nt): máy chủ trừ phí, tự tung kết quả (khớp LINES/pv trong game), giữ lựa chọn Dùng mới / Giữ cũ ─────────
const SV_NT = { need: 1e6, gold: 5e6, gem: 100, lines: [[1, 50], [1, 50], [1, 50], [1, 50], [1, 50], [1, 50], [1, 30], [1, 30], [50, 150]] };
function svNtRoll() {
  const k1 = rwI(SV_NT.lines.length);
  return SV_NT.lines.map((l, j) => {
    if (j !== k1) return 0;
    const N = l[1] - l[0] + 1; let r = rwR() * (N * (N + 1) / 2), k = 1;   // y hệt pv(): mốc thấp trọng số cao, giảm dần tuyến tính
    while (k < N && r >= N - k + 1) { r -= N - k + 1; k++; }
    return l[0] + k - 1;
  });
}
async function svNt(b, me, env) {
  const a = String(b.a || ''), k = b.k === 'g' ? 'g' : 'm';
  if (['roll', 'use', 'keep'].indexOf(a) < 0) return J({ ok: false, err: 'Thao tác không hợp lệ' });
  const r = await svEdit(env, me.id, async (S) => {
    if (a === 'keep') { if (!S.ntp) return { err: 'Không có kết quả đang chờ' }; S.ntp = null; return { changed: true, ok: true, a }; }
    if (a === 'use') { if (!S.ntp || !Array.isArray(S.ntp.v)) return { err: 'Không có kết quả đang chờ' }; S.nt = { v: S.ntp.v.slice(0, 9) }; S.ntp = null; return { changed: true, ok: true, a, nt: S.nt }; }
    if (svNum(S.sm) < SV_NT.need) return { err: 'Chưa đủ ' + SV_NT.need + ' sức mạnh' };
    if (S.ntp) return { err: 'Hãy chọn Dùng mới hoặc Giữ cũ trước' };
    const K = k === 'g' ? 'gold' : 'gem', cost = k === 'g' ? SV_NT.gold : SV_NT.gem;
    if (svNum(S[K]) < cost) return { err: 'Không đủ ' + (k === 'g' ? 'vàng' : 'ngọc xanh') };
    S[K] = svNum(S[K]) - cost;
    const v = svNtRoll();
    if (!(S.nt && Array.isArray(S.nt.v))) { S.nt = { v }; return { changed: true, ok: true, a, nt: S.nt, cost, K }; }
    S.ntp = { v }; return { changed: true, ok: true, a, ntp: S.ntp, cost, K };
  });
  if (r.err) return J({ ok: false, err: r.err });
  delete r.changed;
  if (r.nt) { try { await env.DB.prepare('INSERT INTO tk_svfx(user_id,gb,gr,nt) VALUES(?,0,0,?) ON CONFLICT(user_id) DO UPDATE SET nt=?').bind(me.id, svNum(r.nt.v[8]), svNum(r.nt.v[8])).run(); } catch (e) { /* bỏ qua */ } }
  return J({ ...r, ok: true });
}

// ───────── NHIỆM VỤ (/sv/quest): máy chủ giữ bảng thưởng + thứ tự nhiệm vụ, tự cộng thưởng vào bản lưu. Không còn nhận lặp / nhảy cóc / tự đặt số thưởng. ─────────
// Điều kiện hoàn thành kiểm tra theo dữ liệu trong bản lưu (giết quái, phút ăn, bang, lì xì, chỉ số...). Loại đi-tới / nói chuyện / hái thuốc... đang dựa vào cờ tiến độ máy khách ghi (n.a, n.m, n.ok) — sẽ siết khi máy chủ giữ cả vị trí.
const SV_QMAIN = [
  { ty: "talk", m: 1, r: {"g": 500, "tn": 100} },
  { ty: "herb", m: 5, r: {"g": 1500, "tn": 400} },
  { ty: "talk", m: 1, r: {"g": 500, "tn": 100} },
  { ty: "water", m: 3, r: {"g": 1500, "tn": 400} },
  { ty: "talk", m: 1, r: {"g": 500, "tn": 100} },
  { ty: "bandit", m: 8, r: {"g": 3000, "tn": 800, "gem": 1} },
  { ty: "bandit", m: 1, r: {"g": 5000, "tn": 1500, "gem": 2} },
  { ty: "talk", m: 1, r: {"g": 500, "tn": 100, "eq": ["vuKhi", 1]} },
  { ty: "herb", m: 3, r: {"g": 800, "tn": 200, "eq": ["ao", 1], "say": "t_ao"} },
  { ty: "water", m: 2, r: {"g": 800, "tn": 200, "eq": ["quan", 1], "say": "t_quan"} },
  { ty: "bandit", m: 3, r: {"g": 1200, "tn": 300, "eq": ["giay", 1], "say": "t_giay"} },
  { ty: "talk", m: 1, r: {"g": 500, "tn": 100, "eq": ["lenhBai", 1]} },
  { ty: "herb", m: 3, r: {"g": 800, "tn": 200, "eq": ["hoPhu", 1], "say": "t_hophu"} },
  { ty: "water", m: 3, r: {"g": 1000, "tn": 250, "eq": ["gangTay", 1], "say": "t_gang"} },
  { ty: "bandit", m: 4, r: {"g": 1500, "tn": 400, "eq": ["nhan", 1], "say": "t_nhan"} },
  { ty: "talk", m: 1, r: {"g": 500, "tn": 100, "eq": ["dayChuyen", 1]} },
  { ty: "talk", m: 1, r: {"g": 500, "tn": 100, "eq": ["ngocBoi", 1]} },
  { ty: "talk", m: 1, r: {"g": 2000, "tn": 500, "gem": 2, "fm": 5} },
  { ty: "kill", m: 20, r: {"g": 2000, "tn": 500} },
  { ty: "kill", m: 60, r: {"g": 4000, "tn": 1000} },
  { ty: "stat", m: 1, r: {"g": 5000, "tn": 2000, "gem": 2} },
  { ty: "food", m: 10, r: {"g": 3000, "tn": 1000} },
  { ty: "food", m: 30, r: {"g": 5000, "tn": 2000, "fm": 5, "gem": 3} },
  { ty: "guild", m: 1, r: {"g": 8000, "tn": 3000} },
  { ty: "lixi", m: 1, r: {"g": 6000, "tn": 2000, "fm": 5, "gem": 3} },
  { ty: "map", m: 1, r: {"g": 6000, "tn": 2000} },
  { ty: "vte", m: 180, r: {"g": 8000, "tn": 3000, "gem": 2} },
  { ty: "vtc", m: 180, r: {"g": 10000, "tn": 4000, "fm": 5, "gem": 2} },
  { ty: "map", m: 1, r: {"g": 10000, "tn": 4000} },
  { ty: "kill", m: 300, r: {"g": 30000, "tn": 10000, "fm": 10, "gem": 10} },
];
const SV_QSIDE = {
  s1: { ty: 'visit', r: { g: 800, tn: 200 } }, s2: { ty: 'visit', r: { g: 600, tn: 150 } }, s3: { ty: 'visit', r: { g: 900, tn: 250 } }, s4: { ty: 'visit', r: { g: 800, tn: 200 } },
  s5: { ty: 'kill', m: 10, r: { g: 1500, tn: 300 } }, s6: { ty: 'visit', r: { g: 600, tn: 150 } }, s7: { ty: 'kill', m: 30, r: { g: 2500, tn: 600, gem: 1 } }, s8: { ty: 'give', r: { g: 1200, tn: 300, gem: 1 } },
};
const svSig = (S) => svNum(S.hp) + svNum(S.mp) + svNum(S.atk) * 20 + (svNum(S.crit) + svNum(S.armor) + svNum(S.precision) + svNum(S.evasion)) * 100;
function svRewardApply(S, r) {
  S.gold = svNum(S.gold) + (r.g || 0);
  S.tn = svNum(S.tn) + (r.tn || 0);
  S.sm = svNum(S.sm) + (r.tn || 0);   // thưởng tiềm năng nhận bao nhiêu thì sức mạnh cộng đúng bấy nhiêu (khớp game)
  if (r.gem) S.gem = svNum(S.gem) + r.gem;
  if (r.fm) S.foodMin = svNum(S.foodMin) + r.fm;
}
/* [MÁY CHỦ CẤP THƯỞNG] ảnh chụp số dư SAU khi máy chủ cộng thưởng — máy khách chép đúng các số này, không tự cộng */
const svSnap = (S) => ({ gold: svNum(S.gold), tn: svNum(S.tn), sm: svNum(S.sm), gem: svNum(S.gem), foodMin: svNum(S.foodMin) });
async function svQuest(b, me, env) {
  const t = String(b.t || '');
  if (t !== 'main' && t !== 'side') return J({ ok: false, err: 'Loại nhiệm vụ không hợp lệ' });
  const r = await svEdit(env, me.id, async (S) => {
    if (t === 'main') {
      const n = S.nv;
      if (!n || typeof n !== 'object' || n.i == null) return { err: 'Chưa có nhiệm vụ chính' };
      const i = Math.floor(svNum(n.i)), q = SV_QMAIN[i];
      if (!q) return { err: 'Bạn đã xong toàn bộ nhiệm vụ chính' };
      if (Math.floor(svNum(b.i)) !== i) return { err: 'Nhiệm vụ không khớp, hãy mở lại bảng nhiệm vụ' };
      const nb = n.b && typeof n.b === 'object' ? n.b : { k: 0, s: 0 };
      let p;
      switch (q.ty) {
        case 'kill': p = Math.max(0, svNum(S.kills) - svNum(nb.k)); break;
        case 'stat': p = svSig(S) > svNum(nb.s) ? 1 : 0; break;
        case 'food': p = Math.floor(svNum(S.foodMin)); break;
        case 'guild': p = S.guild ? 1 : 0; break;
        case 'lixi': p = S.guild && S.guild.li ? 1 : 0; break;
        case 'map': p = n.m ? 1 : 0; break;
        default: p = Math.floor(svNum(n.a));
      }
      if (!(n.ok || p >= q.m)) return { err: 'Chưa đủ điều kiện' };
      const rw = q.r;
      if (rw.eq) {
        if (!Array.isArray(S.forgeBag)) S.forgeBag = [];
        if (S.forgeBag.length >= 200) return { err: 'Túi đồ đã đầy — dọn bớt rồi nhận trang bị nhé' };
        S.forgeBag.push({ id: String(rw.eq[0]), lv: Math.floor(Number(rw.eq[1]) || 1) });
      }
      svRewardApply(S, rw);
      const keep = n.seen;
      S.nv = { v: 3, i: i + 1, seen: keep == null ? -1 : keep, b: { k: svNum(S.kills), s: svSig(S) }, a: 0, m: 0, ok: 0, lk: svNum(S.kills) };
      if (rw.say) S.nv.ps = rw.say;
      return { changed: true, ok: true, t, i, reward: rw, st: svSnap(S) };
    }
    const id = String(b.id || '');
    const q = Object.prototype.hasOwnProperty.call(SV_QSIDE, id) ? SV_QSIDE[id] : null;
    if (!q) return { err: 'Nhiệm vụ phụ không hợp lệ' };
    if (!S.sq || typeof S.sq !== 'object') S.sq = {};
    const st = S.sq[id];
    if (!st || st.s !== 1) return { err: st && st.s === 2 ? 'Đã nhận thưởng rồi' : 'Bạn chưa nhận việc này' };
    const ready = q.ty === 'kill' ? svNum(S.kills) - svNum(st.b) >= q.m : !!st.a;
    if (!ready) return { err: 'Chưa đủ điều kiện' };
    svRewardApply(S, q.r);
    S.sq[id] = { s: 2 };
    return { changed: true, ok: true, t, id, reward: q.r, st: svSnap(S) };
  });
  if (r.err) return J({ ok: false, err: r.err });
  delete r.changed;
  return J({ ...r, ok: true });
}

// ───────── LÌ XÌ BANG (/sv/lixi): máy chủ giữ ngày đã nhận + số tiền, tự cộng vào bản lưu ─────────
//  a:'day'  → lì xì hằng ngày theo cấp các công trình của bang (đọc từ trạng thái bang trên máy chủ): vàng 2000×kk · thể lực 50×cc · tiềm năng 300×ck · ngọc 2×tb. Mỗi ngày (giờ VN) 1 lần/người.
//  a:'open' → mở 1 bao lì xì do thành viên phát (id): mỗi người 1 lần, số tiền lấy đúng ô kế tiếp trong bao do máy chủ giữ.
let lxReady = null;
function ensureLx(env) {
  if (!lxReady) lxReady = env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_lxday(user_id INTEGER NOT NULL,d INTEGER NOT NULL,PRIMARY KEY(user_id,d))').run().catch((e) => { lxReady = null; throw e; });
  return lxReady;
}
async function svLixi(b, me, env) {
  const a = String(b.a || '');
  if (a !== 'day' && a !== 'open') return J({ ok: false, err: 'Lệnh không hợp lệ' });
  await ensureLx(env); await ensureGuild2(env);
  const now = Date.now(), dayK = Math.floor((now + 25200000) / 864e5);
  const m = await env.DB.prepare('SELECT guild_id FROM tk_gmem WHERE user_id=?').bind(me.id).first();
  if (!m) return J({ ok: false, err: 'Bạn chưa vào lãnh địa' });
  const readG = async () => {
    const g = await env.DB.prepare('SELECT state,COALESCE(rev,0) AS rev FROM tk_guilds WHERE id=?').bind(m.guild_id).first();
    if (!g) return null;
    let st; try { st = Object.assign(newGState(), JSON.parse(g.state || '{}')); } catch (e) { st = newGState(); }
    ['log', 'lx', 'gw'].forEach((k) => { if (!Array.isArray(st[k])) st[k] = []; });
    return { st, rev: g.rev };
  };
  if (a === 'day') {
    const G = await readG(); if (!G) return J({ ok: false, err: 'Không tìm thấy bang' });
    const bl = G.st.shared && G.st.shared.b;
    if (!bl || typeof bl !== 'object') return J({ ok: false, err: 'Bang chưa đồng bộ lên máy chủ, hãy thử lại sau vài giây' });   // không để mất lượt trong ngày khi chưa có dữ liệu công trình
    const lv = (k) => Math.max(0, Math.min(10, Math.floor(num(bl[k]))));
    const rw = { gold: 2000 * lv('kk'), sta: 50 * lv('cc'), tn: 300 * lv('ck'), gem: 2 * lv('tb') };
    const ins = await env.DB.prepare('INSERT OR IGNORE INTO tk_lxday(user_id,d) VALUES(?,?)').bind(me.id, dayK).run();
    if (!ins.meta || ins.meta.changes !== 1) return J({ ok: false, err: 'Hôm nay bạn đã nhận lì xì' });
    const r = await svEdit(env, me.id, async (S) => {
      S.gold = svNum(S.gold) + rw.gold; S.tn = svNum(S.tn) + rw.tn; S.gem = svNum(S.gem) + rw.gem;
      S.sta = Math.min(svNum(S.staMax) || 1000, svNum(S.sta) + rw.sta);
      return { changed: true, ok: true, a, rw };
    });
    if (!r || r.err || !r.ok) { try { await env.DB.prepare('DELETE FROM tk_lxday WHERE user_id=? AND d=?').bind(me.id, dayK).run(); } catch (e) { /* bỏ qua */ } return J({ ok: false, err: (r && r.err) || 'Máy chủ đang bận, hãy thử lại' }); }
    delete r.changed;
    return J({ ...r, ok: true });
  }
  // a === 'open'
  const id = String(b.id || '').slice(0, 40), name = await nameOfUser(env, me.id);
  let amt = -1;
  for (let tries = 0; tries < 4 && amt < 0; tries++) {
    const G = await readG(); if (!G) return J({ ok: false, err: 'Không tìm thấy bang' });
    const e = G.st.lx.find((x) => x.id === id);
    if (!e || now - num(e.t) >= 864e5) return J({ ok: false, err: 'Lì xì đã hết hạn' });
    if (!Array.isArray(e.got)) e.got = [];
    if (e.got.some((x) => x.n === name)) return J({ ok: false, err: 'Bạn đã mở lì xì này rồi' });
    if (e.got.length >= (e.amts || []).length || e.got.length >= 20) return J({ ok: false, err: 'Lì xì đã hết lượt' });
    const a2 = Math.max(0, Math.floor(num(e.amts[e.got.length])));
    e.got.push({ n: name, a: a2, t: now });
    G.st.lxv = (G.st.lxv || 0) + 1;
    const u = await env.DB.prepare('UPDATE tk_guilds SET state=?,rev=COALESCE(rev,0)+1 WHERE id=? AND COALESCE(rev,0)=?').bind(JSON.stringify(G.st), m.guild_id, G.rev).run();
    if (u.meta && u.meta.changes === 1) amt = a2;
  }
  if (amt < 0) return J({ ok: false, err: 'Máy chủ đang bận, hãy thử lại' });
  const r = await svEdit(env, me.id, async (S) => { S.gold = svNum(S.gold) + amt; return { changed: true, ok: true, a, gold: amt }; });
  if (!r || r.err || !r.ok) {   // cộng hỏng → gỡ lượt vừa ghi để người chơi mở lại được
    for (let t2 = 0; t2 < 3; t2++) {
      const G = await readG(); if (!G) break;
      const e = G.st.lx.find((x) => x.id === id); if (!e) break;
      e.got = (e.got || []).filter((x) => x.n !== name); G.st.lxv = (G.st.lxv || 0) + 1;
      const u = await env.DB.prepare('UPDATE tk_guilds SET state=?,rev=COALESCE(rev,0)+1 WHERE id=? AND COALESCE(rev,0)=?').bind(JSON.stringify(G.st), m.guild_id, G.rev).run();
      if (u.meta && u.meta.changes === 1) break;
    }
    return J({ ok: false, err: (r && r.err) || 'Máy chủ đang bận, hãy thử lại' });
  }
  delete r.changed;
  return J({ ...r, ok: true });
}

/* ═════ [NHÓM 2 · CHI TIÊU] MÁY CHỦ QUYẾT: ép sao pha lê · thú cưng · lập bang / góp quỹ / nâng cấp bang + KHÓA LƯU
   · /sv/press {id,k}        : máy chủ trừ ngọc + 1 sao pha lê, tự gắn vào lỗ trống đầu tiên
   · /sv/pet   {a,u,slot,..} : a = food | star | enh | style (máy chủ giữ giá + tung tỉ lệ)
   · /guild/spend {a,k,n}    : a = don | sk | b | xu
   · /save (lockGuard)       : cấp nâng (+N), sao đúc ★, sao đã ép, sao/cường hóa thú, ngoại hình, lương thú KHÔNG được tự tăng
   Biến môi trường SV2_MODE = 'log' (mặc định, chỉ ghi tk_ach) | 'block' (từ chối). Bật block khi mọi người đã dùng index.html mới. */
const sv2Block = (env) => !AC_OFF && String(env.SV2_MODE || 'block') === 'block';
const SV_BREEDS = {"quylong":4,"cuuvi":5,"ngaclong":4,"hoadiem":5,"hungmieu":5,"kylan":5,"tudiem":5,"tulan":5,"lamdiem":5,"kimlinh":5,"hacngau":5,"tegiac":5,"hacsoi":5};   // sao gốc của từng loại thú (khớp BREEDS trong game)
const SV_PET = {
  food: { gold: 2000, add: 50, cap: 220 }, eqMax: 20, starMax: 5,
  style: { ssn: ['gold', 20000], shk: ['gold', 50000], slb: ['gem', 30], shd: ['gem', 30], stl: ['gem', 60], hfire: ['gold', 25000], hice: ['gold', 25000], hgold: ['gold', 40000], hjade: ['gem', 40] },
};
const sv2Obj = (o) => (o && typeof o === 'object' ? o : {});
// giải mã S.equipS[id] (khớp unpack / pack sao pha lê trong game)
const SAO_NEWB = 1e5, SAO_MAXH = 10;
function saoUnpack(s) {
  s = svNum(s); let holes, P; const g = [];
  if (s >= SAO_NEWB) { s -= SAO_NEWB; holes = Math.min(SAO_MAXH, s % 11); P = Math.floor(s / 11); } else { holes = Math.min(3, s % 10); P = Math.floor(s / 10); }
  for (let i = 0; i < SAO_MAXH; i++) g.push(Math.floor(P / Math.pow(11, i)) % 11);
  return { holes, g, f: Math.floor(P / Math.pow(11, SAO_MAXH)) % 11 };
}
function saoPack(holes, g, f) {
  let P = (f | 0) * Math.pow(11, SAO_MAXH);
  for (let i = 0; i < SAO_MAXH; i++) P += (g[i] | 0) * Math.pow(11, i);
  return !holes && !P ? 0 : SAO_NEWB + holes + 11 * P;
}

async function svPress(b, me, env) {
  const id = String(b.id || ''), k = rwInt(b.k, 0, 10);
  if (!SV.cats.includes(id) || k < 1) return J({ ok: false, err: 'Chọn trang bị và sao pha lê' });
  const r = await svEdit(env, me.id, async (S) => {
    if (!(svNum(sv2Obj(S.equip)[id]) > 0)) return { err: 'Chưa mặc trang bị này' };
    if (!S.equipS || typeof S.equipS !== 'object') S.equipS = {};
    if (!S.sao || typeof S.sao !== 'object') S.sao = {};
    const u = saoUnpack(S.equipS[id]), H = Math.min(SAO_MAXH, u.holes + Math.floor(svNum(sv2Obj(S.equipR)[id])));
    if (!H) return { err: 'Chưa có lỗ sao' };
    if (!(svNum(S.sao[k]) >= 1)) return { err: 'Bạn đã hết loại sao này' };
    const i = u.g.slice(0, H).indexOf(0);
    if (i < 0) return { err: 'Không còn lỗ trống' };
    const gem = (i + 1) * 10;
    if (svNum(S.gem) < gem) return { err: 'Không đủ ngọc (' + svNum(S.gem) + '/' + gem + ')' };
    S.gem = svNum(S.gem) - gem; S.sao[k] = Math.floor(svNum(S.sao[k])) - 1; u.g[i] = k;
    S.equipS[id] = saoPack(u.holes, u.g, u.f);
    return { changed: true, gem, k, s: S.equipS[id], left: S.sao[k] };
  });
  if (r.err) return J({ ok: false, err: r.err });
  delete r.changed;
  return J({ ...r, ok: true });
}

/* ═════ [MÁY CHỦ TÍNH] CẤP THÚ CƯNG: vuốt ve · huấn luyện · cho ăn thịt/đùi (khớp need/addXp/addLv trong game) ═════
   Lòng Thú (hồi 1 điểm / 12 giây) được máy chủ giữ trong sổ tk_svpet, không đọc từ file lưu → sửa p.love / p.loveT vô ích. */
/* ═════ [SỔ THỊT / ĐÙI] máy chủ ghi số thịt nhỏ + đùi thú cưng nó đã cho (rơi quái, rương ải hoạt động). Lúc /save, S.pet.meat / S.pet.leg chỉ được tăng đúng bằng phần này. ═════ */
let petCrReady = null;
function ensurePetCr(env) {
  if (!petCrReady) petCrReady = env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_svpetc(user_id INTEGER PRIMARY KEY,meat INTEGER NOT NULL DEFAULT 0,leg INTEGER NOT NULL DEFAULT 0)').run().catch((e) => { petCrReady = null; throw e; });
  return petCrReady;
}
async function svPetCredit(env, uid, meat, leg) {
  meat = Math.max(0, Math.floor(meat) || 0); leg = Math.max(0, Math.floor(leg) || 0);
  if (!meat && !leg) return;
  try {
    await ensurePetCr(env);
    await env.DB.prepare('INSERT INTO tk_svpetc(user_id,meat,leg) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET meat=meat+?,leg=leg+?').bind(uid, meat, leg, meat, leg).run();
  } catch (e) { /* không chặn thưởng */ }
}
const SV_PETLV = { max: 30, loveCap: 330, loveSec: 12, trainFood: 10, meatLv: 1, legLv: 5 };
const svPetNeed = (lv) => Math.round(100 * Math.pow(2, Math.max(0, lv - 1)));
function svPetXp(o, n) {
  let up = 0; o.lv = Math.max(1, Math.floor(svNum(o.lv)) || 1); o.xp = Math.max(0, svNum(o.xp));
  while (n > 0 && o.lv < SV_PETLV.max) {
    const nd = svPetNeed(o.lv) - o.xp;
    if (n >= nd) { n -= nd; o.xp = 0; o.lv++; up++; } else { o.xp += n; n = 0; }
  }
  if (o.lv >= SV_PETLV.max) o.xp = 0;
  return up;
}
const svPetOut = (o) => ({ u: o.u, lv: o.lv, xp: o.xp, mf: Math.floor(svNum(o.mf)), lf: Math.floor(svNum(o.lf)) });
let petLvReady = null;
function ensurePetLv(env) {
  if (!petLvReady) petLvReady = env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_svpet(user_id INTEGER NOT NULL,cid TEXT NOT NULL,love REAL NOT NULL DEFAULT 0,lt INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(user_id,cid))').run().catch((e) => { petLvReady = null; throw e; });
  return petLvReady;
}

async function svPet(b, me, env) {
  const a = String(b.a || '');
  if (a === 'love') await ensurePetLv(env);
  const r = await svEdit(env, me.id, async (S, cid) => {
    const p = S.pet;
    if (!p || typeof p !== 'object' || !Array.isArray(p.list)) return { err: 'Chưa có dữ liệu thú cưng' };
    if (!p.own || typeof p.own !== 'object') p.own = {};
    if (a === 'food') {
      const F = SV_PET.food;
      if (svNum(p.food) >= F.cap) return { err: 'Bát lương đã đầy' };
      if (svNum(S.gold) < F.gold) return { err: 'Không đủ vàng (cần 🪙2.000)' };
      S.gold = svNum(S.gold) - F.gold; p.food = Math.min(F.cap, svNum(p.food) + F.add);
      return { changed: true, gold: F.gold, food: p.food };
    }
    if (a === 'hatch') {   // trứng Ngạc Long Thủ Hộ: vật phẩm riêng của tài khoản admin; máy chủ trừ trứng + tạo thú
      const acc = await env.DB.prepare('SELECT username FROM tk_accounts WHERE id=?').bind(me.id).first();
      if (!acc || String(acc.username).toLowerCase() !== 'adminquytula') return { err: 'Bạn không dùng được vật phẩm này' };
      if (!S.shopInv || typeof S.shopInv !== 'object' || !(Math.floor(svNum(S.shopInv.trungNgacLong)) >= 1)) return { err: 'Bạn không có trứng' };
      S.shopInv.trungNgacLong = Math.floor(svNum(S.shopInv.trungNgacLong)) - 1; if (S.shopInv.trungNgacLong <= 0) delete S.shopInv.trungNgacLong;
      const uid0 = Math.max(1, Math.floor(svNum(p.uid)) || 1), po = { u: uid0, b: 'ngaclong', nm: 'Ngạc Long Thủ Hộ', lv: 1, xp: 0, star: SV_BREEDS.ngaclong, eq: [0, 0, 0, 0], skin: '', halo: '' };
      p.uid = uid0 + 1; p.list.push(po);
      return { changed: true, o: po, uid: p.uid };
    }
    if (a === 'love') {
      if (!p.list.length) return { err: 'Chưa có thú cưng' };
      const row = await env.DB.prepare('SELECT love,lt FROM tk_svpet WHERE user_id=? AND cid=?').bind(me.id, cid).first(), now = Date.now(), LC = SV_PETLV.loveCap;
      let love = row ? svNum(row.love) : Math.min(LC, p.love == null ? LC : Math.max(0, svNum(p.love))), lt = row ? svNum(row.lt) : now;
      const g = Math.floor((now - lt) / (SV_PETLV.loveSec * 1000));
      if (g > 0) { love = Math.min(LC, love + g); lt = love >= LC ? now : lt + g * SV_PETLV.loveSec * 1000; }
      if (love >= LC) lt = now;
      if (love < 10) return { err: 'Lòng Thú chưa đủ (hồi 1 điểm / 12 giây)' };
      love -= 10;
      let up = 0; for (const q of p.list) if (q) up += svPetXp(q, 20);
      p.love = love; p.loveT = lt;
      return { changed: true, up, love, loveT: lt, pl: p.list.filter(Boolean).map(svPetOut), after: async () => { await env.DB.prepare('INSERT INTO tk_svpet(user_id,cid,love,lt) VALUES(?,?,?,?) ON CONFLICT(user_id,cid) DO UPDATE SET love=excluded.love,lt=excluded.lt').bind(me.id, cid, love, lt).run(); } };
    }
    const o = p.list.find((x) => x && x.u === Number(b.u));
    if (!o) return { err: 'Không tìm thấy thú cưng' };
    if (a === 'train') {
      if (svNum(o.lv) >= SV_PETLV.max) return { err: 'Thú đã đạt cấp tối đa' };
      const times = Number(b.n) === 10 ? 10 : 1; let done = 0, up = 0;
      o.lv = Math.max(1, Math.floor(svNum(o.lv)) || 1); p.food = svNum(p.food);
      while (done < times && p.food >= SV_PETLV.trainFood && o.lv < SV_PETLV.max) { p.food -= SV_PETLV.trainFood; up += svPetXp(o, 40 + o.lv * 2); done++; }
      if (!done) return { err: 'Hết lương! Bấm Thêm Lương ở mục Nhà' };
      return { changed: true, done, up, food: p.food, pl: [svPetOut(o)] };
    }
    if (a === 'eat') {
      const k = b.k === 'leg' ? 'leg' : 'meat', f = k === 'meat' ? 'mf' : 'lf', gl = k === 'meat' ? SV_PETLV.meatLv : SV_PETLV.legLv;
      if (svNum(o.lv) >= SV_PETLV.max) return { err: 'Thú đã đạt cấp tối đa' };
      if (!(Math.floor(svNum(p[k])) > 0)) return { err: k === 'meat' ? 'Chưa có thịt nhỏ' : 'Chưa có đùi' };
      p[k] = Math.floor(svNum(p[k])) - 1; o[f] = Math.floor(svNum(o[f])) + 1;
      const old = Math.max(1, Math.floor(svNum(o.lv)) || 1); o.lv = Math.min(SV_PETLV.max, old + gl); o.xp = 0;
      return { changed: true, gn: o.lv - old, lv: o.lv, [k]: p[k], pl: [svPetOut(o)] };
    }
    if (a === 'style') {
      const key = String(b.key || '');
      if (!Object.prototype.hasOwnProperty.call(SV_PET.style, key)) return { err: 'Món này không bán' };
      if (p.own[key]) return { err: 'Bạn đã có món này' };
      const [cur, price] = SV_PET.style[key];
      if (svNum(S[cur]) < price) return { err: 'Không đủ ' + (cur === 'gem' ? 'ngọc' : 'vàng') };
      S[cur] = svNum(S[cur]) - price; p.own[key] = 1;
      return { changed: true, [cur]: price, key };
    }
    if (a === 'star') {
      const st = Math.floor(svNum(o.star));
      if (st >= SV_PET.starMax) return { err: 'Đã đạt 5 sao' };
      if (svNum(o.lv) < 10 * st) return { err: 'Cần thú đạt cấp ' + 10 * st };
      const cost = 10000 * st * st;
      if (svNum(S.gold) < cost) return { err: 'Không đủ vàng' };
      S.gold = svNum(S.gold) - cost; o.star = st + 1;
      return { changed: true, gold: cost, u: o.u, star: o.star };
    }
    if (a === 'enh') {
      const slot = rwInt(b.slot, 0, 3), tries = Number(b.n) === 10 ? 10 : 1;
      if (!Array.isArray(o.eq)) o.eq = [0, 0, 0, 0];
      let gold = 0, done = 0, win = false, why = '';
      for (let i = 0; i < tries; i++) {
        const e = Math.floor(svNum(o.eq[slot]));
        if (e >= SV_PET.eqMax) { why = 'Đã cường hóa tối đa'; break; }
        const cost = 1500 * (e + 1);
        if (svNum(S.gold) < cost) { why = 'Không đủ vàng (cần 🪙' + cost + ')'; break; }
        S.gold = svNum(S.gold) - cost; gold += cost; done++;
        if (rwR() * 100 < Math.max(35, 100 - e * 3)) { o.eq[slot] = e + 1; win = true; break; }
        if (e >= 10) o.eq[slot] = e - 1;
      }
      if (!done) return { err: why };
      return { changed: true, gold, win, u: o.u, slot, v: o.eq[slot] };
    }
    return { err: 'Lệnh không hợp lệ' };
  });
  if (r.err) return J({ ok: false, err: r.err });
  delete r.changed; delete r.after;
  return J({ ...r, ok: true });
}

/* ═════ [NHÓM 3 · GIAO DỊCH] chợ: máy chủ lấy đồ ra khỏi bản lưu · cược thách đấu: máy chủ giữ tiền · phí cừu sát ═════ */
const mkSameItem = (x, it) => x && x.id === it.id && x.lv === it.lv && (x.g || '') === (it.g || '') && (Number(x.q) || 0) === (it.q || 0) && (Number(x.s) || 0) === (it.s || 0) && (x.u | 0) === (it.u | 0) && (x.r | 0) === (it.r | 0);
// lấy món / vật liệu đăng bán ra khỏi bản lưu người bán; sign = -1 lấy ra, +1 trả lại
function mkMove(env, uid, k, item, n, match, sign) {
  return svEdit(env, uid, async (S) => {
    if (!k) {
      if (!Array.isArray(S.forgeBag)) S.forgeBag = [];
      if (sign > 0) { S.forgeBag.push(match.taken || item); return { changed: true, ok: true }; }
      let i = S.forgeBag.findIndex((x) => mkSameItem(x, item) && (x.u | 0) === (match.u | 0) && (x.r | 0) === (match.r | 0));
      if (i < 0) i = S.forgeBag.findIndex((x) => mkSameItem(x, item));
      if (i < 0) return { err: 'Món này không có trong túi trên máy chủ' };
      match.taken = S.forgeBag.splice(i, 1)[0];
      return { changed: true, ok: true };
    }
    let box = S, key = k;
    if (k === 'stone' || k === 'sao') { if (!S[k === 'stone' ? 'stones' : 'sao'] || typeof S[k === 'stone' ? 'stones' : 'sao'] !== 'object') S[k === 'stone' ? 'stones' : 'sao'] = {}; box = S[k === 'stone' ? 'stones' : 'sao']; key = item.id; }
    const have = Math.floor(svNum(box[key]));
    if (sign < 0 && have < n) return { err: 'Không đủ số lượng để bày bán' };
    box[key] = have + sign * n;
    return { changed: true, ok: true };
  });
}
// đồ "độc nhất" (có hệ số q) đã đem bán / đã trao đi mà lại hiện trong bản lưu = nhân bản
const goneSig = (x) => (x && Number(x.q) > 1 ? [x.id, x.lv, x.g || '', Number(x.q)].join('|') : '');
function goneCount(S) {
  const c = {};
  const add = (x) => { const k = goneSig(x); if (k) c[k] = (c[k] || 0) + 1; };
  for (const x of Array.isArray(S.forgeBag) ? S.forgeBag : []) add(x);
  for (const id of SV.cats) { const lv = sv2Obj(S.equip)[id]; if (svNum(lv) > 0) add({ id, lv, g: sv2Obj(S.equipG)[id], q: sv2Obj(S.equipQ)[id] }); }
  return c;
}
async function lockGone(env, uid) {
  const out = new Set();
  try {
    const q = await env.DB.prepare("SELECT item FROM tk_mk WHERE seller=? AND k='' AND status IN (0,1) AND created>?").bind(uid, Date.now() - 9 * 864e5).all();
    for (const x of q.results || []) { const k = goneSig(JSON.parse(x.item)); if (k) out.add(k); }
  } catch (e) { /* chưa có bảng chợ */ }
  try {
    for (const t of await trRowsOf(env, uid)) {
      const mine = JSON.parse(t.res || '{}')[t.a === uid ? 'a' : 'b'];
      for (const x of (mine && mine.items) || []) { const k = goneSig(x); if (k) out.add(k); }
    }
  } catch (e) { /* chưa có bảng giao dịch */ }
  return out;
}

/* ── CƯỢC: mỗi bên tự gửi lệnh trừ cọc của mình (/duel/stake), sau trận tự gửi lệnh nhận (/duel/claim) → mỗi lệnh chỉ đụng bản lưu của người gọi ── */
async function duelStake(env, uid, did) {
  const d = await env.DB.prepare('SELECT * FROM tk_duel WHERE id=? AND (a=? OR b=?)').bind(did, uid, uid).first();
  if (!d || d.st !== 'fight') return J({ ok: false, err: 'Trận đấu không còn' });
  const col = d.a === uid ? 'pa' : 'pb';
  const u = await env.DB.prepare('UPDATE tk_duel SET ' + col + '=1 WHERE id=? AND COALESCE(' + col + ",0)=0 AND st='fight'").bind(did).run();
  if (!u.meta || !u.meta.changes) return J({ ok: false, err: 'Đã đặt cọc rồi' });
  const pay = await svMoney(env, uid, 'gold', -d.bet);
  if (pay.err) {
    await env.DB.prepare('UPDATE tk_duel SET ' + col + "=0,st='void',t1=? WHERE id=?").bind(Date.now(), did).run();
    return J({ ok: false, err: pay.err });
  }
  return J({ ok: true, gold: d.bet, svV: pay.svV });
}
async function duelClaim(env, uid, did) {
  const now = Date.now();
  await env.DB.prepare("UPDATE tk_duel SET st='void' WHERE st='fight' AND t1<? AND (a=? OR b=?)").bind(now - 240000, uid, uid).run();
  const rows = (await env.DB.prepare("SELECT * FROM tk_duel WHERE st IN ('done','void','cancel','decline') AND ((a=? AND pa=1 AND COALESCE(ca,0)=0) OR (b=? AND pb=1 AND COALESCE(cb,0)=0))" + (did ? ' AND id=?' : '') + ' LIMIT 20').bind(...(did ? [uid, uid, did] : [uid, uid])).all()).results || [];
  let gold = 0;
  const got = [];
  for (const d of rows) {
    const isA = d.a === uid, col = isA ? 'ca' : 'cb', oppPaid = !!(isA ? d.pb : d.pa);
    const amt = d.st === 'done' && oppPaid ? (d.win === uid ? d.bet * 2 : 0) : d.bet;   // đối phương chưa đặt cọc → chỉ hoàn cọc của mình
    const u = await env.DB.prepare('UPDATE tk_duel SET ' + col + '=1 WHERE id=? AND COALESCE(' + col + ',0)=0').bind(d.id).run();
    if (u.meta && u.meta.changes) { gold += amt; got.push([d.id, col]); }
  }
  if (!gold) return J({ ok: true, gold: 0 });
  const pay = await svMoney(env, uid, 'gold', gold);
  if (pay.err) {   // cộng hỏng → mở lại để lần sau nhận
    for (const [id, col] of got) await env.DB.prepare('UPDATE tk_duel SET ' + col + '=0 WHERE id=?').bind(id).run();
    return J({ ok: false, err: pay.err });
  }
  return J({ ok: true, gold, svV: pay.svV });
}

/* ── KHÓA LƯU: so bản lưu gửi lên với bản máy chủ đang giữ (lệnh /sv/... ghi thẳng vào bản đó nên phần hợp lệ đã có sẵn) ── */
function lockSlots(o) {   // { mã nhân vật: S }
  const act = svCid(o), out = {};
  const add = (cid, txt) => { try { const S = JSON.parse(txt || 'null'); if (S && typeof S === 'object') out[cid] = S; } catch (e) { /* bỏ qua */ } };
  for (const k of Object.keys(o)) if (k.indexOf('chibi-rpg:') === 0 && k.slice(10) !== act) add(k.slice(10), o[k]);
  add(act, o['chibi-rpg']);
  return out;
}
// mọi cấp +N / ★ / viên sao đã ép trên đồ đang mặc + trong túi
function lockGear(S) {
  const u = {}, r = {}, gem = {}, lvs = {}, qs = {}, hs = {};
  const add = (id, lv, uu, rr, s, qq) => {
    if (!(svNum(lv) > 0)) return;
    (lvs[id] = lvs[id] || []).push(svNum(lv));
    if (svNum(qq) > 1) (qs[id] = qs[id] || []).push(svNum(qq));
    { const h = saoUnpack(s).holes; if (h > 0) (hs[id] = hs[id] || []).push(h); }
    if (svNum(uu) > 0) (u[id] = u[id] || []).push(svNum(uu));
    if (svNum(rr) > 0) (r[id] = r[id] || []).push(svNum(rr));
    for (const k of saoUnpack(s).g) if (k) gem[k] = (gem[k] || 0) + 1;
  };
  for (const id of SV.cats) add(id, sv2Obj(S.equip)[id], sv2Obj(S.equipU)[id], sv2Obj(S.equipR)[id], sv2Obj(S.equipS)[id], sv2Obj(S.equipQ)[id]);
  for (const x of Array.isArray(S.forgeBag) ? S.forgeBag : []) if (x && x.id) add(String(x.id), x.lv, x.u, x.r, x.s, x.q);
  return { u, r, gem, lvs, qs, hs };
}
// đồ người khác chuyển tới hợp lệ (giao dịch chưa áp, mua chợ, hạ sạp) → được tính vào mốc
async function lockIncoming(env, uid, done) {
  const out = [];
  try {
    for (const t of await trRowsOf(env, uid)) {
      if (done.indexOf(String(t.id)) >= 0) continue;
      const o = JSON.parse(t.res || '{}'), theirs = o[t.a === uid ? 'b' : 'a'];
      for (const x of (theirs && theirs.items) || []) if (x.k === 'eq') out.push(x);
    }
  } catch (e) { /* chưa có bảng giao dịch */ }
  try {
    const now = Date.now();
    const q = await env.DB.prepare("SELECT item FROM tk_mk WHERE k='' AND ((buyer=? AND status=1 AND (buyer_ack=0 OR sold_at>?)) OR (seller=? AND status=2 AND (cancel_ack=0 OR created>?)))").bind(uid, now - 864e5, uid, now - 9 * 864e5).all();
    for (const x of q.results || []) out.push(JSON.parse(x.item));
  } catch (e) { /* chưa có bảng chợ */ }
  return out;
}
const lockDesc = (a) => (a || []).slice().sort((x, y) => y - x);
function lockDiff(base, cur, incoming) {   // → [[tên, cũ, mới]]
  const bad = [];
  const g0 = lockGear(base), g1 = lockGear(cur), gi = lockGear({ forgeBag: incoming });
  for (const f of ['u', 'r']) {
    for (const id of Object.keys(g1[f])) {
      const a = lockDesc([...(g0[f][id] || []), ...(gi[f][id] || [])]), n = lockDesc(g1[f][id]);
      for (let i = 0; i < n.length; i++) if (n[i] > (a[i] || 0)) { bad.push([(f === 'u' ? 'nang_cap:' : 'duc_sao:') + id.slice(0, 12), a[i] || 0, n[i]]); break; }
    }
  }
  /* [KHOÁ BẬC · PHẨM CHẤT · LỖ SAO] đồ (đang mặc + trong túi) không được xuất hiện món bậc / phẩm chất / lỗ sao cao hơn những gì đã có trong bản lưu máy chủ giữ + đồ máy chủ vừa cấp + đồ giao dịch/chợ.
     Bậc 1 luôn cho qua (quà nhiệm vụ). Đổi chỗ đang mặc ↔ túi, bán, tháo không làm tăng nên không bị chặn. */
  for (const [f, tag] of [['lvs', 'bac:'], ['qs', 'pham:'], ['hs', 'lo:']]) {
    for (const id of Object.keys(g1[f])) {
      const a = lockDesc([...(g0[f][id] || []), ...(gi[f][id] || [])]), n = lockDesc(g1[f][id]);
      for (let i = 0; i < n.length; i++) {
        const lim = f === 'lvs' ? Math.max(a[i] || 0, 1) : (a[i] || 0);
        if (n[i] > lim + 1e-6) { bad.push([tag + id.slice(0, 12), lim, n[i]]); break; }
      }
    }
  }
  for (const k of Object.keys(g1.gem)) {
    const lim = (g0.gem[k] || 0) + (gi.gem[k] || 0);
    if (g1.gem[k] > lim) bad.push(['ep_sao:' + k, lim, g1.gem[k]]);
  }
  const p0 = sv2Obj(base.pet), p1 = sv2Obj(cur.pet), old = Array.isArray(p0.list) ? p0.list : [];
  for (const o of Array.isArray(p1.list) ? p1.list : []) {
    if (!o) continue;
    const q = old.find((x) => x && x.u === o.u && x.b === o.b);
    if (!q) bad.push(['thu_moi:' + String(o.b).slice(0, 10), 0, 1]);   // thú mới chỉ do máy chủ tạo (/sv/pet hatch)
    const star = q ? svNum(q.star) : svNum(SV_BREEDS[o.b]);
    if (svNum(o.star) > star) bad.push(['thu_sao', star, svNum(o.star)]);
    const lv0 = q ? Math.max(1, svNum(q.lv)) : 1, xp0 = q ? svNum(q.xp) : 0, lv1 = Math.max(1, svNum(o.lv)), xp1 = svNum(o.xp);
    if (lv1 > lv0 || (lv1 === lv0 && xp1 > xp0)) bad.push(['thu_cap', lv0 * 1e12 + xp0, lv1 * 1e12 + xp1]);   // cấp / kinh nghiệm thú chỉ do /sv/pet tăng
    for (let i = 0; i < 4; i++) {
      const was = q ? svNum(sv2Obj(q.eq)[i]) : 0, is = svNum(sv2Obj(o.eq)[i]);
      if (is > was) bad.push(['thu_cuonghoa', was, is]);
    }
  }
  for (const k of Object.keys(sv2Obj(p1.own))) if (p1.own[k] && !sv2Obj(p0.own)[k]) bad.push(['thu_ngoaihinh:' + k.slice(0, 10), 0, 1]);
  const food = Math.max(100, svNum(p0.food));   // 100 = lương tặng khi mở thú cưng lần đầu
  if (svNum(p1.food) > food) bad.push(['thu_luong', food, svNum(p1.food)]);
  return bad;
}
async function lockGrants(env, uid) {   // đồ máy chủ vừa cấp (còn hạn 2 giờ)
  try {
    await ensureSv(env);
    const q = await env.DB.prepare('SELECT id,lv,q,s FROM tk_sveq WHERE user_id=? AND t>?').bind(uid, Date.now() - 2 * 3600e3).all();
    return (q.results || []).map((x) => { const it = { id: x.id, lv: x.lv }; if (svNum(x.q) > 1) it.q = x.q; if (svNum(x.s) > 0) it.s = x.s; return it; });
  } catch (e) { return []; }
}
async function lockGuard(b, me, env) {
  try {
    if (!me || AC_SKIP_USERS.includes(me.id) || !b || typeof b.data !== 'string') return null;
    await ensureSv(env);
    const sv = await env.DB.prepare('SELECT data FROM tk_saves WHERE user_id=?').bind(me.id).first();
    if (!sv) return null;   // lần lưu đầu tiên: chưa có mốc
    const t0 = await unpackSave(sv.data), t1 = await unpackSave(b.data);
    if (!t0 || !t1) return null;
    const s0 = lockSlots(JSON.parse(t0)), s1 = lockSlots(JSON.parse(t1));
    let inc = null, bad = false;
    const gone = await lockGone(env, me.id);
    for (const cid of Object.keys(s1)) {
      const base = s0[cid] || {};
      if (gone.size) {
        const c0 = goneCount(base), c1 = goneCount(s1[cid]);
        for (const k of Object.keys(c1)) {
          if (!gone.has(k) || c1[k] <= (c0[k] || 0)) continue;
          if (!inc) inc = await lockIncoming(env, me.id, Array.isArray(base.trDone) ? base.trDone : []);
          const lim = (c0[k] || 0) + inc.filter((x) => goneSig(x) === k).length;
          if (c1[k] > lim) { bad = true; await svFlag(env, me.id, cid, 'lock:nhan_ban:' + k.slice(0, 24), lim, c1[k], lim); }
        }
      }
      let diff = lockDiff(base, s1[cid], []);
      if (!diff.length) continue;
      if (!inc) inc = await lockIncoming(env, me.id, Array.isArray(base.trDone) ? base.trDone : []);
      const grants = await lockGrants(env, me.id);
      diff = lockDiff(base, s1[cid], inc.concat(grants));
      for (const [what, old, nw] of diff) {
        if (!/^(bac|pham|lo):/.test(what) || String(env.SV_EQ_ENFORCE || '1') !== '0') bad = true;   // 3 kiểm tra này mặc định CHẶN THẬT (cũng ghi tk_ach 'lock:bac:*' / 'lock:pham:*' / 'lock:lo:*'); đặt SV_EQ_ENFORCE=0 để chỉ ghi log
        await svFlag(env, me.id, cid, 'lock:' + what, old, nw, old);
      }
    }
    if (bad && sv2Block(env)) return J({ ok: false, hack: true });
  } catch (e) { console.error('[lock]', e && e.message); }
  return null;
}

/* ── LÃNH ĐỊA: máy chủ trừ tiền / quỹ và tăng cấp ── */
const G_CREATE = { flag: ['gold', 1e7], fruit: ['gold', 15e6], weapon: ['gem', 1000], animal: ['gem', 1000] };
const G_ACT_DAY = 3000;   // đồng tím / cống hiến từ hoạt động: tối đa mỗi người mỗi ngày
const G_BUILD = ['pc', 'bg', 'ts', 'cd', 'cc', 'ck', 'tb', 'kk'], G_SKILL = ['tt', 'pb', 'pt', 'tx'];
// cộng / trừ tiền trong bản lưu nhân vật đang chơi
const svMoney = (env, uid, cur, delta) => svEdit(env, uid, async (S) => {
  if (svNum(S[cur]) + delta < 0) return { err: 'Không đủ ' + (cur === 'gem' ? 'ngọc xanh' : 'vàng') };
  S[cur] = svNum(S[cur]) + delta;
  return { changed: true, ok: true };
});
function guildShared(st) {
  const sh = st.shared && typeof st.shared === 'object' ? st.shared : (st.shared = {});
  sh.b = sv2Obj(sh.b); sh.sk = sv2Obj(sh.sk);
  for (const k of G_BUILD) sh.b[k] = Math.max(1, Math.min(10, Math.floor(svNum(sh.b[k])) || 1));
  for (const k of G_SKILL) sh.sk[k] = Math.max(0, Math.min(10, Math.floor(svNum(sh.sk[k]))));
  return sh;
}
// máy giáo chủ gửi trạng thái chung lên: cấp công trình / kỹ năng không được cao hơn bản máy chủ
function guildClampShared(prev, sh) {
  const flags = [], pb = sv2Obj(prev && prev.b), pk = sv2Obj(prev && prev.sk);
  sh.b = sv2Obj(sh.b); sh.sk = sv2Obj(sh.sk);
  for (const k of G_BUILD) { const lim = Math.floor(svNum(pb[k])) || 1; if (svNum(sh.b[k]) > lim) { flags.push('b_' + k); sh.b[k] = lim; } }
  for (const k of G_SKILL) { const lim = Math.floor(svNum(pk[k])); if (svNum(sh.sk[k]) > lim) { flags.push('sk_' + k); sh.sk[k] = lim; } }
  return flags;
}
async function guildSpend(b, me, env) {
  await ensureGuild2(env);
  const a = String(b.a || ''), k = String(b.k || ''), now = Date.now();
  const m = await env.DB.prepare('SELECT guild_id,role FROM tk_gmem WHERE user_id=?').bind(me.id).first();
  if (!m) return J({ ok: false, err: 'Bạn chưa có lãnh địa' });
  if (a !== 'don' && m.role !== 'chu') return J({ ok: false, err: 'Chỉ Giáo Chủ mới được nâng cấp' });
  if (!['don', 'sk', 'b', 'xu'].includes(a)) return J({ ok: false, err: 'Lệnh không hợp lệ' });
  const n = a === 'don' ? Math.floor(svNum(b.n)) : 0;
  let paid = null;
  if (a === 'don') {
    if (!(n >= 10000 && n <= 1e12)) return J({ ok: false, err: 'Góp tối thiểu 10.000 vàng' });
    paid = await svMoney(env, me.id, 'gold', -n);
    if (paid.err) return J({ ok: false, err: paid.err });
  }
  const fail = async (err) => { let svV; if (paid) { const x = await svMoney(env, me.id, 'gold', n); svV = x.svV; } return J({ ok: false, err, svV }); };
  for (let tries = 0; tries < 4; tries++) {
    const g = await env.DB.prepare('SELECT state,COALESCE(rev,0) AS rev FROM tk_guilds WHERE id=?').bind(m.guild_id).first();
    if (!g) return fail('Không tìm thấy bang');
    let st; try { st = Object.assign(newGState(), JSON.parse(g.state || '{}')); } catch (e) { st = newGState(); }
    const sh = guildShared(st), d = { bank: 0, xu: 0, pres: 0, mine: 0 };
    let lv = 0;
    if (a === 'don') { const cg = Math.floor(n / 10000); d.bank = n; d.xu = cg; d.mine = cg; }
    else if (a === 'sk') {
      if (!G_SKILL.includes(k) || sh.sk[k] >= 10) return fail('Kỹ năng đã tối đa');
      const cost = 1e7 * Math.pow(2, sh.sk[k]);
      if (svNum(st.bank) < cost) return fail('Quỹ bang không đủ');
      d.bank = -cost; d.pres = Math.floor(cost / 10); lv = ++sh.sk[k];
    } else if (a === 'b') {
      if (!G_BUILD.includes(k) || sh.b[k] >= 10 || (k !== 'cd' && sh.b[k] >= sh.b.cd)) return fail('Chưa nâng được công trình này');
      const cost = 100000 * sh.b[k] * sh.b[k];
      if (svNum(st.bank) < cost) return fail('Quỹ bang không đủ');
      d.bank = -cost; d.pres = Math.floor(cost / 10); lv = ++sh.b[k];
    } else {
      if (sh.b.cd >= 10) return fail('Bang đã đạt cấp tối đa');
      const cost = 50000 * Math.pow(2, sh.b.cd - 1);
      if (svNum(st.xu) < cost) return fail('Không đủ đồng tím');
      d.xu = -cost; d.pres = Math.floor(cost / 2); lv = ++sh.b.cd;
    }
    for (const f of ['bank', 'xu', 'pres']) st[f] = Math.max(0, Math.floor(svNum(st[f]) + d[f]));
    if (a !== 'don') st.sver = (st.sver || 0) + 1;
    const u = await env.DB.prepare('UPDATE tk_guilds SET state=?,pres=?,lvl=?,rev=COALESCE(rev,0)+1 WHERE id=? AND COALESCE(rev,0)=?').bind(JSON.stringify(st), st.pres, lvlOf(st), m.guild_id, g.rev).run();
    if (!u.meta || u.meta.changes !== 1) continue;
    if (d.mine) await env.DB.prepare('UPDATE tk_gmem SET contrib=COALESCE(contrib,0)+?,seen=? WHERE user_id=?').bind(d.mine, now, me.id).run();
    return J({ ok: true, a, k, lv, d, gold: n, svV: paid ? paid.svV : undefined, b: sh.b, sk: sh.sk });
  }
  return fail('Máy chủ bận, thử lại');
}

// [BÁN TRANG BỊ] máy chủ kiểm tra món đồ, tự tính giá (1% giá bậc × chỉ số ngẫu nhiên, khớp data() + qv() trong game) rồi cộng vàng vào bản lưu
async function svSell(b, me, env) {
  const id = String(b.id || ''), lv = Math.floor(svNum(b.lv));
  if (!SV.cats.includes(id) || lv < 1 || lv > 40) return J({ ok: false, err: 'Trang bị không hợp lệ' });
  const r = await svEdit(env, me.id, async (S) => {
    if (svNum(S.sm) < (lv - 1) * 2e6) return { err: 'Sức mạnh chưa đủ để có trang bị bậc này' };
    let q;
    if (b.worn) {
      if (Math.floor(svNum(sv2Obj(S.equip)[id])) !== lv) return { err: 'Không có món này' };
      q = sv2Obj(S.equipQ)[id];
      for (const f of ['equip', 'equipQ', 'equipS', 'equipU', 'equipR']) if (S[f]) S[f][id] = 0;
      if (S.equipG) S.equipG[id] = '';
    } else {
      const bag = Array.isArray(S.forgeBag) ? S.forgeBag : [], n = (v) => Math.floor(svNum(v));
      const i = bag.findIndex((x) => x && x.id === id && n(x.lv) === lv && String(x.g || '') === String(b.g || '') && (x.q > 1 ? x.q : 0) === (b.q > 1 ? b.q : 0) && n(x.s) === n(b.s) && n(x.u) === n(b.u) && n(x.r) === n(b.r));
      if (i < 0) return { err: 'Không có món này trong hành trang' };
      q = bag[i].q; bag.splice(i, 1);
    }
    const gold = Math.floor(Math.round(100000 * Math.pow(1.8, lv - 1)) * 0.01 * Math.max(1, Math.min(1.5, svNum(q) || 1)));
    S.gold = svNum(S.gold) + gold;
    return { changed: true, ok: true, gold };
  });
  if (r.err) return J({ ok: false, err: r.err });
  delete r.changed;
  return J(r);
}
// [MUA TRANG BỊ] máy chủ trừ vàng và cấp đồ (giá + mốc Sức mạnh khớp data() trong game)
async function svBuy(b, me, env) {
  const id = String(b.id || ''), lv = Math.floor(svNum(b.lv));
  if (!SV.cats.includes(id) || lv < 1 || lv > 40) return J({ ok: false, err: 'Trang bị không hợp lệ' });
  const r = await svEdit(env, me.id, async (S) => {
    const cost = Math.round(100000 * Math.pow(1.8, lv - 1));
    if (svNum(S.sm) < (lv - 1) * 2e6) return { err: 'Sức mạnh chưa đủ' };
    if (svNum(S.gold) < cost) return { err: 'Không đủ vàng' };
    S.gold -= cost;
    for (const f of ['equip', 'equipQ', 'equipS', 'equipU', 'equipR', 'equipG']) if (!S[f] || typeof S[f] !== 'object') S[f] = {};
    for (const f of ['equipQ', 'equipS', 'equipU', 'equipR']) S[f][id] = 0;
    S.equip[id] = lv; S.equipG[id] = String(b.g || '').slice(0, 8);
    return { changed: true, ok: true };
  });
  if (r.err) return J({ ok: false, err: r.err });
  delete r.changed;
  return J(r);
}

/* ═════ THÚ CƯỠI: MÁY CHỦ TÍNH ═════
   Mọi thay đổi thú cưỡi (mua · cưỡi · nâng cấp · ghép mảnh · tách · mặc / tháo) đi qua /sv/mount: máy chủ trừ vàng/ngọc, tung số ngẫu nhiên, cộng Sức mạnh.
   Sổ thú cưỡi nằm riêng trong bảng tk_svmt (theo người chơi + nhân vật). Khi /save: own · ride · spd · lv · xp · pt · pr · eqp · roll luôn bị đặt về đúng sổ máy chủ;
   đá nâng cấp (itm) và mảnh (fr) chỉ được tăng bằng "xô hạn mức" (nạp dần theo thời gian + phần máy chủ tung ở /sv/drop) → sửa file lưu không tạo ra thú / đá / mảnh.
   Biến môi trường: SV_MT=0 tắt · SV_MT_SEED=1 nhận bản lưu hiện có làm sổ (dùng 1 lần để chuyển nhân vật cũ) · SV_MT_ITM_CAP/RATE · SV_MT_FR_CAP/RATE */
const MT_K = {"hacma": "hp", "lacda": "mp", "heo": "atk", "huou": "crit", "soi": "critRes", "holy": "precision", "bachho": "evasion", "kylan": "armor", "thanhlong": "armorBreak", "sutu": "block", "gau": "blockBreak", "hacbao": "hp", "ungsu": "mp", "phuonghoang": "atk", "langhac": "crit", "mama": "critRes", "voi": "precision", "linhduong": "evasion", "tuhon": "armor", "xichlong": "armorBreak", "hoxich": "block", "langbang": "blockBreak", "machu": "hp", "nhamthach": "mp", "ngulam": "atk", "ngutim": "crit", "csauhoa": "critRes", "csaubang": "precision", "csaudoc": "evasion", "csaukim": "armor"};
const MT_STAT = { hp: { g: 1e8, sm: 2e5 }, mp: { g: 1e8, sm: 2e5 }, atk: { p: 5000, sm: 5e5 }, crit: { p: 5000, sm: 1e6 }, critRes: { p: 5000, sm: 1e6 }, precision: { p: 5000, sm: 1e6 }, evasion: { p: 5000, sm: 1e6 }, armor: { p: 5000, sm: 1e6 }, armorBreak: { p: 5000, sm: 1e6 }, block: { p: 4000, sm: 5e5 }, blockBreak: { p: 4000, sm: 5e5 } };
const MT_SLOTS = ['dau', 'than', 'truoc', 'sau', 'duoi'];
const MT_SET = [[10, 15], [10, 15], [10, 15], [15, 25], [5, 8]];   // dòng ẩn của 5 set: [thấp, cao] %
const MT_MAXLV = 10, MT_FRAGN = 50, MT_DISBACK = 20, MT_PLO = 1, MT_PHI = 3;
const mtXpNeed = (l) => Math.round(1000 * Math.pow(1.5, l - 1));
const mtKeyOk = (k) => typeof k === 'string' && /^[1-5]_(dau|than|truoc|sau|duoi)$/.test(k);
const MT_PROT = ['own', 'ride', 'spd', 'lv', 'xp', 'pt', 'pr', 'eqp', 'eq', 'roll'];
let mtReady = null;
function ensureMt(env) {
  if (!mtReady) mtReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_svmt(user_id INTEGER NOT NULL,cid TEXT NOT NULL,mt TEXT NOT NULL,bi REAL NOT NULL DEFAULT 0,bf REAL NOT NULL DEFAULT 0,t INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(user_id,cid))').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_svmtg(user_id INTEGER PRIMARY KEY,gi REAL NOT NULL DEFAULT 0,gf REAL NOT NULL DEFAULT 0)').run();
    await ensureSv(env);
  })().catch((e) => { mtReady = null; throw e; });
  return mtReady;
}
function mtCfg(env) {
  return { itmCap: svEnv(env, 'SV_MT_ITM_CAP', 300), itmRate: svEnv(env, 'SV_MT_ITM_RATE', 0.05), frCap: svEnv(env, 'SV_MT_FR_CAP', 500), frRate: svEnv(env, 'SV_MT_FR_RATE', 0.1) };
}
function mtNorm(x) {
  const m = x && typeof x === 'object' && !Array.isArray(x) ? x : {};
  const o = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
  m.own = Array.isArray(m.own) ? [...new Set(m.own.filter((id) => typeof id === 'string' && MT_K[id]))] : [];
  for (const f of ['spd', 'lv', 'xp', 'fr', 'pt', 'eqp', 'pr', 'eq']) m[f] = o(m[f]);
  m.itm = Math.max(0, Math.floor(svNum(m.itm)));
  for (const k of Object.keys(m.fr)) { const v = Math.floor(svNum(m.fr[k])); if (!mtKeyOk(k) || v <= 0) delete m.fr[k]; else m.fr[k] = v; }
  if (typeof m.ride !== 'string' || !m.own.includes(m.ride)) m.ride = null;
  m.v2 = 1;
  return m;
}
const mtLv = (m, id) => Math.max(1, Math.min(MT_MAXLV, Math.floor(svNum(m.lv[id])) || 1));
function mtSetActive(m) {
  let sid = 0;
  for (const sl of MT_SLOTS) {
    const key = m.eqp[sl];
    if (!mtKeyOk(key) || key.split('_')[1] !== sl) return 0;
    const id = +key.split('_')[0];
    if (!sid) sid = id; else if (sid !== id) return 0;
  }
  return sid;
}
const mtOwnsFull = (m, sid) => MT_SLOTS.every((sl) => Math.floor(svNum(m.pt[sid + '_' + sl])) > 0);
function mtFixRoll(m) {
  const id = mtSetActive(m);
  if (!id) { m.roll = null; return; }
  if (!m.roll || m.roll.set !== id) { const [lo, hi] = MT_SET[id - 1]; m.roll = { set: id, v: lo + rwI(hi - lo + 1) }; }
}
// sổ máy chủ của (người chơi, nhân vật). Chưa có sổ: SV_MT_SEED=1 → lấy theo bản lưu (1 lần), mặc định bắt đầu từ trống
async function mtLoad(env, uid, cid, S) {
  await ensureMt(env);
  const r = await env.DB.prepare('SELECT mt,bi,bf,t FROM tk_svmt WHERE user_id=? AND cid=?').bind(uid, cid).first();
  const c = mtCfg(env);
  if (r) { try { return { m: mtNorm(JSON.parse(r.mt)), bi: svNum(r.bi), bf: svNum(r.bf), t: svNum(r.t), row: true }; } catch (e) { /* hỏng → dựng lại bên dưới */ } }
  let seed = {};
  if (String(env.SV_MT_SEED || '0') === '1' && S && S.mt && typeof S.mt === 'object') { try { seed = JSON.parse(JSON.stringify(S.mt)); } catch (e) { seed = {}; } }
  return { m: mtNorm(seed), bi: c.itmCap, bf: c.frCap, t: Date.now(), row: false };
}
async function mtSave(env, uid, cid, L) {
  await env.DB.prepare('INSERT INTO tk_svmt(user_id,cid,mt,bi,bf,t) VALUES(?,?,?,?,?,?) ON CONFLICT(user_id,cid) DO UPDATE SET mt=excluded.mt,bi=excluded.bi,bf=excluded.bf,t=excluded.t')
    .bind(uid, cid, JSON.stringify(L.m), L.bi, L.bf, L.t).run();
}
async function mtGrant(env, uid, gi, gf) {   // máy chủ vừa tung đá / mảnh thú cưỡi → cộng vào hạn mức được tăng ở lần /save kế
  if (!(gi > 0 || gf > 0)) return;
  try { await ensureMt(env); await env.DB.prepare('INSERT INTO tk_svmtg(user_id,gi,gf) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET gi=gi+?,gf=gf+?').bind(uid, gi || 0, gf || 0, gi || 0, gf || 0).run(); } catch (e) { /* không chặn thưởng */ }
}
// /save: ép bản lưu của máy khách về đúng sổ máy chủ. Trả về thú cưỡi đã chỉnh (để máy khách nạp lại) nếu có chỗ bị sửa, ngược lại null.
async function svMtClamp(env, uid, cid, S) {
  const L = await mtLoad(env, uid, cid, S), sm = L.m, c = mtCfg(env), now = Date.now();
  const cm = mtNorm(S.mt && typeof S.mt === 'object' && !Array.isArray(S.mt) ? S.mt : {});
  const norm = (v) => JSON.stringify(v == null ? null : v);
  let fixed = !(S.mt && typeof S.mt === 'object');
  const why = [];
  for (const f of MT_PROT) {
    if (norm(cm[f]) !== norm(sm[f])) {
      fixed = true; why.push(f);
      if (sm[f] == null) { if (f === 'ride') cm[f] = null; else delete cm[f]; } else cm[f] = JSON.parse(JSON.stringify(sm[f]));
    }
  }
  // đá + mảnh: xô hạn mức
  const dt = Math.max(0, Math.min(86400, (now - L.t) / 1000));
  let gi = 0, gf = 0;
  try { const g = await env.DB.prepare('SELECT gi,gf FROM tk_svmtg WHERE user_id=?').bind(uid).first(); if (g) { gi = Math.floor(svNum(g.gi)); gf = Math.floor(svNum(g.gf)); } } catch (e) { /* bảng chưa có dòng */ }
  let bi = L.bi + gi, bf = L.bf + gf;
  const acc = (b, g, cap, rate) => (b >= cap ? b : Math.min(cap, b + rate * dt));
  bi = acc(bi, gi, c.itmCap, c.itmRate); bf = acc(bf, gf, c.frCap, c.frRate);
  const gainI = cm.itm - sm.itm;
  if (gainI > 0) {
    const take = Math.min(gainI, Math.floor(bi));
    bi -= take; cm.itm = sm.itm + take;
    if (gainI > take) { fixed = true; why.push('itm'); await svFlag(env, uid, cid, 'mt_itm', sm.itm, sm.itm + gainI, sm.itm + take); }
  }
  let left = Math.floor(bf), cut = false;
  const keys = [...new Set([...Object.keys(cm.fr), ...Object.keys(sm.fr)])].sort();
  const nf = {};
  for (const k of keys) {
    const a = Math.floor(svNum(cm.fr[k])), z = Math.floor(svNum(sm.fr[k]));
    let v = a;
    if (a > z) { const take = Math.min(a - z, left); left -= take; bf -= take; v = z + take; if (a - z > take) cut = true; }
    if (v > 0) nf[k] = v;
  }
  if (cut) { fixed = true; why.push('fr'); await svFlag(env, uid, cid, 'mt_frag', 0, 0, 0); }
  cm.fr = nf;
  L.m = cm; L.bi = bi; L.bf = bf; L.t = now;
  if (norm(cm.fr) !== norm(sm.fr) || cm.itm !== sm.itm || !L.row || why.length) { /* ghi sổ */ }
  await mtSave(env, uid, cid, L);
  if (gi || gf) { try { await env.DB.prepare('UPDATE tk_svmtg SET gi=MAX(0,gi-?),gf=MAX(0,gf-?) WHERE user_id=?').bind(gi, gf, uid).run(); } catch (e) { /* bỏ qua */ } }
  if (why.some((w) => w !== 'itm' && w !== 'fr')) await svFlag(env, uid, cid, 'mt_forged:' + why.join(','), 0, 0, 0);
  S.mt = cm;
  return fixed ? cm : null;
}
async function svMount(b, me, env) {
  const a = String(b.a || ''), id = String(b.id || ''), key = String(b.k || ''), slot = String(b.s || '');
  let L = null, cidX = '';
  const r = await svEdit(env, me.id, async (S, cid) => {
    cidX = cid;
    L = await mtLoad(env, me.id, cid, S);
    const m = L.m, out = {};
    const ownsMount = (x) => m.own.includes(x);
    if (a === 'buy') {
      const k = MT_K[id], d = k && MT_STAT[k];
      if (!d) return { err: 'Thú cưỡi không hợp lệ' };
      if (ownsMount(id)) return { err: 'Bạn đã có thú cưỡi này' };
      if (d.g) { if (svNum(S.gold) < d.g) return { err: 'Không đủ vàng (cần ' + d.g.toLocaleString('en-US') + ' vàng)' }; S.gold = svNum(S.gold) - d.g; }
      else { if (svNum(S.gem) < d.p) return { err: 'Không đủ ngọc xanh' }; S.gem = svNum(S.gem) - d.p; }
      m.own.push(id); m.spd[id] = 15 + rwI(6); S.sm = svNum(S.sm) + d.sm; out.smg = d.sm;
    } else if (a === 'ride') {
      if (!ownsMount(id)) return { err: 'Bạn chưa có thú cưỡi này' };
      m.ride = m.ride === id ? null : id;
    } else if (a === 'upg') {
      if (!ownsMount(id)) return { err: 'Bạn chưa có thú cưỡi này' };
      if (m.ride !== id) return { err: 'Hãy cưỡi thú này trước khi nâng cấp' };
      if (m.itm < 1) return { err: 'Bạn chưa có Đá nâng cấp thú cưỡi' };
      let l = mtLv(m, id), xp = Math.max(0, svNum(m.xp[id])) + m.itm;
      const l0 = l; m.itm = 0;
      while (l < MT_MAXLV && xp >= mtXpNeed(l)) { xp -= mtXpNeed(l); l++; }
      if (l >= MT_MAXLV) xp = 0;
      m.lv[id] = l; m.xp[id] = xp;
      const smg = l > l0 ? MT_STAT[MT_K[id]].sm * (l - l0) : 0;
      if (smg) S.sm = svNum(S.sm) + smg;
      out.smg = smg; out.l0 = l0; out.l = l;
    } else if (a === 'emk') {
      if (!mtKeyOk(key)) return { err: 'Bộ phận không hợp lệ' };
      if (Math.floor(svNum(m.fr[key])) < MT_FRAGN) return { err: 'Chưa đủ ' + MT_FRAGN + ' mảnh' };
      m.fr[key] = Math.floor(svNum(m.fr[key])) - MT_FRAGN; if (m.fr[key] <= 0) delete m.fr[key];
      const was = Math.floor(svNum(m.pt[key]));
      m.pt[key] = was + 1;
      if (!was || !m.pr[key]) m.pr[key] = MT_PLO + rwI(MT_PHI - MT_PLO + 1);
      out.k = key;
    } else if (a === 'edis') {
      if (!mtKeyOk(key)) return { err: 'Bộ phận không hợp lệ' };
      const sid = +key.split('_')[0];
      const list = mtOwnsFull(m, sid) ? MT_SLOTS.map((sl) => sid + '_' + sl) : (Math.floor(svNum(m.pt[key])) > 0 ? [key] : []);
      if (!list.length) return { err: 'Không có bộ phận để tách' };
      for (const kk of list) {
        const sl = kk.split('_')[1];
        m.pt[kk] = Math.floor(svNum(m.pt[kk])) - 1;
        m.fr[kk] = Math.floor(svNum(m.fr[kk])) + MT_DISBACK;
        if (m.pt[kk] <= 0) { delete m.pt[kk]; delete m.pr[kk]; if (m.eqp[sl] === kk) delete m.eqp[sl]; }
      }
      out.n = list.length;
    } else if (a === 'eput') {
      if (!MT_SLOTS.includes(slot) || !mtKeyOk(key) || key.split('_')[1] !== slot) return { err: 'Bộ phận không hợp lệ' };
      if (!m.own.length) return { err: 'Cần có thú cưỡi mới mặc được trang bị' };
      if (!(Math.floor(svNum(m.pt[key])) > 0)) return { err: 'Bạn chưa có bộ phận này' };
      const sid = +key.split('_')[0];
      if (mtOwnsFull(m, sid)) for (const sl of MT_SLOTS) m.eqp[sl] = sid + '_' + sl; else m.eqp[slot] = key;
    } else if (a === 'eoff') {
      if (!MT_SLOTS.includes(slot)) return { err: 'Bộ phận không hợp lệ' };
      const cur = m.eqp[slot];
      if (cur && mtSetActive(m) === +String(cur).split('_')[0]) for (const sl of MT_SLOTS) delete m.eqp[sl]; else delete m.eqp[slot];
    } else return { err: 'Lệnh thú cưỡi không hợp lệ' };
    mtFixRoll(m);
    S.mt = m;
    return { changed: true, ...out, mt: m, gold: S.gold, gem: S.gem, sm: S.sm, after: async () => { L.t = Date.now(); await mtSave(env, me.id, cid, L); } };
  });
  if (r.err) return J({ ok: false, err: r.err });
  delete r.changed; delete r.after;
  return J({ ...r, ok: true, a });
}


/* ═════ SỨC MẠNH (S.sm): MÁY CHỦ TỰ TÍNH ═════
   Mỗi đòn đánh quái cho TN = SM = floor(sát thương / 4). Máy khách chỉ báo "đã đánh N đòn vào mục tiêu giáp X" (/sv/hit, gộp theo 2 giây);
   máy chủ tự tính sát thương bằng chỉ số THẬT trong bản lưu (Tấn công, Bạo kích, Phá giáp) với đúng công thức trong game rồi ghi vào sổ "SM chờ cộng".
   Khi /save: Sức mạnh chỉ được tăng đúng bằng phần máy chủ đã tính (cộng theo sổ) + phần máy chủ tự cộng ở các lệnh /sv/* khác (đã nằm trong bản lưu máy chủ giữ). Sửa S.sm trong file lưu → bị đặt lại.
   Biến môi trường: SV_SMAUTH=0 tắt · SV_SM_SEED=1 nhận SM hiện có khi đổi nhân vật chưa có sổ · SV_HIT_RATE (đòn/giây, mặc định 15) · SV_HIT_BURST (mặc định 30) */
let hitReady = null;
function ensureHit(env) {
  if (!hitReady) hitReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_svhit(user_id INTEGER NOT NULL,cid TEXT NOT NULL,sm REAL NOT NULL DEFAULT 0,p REAL NOT NULL DEFAULT 0,ht INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(user_id,cid))').run();
    await ensureSv(env);
  })().catch((e) => { hitReady = null; throw e; });
  return hitReady;
}
async function svHit(b, me, env) {
  await ensureHit(env);
  const sv = await env.DB.prepare('SELECT data FROM tk_saves WHERE user_id=?').bind(me.id).first();
  const t = sv && (await unpackSave(sv.data));
  let o = null, S = null;
  try { o = t && JSON.parse(t); S = o && JSON.parse(o['chibi-rpg'] || 'null'); } catch (e) { /* hỏng */ }
  if (!S || typeof S !== 'object') return J({ ok: false, err: 'Chưa có dữ liệu nhân vật trên máy chủ' });
  const cid = svCid(o), now = Date.now();
  const row = await env.DB.prepare('SELECT sm,p,ht FROM tk_svhit WHERE user_id=? AND cid=?').bind(me.id, cid).first();
  const dt = row && row.ht ? Math.min(30, Math.max(0.2, (now - row.ht) / 1000)) : 5;
  let room = Math.floor(svEnv(env, 'SV_HIT_BURST', 30) + svEnv(env, 'SV_HIT_RATE', 15) * dt), asked = 0;   // số đòn tối đa có thể đánh được trong khoảng thời gian từ lần báo trước
  const atk = Math.max(1, svNum(S.atk) || 10), ab = svNum(S.armorBreak), cr = Math.min(1, Math.max(0, svNum(S.crit)) / 100);
  let gain = 0, hits = 0;
  for (const g of (Array.isArray(b.h) ? b.h : []).slice(0, 40)) {
    if (!Array.isArray(g)) continue;
    let n = rwInt(g[1], 0, 1000); asked += n;
    n = Math.min(n, room); room -= n;
    if (n <= 0) continue;
    hits += n;
    if (g[2]) { gain += n * Math.max(1, Math.floor(10 / 4)); continue; }   // bia tập: mỗi đòn 10 sát thương
    const armor = Math.min(1e6, Math.max(0, svNum(g[0])));
    const sur = 1 + Math.floor(Math.max(0, ab - armor) / 10) * 0.1 / 100;
    const dm = Math.max(1, Math.round(atk * sur * (1 - Math.min(0.9, Math.max(0, armor - ab) * 0.001))));
    for (let i = 0; i < n; i++) gain += Math.max(1, Math.floor((rwR() < cr ? dm * 2 : dm) / 4));
  }
  if (asked > hits) await svFlag(env, me.id, cid, 'hit_rate', hits, asked, hits);
  await env.DB.prepare('INSERT INTO tk_svhit(user_id,cid,sm,p,ht) VALUES(?,?,?,?,?) ON CONFLICT(user_id,cid) DO UPDATE SET p=p+?,ht=?')
    .bind(me.id, cid, svNum(S.sm), gain, now, gain, now).run();
  return J({ ok: true, gain, hits });
}
// /save: Sức mạnh chỉ được tăng đúng bằng phần "chờ cộng" máy chủ đã tính. Trả về {sm} (giá trị đúng) nếu phải sửa, ngược lại null.
async function svSmClamp(env, uid, cid, S, oldS) {
  await ensureHit(env);
  const row = await env.DB.prepare('SELECT sm,p FROM tk_svhit WHERE user_id=? AND cid=?').bind(uid, cid).first();
  const base = oldS ? svNum(oldS.sm) : row ? svNum(row.sm) : (String(env.SV_SM_SEED || '0') === '1' ? svNum(S.sm) : 0);
  let p = row ? svNum(row.p) : 0, fix = null;
  const gain = svNum(S.sm) - base;
  if (gain > 0) {
    const ok = Math.min(gain, p);
    p -= ok;
    if (gain > ok) { await svFlag(env, uid, cid, 'sm_cut', base, base + gain, base + ok); S.sm = base + ok; fix = { sm: S.sm }; }
  }
  await env.DB.prepare('INSERT INTO tk_svhit(user_id,cid,sm,p,ht) VALUES(?,?,?,?,0) ON CONFLICT(user_id,cid) DO UPDATE SET sm=excluded.sm,p=excluded.p').bind(uid, cid, svNum(S.sm), p).run();
  return fix;
}

/* ═════ [MÁY CHỦ TÍNH] THƯỞNG CỘT MỐC SỨC MẠNH: mỗi 10.000.000 SM nhận 1 chỉ số ngẫu nhiên ═════
   Máy khách chỉ gọi /sv/moc {}. Máy chủ lấy S.sm (đã bị svSmClamp khóa theo đòn đánh thật), so với số mốc đã nhận lưu trong sổ tk_svmoc
   (sổ này KHÔNG nằm trong file lưu nên hạ S.smMilestones để nhận lại cũng vô ích), tự tung từng mốc, tự cộng chỉ số vào bản lưu máy chủ.
   Mỗi mốc cộng thêm Sức mạnh tương đương của chỉ số nhận (bảng SV_WHITE). Tỉ lệ + mức cộng khớp checkPowerMilestones() cũ: HP 40 / MP 40 / Sức đánh 15 / Bạo kích, Giáp, Chính xác, Né tránh mỗi cái 1 (mỗi lần cộng 0,1). */
const SV_MOC = { each: 1e7, maxPerCall: 300, lxMax: 50,
  pool: [['hp', 40], ['mp', 40], ['atk', 15], ['crit', 1], ['armor', 1], ['precision', 1], ['evasion', 1]],
  add: { hp: 20, mp: 20, atk: 1, crit: 0.1, armor: 0.1, precision: 0.1, evasion: 0.1 },
  def: { hp: 200, mp: 200, atk: 10, crit: 0, armor: 0, precision: 0, evasion: 0 },
  lbl: { hp: 'HP', mp: 'MP', atk: 'Sức đánh', crit: 'Bạo kích', armor: 'Giáp', precision: 'Chính xác', evasion: 'Né tránh' } };
let mocReady = null;
function ensureMoc(env) {
  if (!mocReady) mocReady = env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_svmoc(user_id INTEGER NOT NULL,cid TEXT NOT NULL,mk INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(user_id,cid))').run().catch((e) => { mocReady = null; throw e; });
  return mocReady;
}
async function svMoc(b, me, env) {
  await ensureMoc(env);
  let pending = null;   // {cid, mk} cần ghi vào sổ sau khi bản lưu đã cập nhật
  const r = await svEdit(env, me.id, async (S, cid) => {
    const target = Math.floor(Math.max(0, svNum(S.sm)) / SV_MOC.each);
    const row = await env.DB.prepare('SELECT mk FROM tk_svmoc WHERE user_id=? AND cid=?').bind(me.id, cid).first();
    const inSave = Math.max(0, Math.floor(svNum(S.smMilestones)));
    let mk = row ? Math.max(svNum(row.mk), inSave) : inSave;   // lần đầu: lấy theo bản lưu; sau đó sổ máy chủ là căn cứ
    if (mk >= target) {   // không có mốc mới: không sửa bản lưu, chỉ báo lại số mốc để máy khách đồng bộ
      if (!row || svNum(row.mk) < mk) await env.DB.prepare('INSERT INTO tk_svmoc(user_id,cid,mk) VALUES(?,?,?) ON CONFLICT(user_id,cid) DO UPDATE SET mk=MAX(mk,excluded.mk)').bind(me.id, cid, mk).run();
      return { ok: true, n: 0, mk, left: 0, d: {} };
    }
    const n = Math.min(target - mk, SV_MOC.maxPerCall);
    const d = {}; let tot = 0, smg = 0, done = 0; for (const q of SV_MOC.pool) tot += q[1];
    if (!Array.isArray(S.lxQ)) S.lxQ = [];
    for (let i = 0; i < SV_MOC.maxPerCall && mk < Math.floor(Math.max(0, svNum(S.sm)) / SV_MOC.each); i++) {   // tính lại sau mỗi mốc: SM cộng kèm có thể mở thêm mốc
      mk++; done++;
      if (S.lxQ.length < SV_MOC.lxMax) S.lxQ.push('Mốc ' + (mk * 10) + 'tr sức mạnh');   // lì xì lãnh địa kèm theo mỗi mốc (như bản cũ)
      let x = rwR() * tot, k = SV_MOC.pool[SV_MOC.pool.length - 1][0];
      for (const q of SV_MOC.pool) { x -= q[1]; if (x < 0) { k = q[0]; break; } }
      const cur = S[k] == null ? SV_MOC.def[k] : svNum(S[k]);
      const nv = Math.min(SV.statMax[k], Math.round((cur + SV_MOC.add[k]) * 10) / 10);
      d[k] = Math.round(((d[k] || 0) + (nv - cur)) * 10) / 10;
      S[k] = nv;
      const g = nv - cur, sg = g > 0 ? Math.round(SV_WHITE[k].sm * g / SV_WHITE[k].a) : 0;   // sức mạnh tương đương (cùng bảng Rương Trắng)
      S.sm = svNum(S.sm) + sg; smg += sg;
    }
    S.smMilestones = mk;
    pending = { cid, mk };
    const msg = Object.keys(d).filter((k) => d[k] > 0).map((k) => SV_MOC.lbl[k] + ' +' + String(d[k]).replace('.', ',') + (k === 'crit' || k === 'precision' || k === 'evasion' ? '%' : '')).join(', ');
    return { changed: true, ok: true, n: done, mk, left: Math.floor(Math.max(0, svNum(S.sm)) / SV_MOC.each) - mk, d, smg, msg, lxQ: S.lxQ };
  });
  if (r.err) return J({ ok: false, err: r.err });
  if (pending) await env.DB.prepare('INSERT INTO tk_svmoc(user_id,cid,mk) VALUES(?,?,?) ON CONFLICT(user_id,cid) DO UPDATE SET mk=MAX(mk,excluded.mk)').bind(me.id, pending.cid, pending.mk).run();
  delete r.changed;
  return J({ ...r, ok: true });
}

async function svRoute(path, b, me, env) {
  if (path === '/sv/buy') return svBuy(b, me, env);
  if (path === '/sv/sell') return svSell(b, me, env);
  if (path === '/sv/press') return svPress(b, me, env);
  if (path === '/sv/pet') return svPet(b, me, env);
  if (path === '/sv/box') return svBox(b, me, env);
  if (path === '/sv/tui') return svTui(b, me, env);
  if (path === '/sv/shop') return svShop(b, me, env);
  if (path === '/sv/quest') return svQuest(b, me, env);
  if (path === '/sv/lixi') return svLixi(b, me, env);
  if (path === '/sv/wheel') return svWheel(b, me, env);
  if (path === '/sv/stat') return svStat(b, me, env);
  if (path === '/sv/equip') return svEquip(b, me, env);
  if (path === '/sv/drop') return svDrop(b, me, env);
  if (path === '/sv/bua') return svBua(b, me, env);
  if (path === '/sv/nt') return svNt(b, me, env);
  if (path === '/sv/mount') return svMount(b, me, env);
  if (path === '/sv/hit') return svHit(b, me, env);
  if (path === '/sv/moc') return svMoc(b, me, env);
  return J({ ok: false, err: 'Không có đường dẫn này' }, 404);
}

// /save: (1) bản lưu cũ không được ghi đè thay đổi do máy chủ vừa làm (2) trần tăng Sức mạnh (3) trần tăng Đá + Sao so với phần máy chủ đã cấp
async function svGuard(b, me, env) {
  try {
    if (!me || !b || typeof b.data !== 'string') return null;
    await ensureSv(env);
    const txt = await unpackSave(b.data);
    if (!txt) return null;
    const o = JSON.parse(txt), cid = svCid(o);
    const S = JSON.parse(o['chibi-rpg'] || 'null');
    if (!S || typeof S !== 'object') return null;
    const row = await env.DB.prepare('SELECT ver,sm,t,stn,gr,spent FROM tk_sv WHERE user_id=? AND cid=?').bind(me.id, cid).first();
    const now = Date.now(), sm = Math.max(0, svNum(S.sm)), inv = svInv(S), gr = await svGr(env, me.id);
    if (!row) {   // nhân vật chưa từng qua máy chủ tính: chỉ đặt mốc
      await env.DB.prepare('INSERT OR IGNORE INTO tk_sv(user_id,cid,ver,spent,sm,t,stn,gr) VALUES(?,?,0,0,?,?,?,?)').bind(me.id, cid, sm, now, inv, gr).run();
      return null;
    }
    if ((Math.floor(svNum(S.svV)) || 0) < row.ver) return J({ ok: false, stale: true });
    if (row.stn < 0) {   // hàng cũ chưa có mốc đá/sao: đặt mốc, bỏ qua lần này
      await env.DB.prepare('UPDATE tk_sv SET stn=?,gr=? WHERE user_id=? AND cid=?').bind(inv, gr, me.id, cid).run();
      return null;
    }
    const dt = Math.min(7 * 86400, Math.max(1, (now - row.t) / 1000));
    const smLim = svEnv(env, 'SV_SM_BASE', SV.smBase) + svEnv(env, 'SV_SM_RATE', SV.smRate) * dt;
    const invLim = Math.max(0, gr - row.gr) + SV.stoneBase + SV.stoneRate * dt;
    let bad = false;
    // chỉ số bị sửa thẳng trong dữ liệu lưu: vượt xa trần (×3 + 1000, chừa chỗ cho trang bị/sao/ngọc) → chặn; tiềm năng bất thường → chỉ ghi log (tránh chặn nhầm)
    for (const k of Object.keys(SV.statMax)) {
      if (svNum(S[k]) > SV.statMax[k] * 3 + 1000) { bad = true; await svFlag(env, me.id, cid, 'stat_over:' + k, SV.statMax[k], svNum(S[k]), SV.statMax[k] * 3 + 1000); }
    }
    if (svNum(S.tn) < 0 || svNum(S.tn) + svNum(row.spent) > sm + svEnv(env, 'SV_TN_SLACK', SV.tnSlack)) { await svFlag(env, me.id, cid, 'tn_over', svNum(row.spent), svNum(S.tn), sm + svEnv(env, 'SV_TN_SLACK', SV.tnSlack)); if (String(env.SV_STAT_ENFORCE || '1') !== '0') bad = true; }
    if (sm - row.sm > smLim) { bad = true; await svFlag(env, me.id, cid, 'sm_jump', row.sm, sm, smLim); }
    if (inv - row.stn > invLim) { bad = true; await svFlag(env, me.id, cid, 'stone_jump', row.stn, inv, invLim); }
    // số rương chỉ được tăng bằng phần máy chủ đã cấp (hạ boss, mua chợ, rương trả về từ chợ), so với bản lưu máy chủ đang giữ
    let boxUse = null;
    try {
      const st0 = await env.DB.prepare('SELECT data,updated FROM tk_saves WHERE user_id=?').bind(me.id).first();
      const t0 = st0 && (await unpackSave(st0.data));
      let o0 = null, S0 = null;
      if (t0) { try { o0 = JSON.parse(t0); S0 = JSON.parse(o0['chibi-rpg'] || 'null'); } catch (e) { /* bỏ qua */ } }
      if (S0 && typeof S0 === 'object' && svCid(o0) === cid) {
        const bal = (await env.DB.prepare('SELECT ac,aw,av FROM tk_svbal WHERE user_id=?').bind(me.id).first()) || { ac: 0, aw: 0, av: 0 };
        const mk = {};   // rương trả về từ chợ nay được ghi nhận chính xác ở lúc hạ sạp / hết hạn (svBalAdd), không còn nới ước lượng
        const use = { ac: 0, aw: 0, av: 0 };
        for (const [f, a] of [['chestBox', 'ac'], ['whiteBox', 'aw'], ['wheelBox', 'av']]) {
          const d = Math.floor(svNum(S[f])) - Math.floor(svNum(S0[f]));
          if (d > 0) {
            const take = Math.min(d, svNum(bal[a]));
            use[a] = take;
            if (d - take > (mk[f] || 0)) { bad = true; await svFlag(env, me.id, cid, 'box_jump:' + f, svNum(S0[f]), svNum(S[f]), svNum(S0[f]) + take + (mk[f] || 0)); }
          }
        }
        boxUse = use;
        // [NHÓM 4] vàng tăng giữa 2 lần lưu (so với bản máy chủ đang giữ, đã gồm phần máy chủ tự cộng) chỉ được bằng hạn mức rơi từ quái + phần nới nhỏ
        try {
          const gain = svNum(S.gold) - svNum(S0.gold);
          if (gain > 0) {
            const gr0 = await env.DB.prepare('SELECT a FROM tk_svgold WHERE user_id=?').bind(me.id).first();
            const have = gr0 ? svNum(gr0.a) : 0;
            let cr = 0;   // vàng máy chủ đã cấp thẳng (boss, rương, nạp, quà...) từ sau bản lưu máy chủ đang giữ
            try { await ensureCredits(env); const q = await env.DB.prepare("SELECT COALESCE(SUM(amount),0) AS s FROM tk_credits WHERE user_id=? AND kind='gold' AND (claimed IS NULL OR claimed>?)").bind(me.id, Math.max(0, Number(st0 && st0.updated) || 0) - 5000).first(); cr = Number(q && q.s) || 0; } catch (e) { /* bỏ qua */ }
            const lim = have + cr;   // phần vượt sổ hợp lệ chỉ được lấy từ thùng nới (mặc định 2 triệu, hồi 2 triệu/giờ)
            if (gain > lim && !(await svSlack(env, me.id, 'gold', gain - lim, svEnv(env, 'SV_GOLD_SLACK', 2e6)))) {
              await svFlag(env, me.id, cid, 'gold_kill', have, gain, lim);
              if (String(env.SV_GOLD_ENFORCE || '1') === '1') bad = true;   // mặc định CHỈ GHI LOG (tk_ach, what='gold_kill'); đặt SV_GOLD_ENFORCE=1 + SV_MODE=block để chặn thật
            }
            if (have > 0) await env.DB.prepare('UPDATE tk_svgold SET a=MAX(0,a-?) WHERE user_id=?').bind(gain, me.id).run();
          }
          // [VÍ NGỌC] ngọc tăng giữa 2 lần lưu chỉ được bằng phần máy chủ đã cấp + phần nới SV_GEM_SLACK (mặc định 200). Mặc định chỉ ghi log; SV_GEM_ENFORCE=1 + SV_MODE=block để chặn.
          const gg = svNum(S.gem) - svNum(S0.gem);
          if (gg > 0) {
            let cr = 0;
            try { await ensureCredits(env); const q = await env.DB.prepare("SELECT COALESCE(SUM(amount),0) AS s FROM tk_credits WHERE user_id=? AND kind='gem' AND (claimed IS NULL OR claimed>?)").bind(me.id, Math.max(0, Number(st0 && st0.updated) || 0) - 5000).first(); cr = Number(q && q.s) || 0; } catch (e) { /* bỏ qua */ }
            const lim = cr;   // phần vượt sổ hợp lệ chỉ lấy từ thùng nới (mặc định 30 ngọc, hồi 30/giờ)
            if (gg > lim && !(await svSlack(env, me.id, 'gem', gg - lim, svEnv(env, 'SV_GEM_SLACK', 30)))) {
              await svFlag(env, me.id, cid, 'gem_jump', svNum(S0.gem), svNum(S.gem), svNum(S0.gem) + lim);
              if (String(env.SV_GEM_ENFORCE || '1') === '1') bad = true;
            }
          }
          // [NHÓM 5] số quái hạ (S.kills — căn cứ cho nhiệm vụ 'hạ quái') chỉ được tăng bằng số quái máy chủ đã ghi nhận qua /sv/drop + phần nới nhỏ
          const kg = Math.floor(svNum(S.kills)) - Math.floor(svNum(S0.kills));
          if (kg > 0) {
            const kr = await env.DB.prepare('SELECT kc FROM tk_svgold WHERE user_id=?').bind(me.id).first();
            const kh = kr ? svNum(kr.kc) : 0, kl = kh + 100 + 5 * Math.min(dt, 600);
            if (kg > kl) {
              await svFlag(env, me.id, cid, 'kills_jump', kh, kg, kl);
              if (String(env.SV_GOLD_ENFORCE || '1') === '1') bad = true;
            }
            if (kh > 0) await env.DB.prepare('UPDATE tk_svgold SET kc=MAX(0,kc-?) WHERE user_id=?').bind(kg, me.id).run();
          }
          /* [SỔ CÁI CHỈ SỐ · MÁY CHỦ GIỮ] Chỉ số = phần TỰ CỘNG (tiềm năng /sv/stat, mốc sức mạnh /sv/moc) + thưởng trang bị / sao / rương trắng / thú cưỡi / thú cưng.
             Hai đường tự cộng đều do MÁY CHỦ sửa thẳng bản lưu, nên bản S0 máy chủ đang giữ đã chứa chúng. Vì vậy giữa 2 lần lưu, phần tự cộng KHÔNG được tăng thêm,
             và các khoản thưởng rương trắng (_wcBonus) / thú cưỡi (_mtBonus) cũng không được tự tăng. Máy khách sửa file lưu hay tự cộng điểm → lệch sổ → bị ghi tk_ach (what='stat_self:*' / 'bonus_self:*').
             SV_STAT_ENFORCE: mặc định CHẶN THẬT (cùng SV_MODE=block từ chối bản lưu); đặt 0 để chỉ ghi log. Giảm chỉ số thì cho (đổi trang bị). */
          for (const k of Object.keys(SV.statMax)) {
            const def = k === 'hp' || k === 'mp' ? 200 : k === 'atk' ? 10 : 0;
            const own = (X) => { const g = svBon(X, k), pb = X._petBonus && typeof X._petBonus === 'object' ? svNum(X._petBonus[k]) : 0; return (X[k] == null ? def : svNum(X[k])) - ((k === 'armor' ? g.eq + g.sao : 0) + g.wc + g.mt + pb); };
            const o1 = own(S), o0 = own(S0);
            if (o1 - o0 > 0.05) {
              await svFlag(env, me.id, cid, 'stat_self:' + k, o0, o1, o0 + 0.05);
              if (String(env.SV_STAT_ENFORCE || '1') !== '0') bad = true;
            }
            const b1 = svBon(S, k), b0 = svBon(S0, k);
            for (const f of ['wc', 'mt']) {
              if (b1[f] - b0[f] > 0.05) {
                await svFlag(env, me.id, cid, 'bonus_self:' + f + ':' + k, b0[f], b1[f], b0[f] + 0.05);
                if (String(env.SV_STAT_ENFORCE || '1') !== '0') bad = true;
              }
            }
          }
          /* [MÁY CHỦ TỰ TÍNH THƯỞNG] thưởng trang bị / sao khai trong bản lưu không được vượt số máy chủ tự tính từ danh sách đồ đang mặc (xem svEqBonus / svSaoCap).
             Chặn kiểu: sửa chỉ số +X rồi khai _equipBonus / _saoBonus +X để sổ cái "khớp". Cùng cờ SV_STAT_ENFORCE (mặc định chặn thật khi SV_MODE=block; đặt 0 = chỉ ghi log). */
          {
            const enf = String(env.SV_STAT_ENFORCE || '1') !== '0';
            const ebx = svEqBonus(S), cnt = svSaoCount(S), cb = sv2Obj(S._equipBonus), sb = sv2Obj(S._saoBonus);
            for (const k of ['hp', 'mp', 'atk', 'armor', 'crit', 'critRes', 'evasion', 'precision', 'hpRegen', 'mpRegen', 'armorBreak', 'block', 'blockBreak']) {
              const ce = svNum(cb[k]), le = (ebx[k] || 0) + 0.5;
              if (ce > le) { await svFlag(env, me.id, cid, 'bonus_fake:eq:' + k, ebx[k] || 0, ce, le); if (enf) bad = true; }
              const cs = svNum(sb[k]), ls = svSaoCap(S, k, cnt) + 1;
              if (cs > ls) { await svFlag(env, me.id, cid, 'bonus_fake:sao:' + k, ls - 1, cs, ls); if (enf) bad = true; }
            }
            // thưởng thú cưng (_petBonus): bản hiện tại game để hệ số 0 → không được tự tăng so với bản máy chủ đang giữ
            for (const k of ['atk', 'hp']) {
              const p1 = svNum(sv2Obj(S._petBonus)[k]), p0 = svNum(sv2Obj(S0._petBonus)[k]);
              if (p1 > p0 + 0.05) { await svFlag(env, me.id, cid, 'bonus_self:pet:' + k, p0, p1, p0 + 0.05); if (enf) bad = true; }
            }
            // bậc / +N / ★ / chất lượng nằm ngoài khung game cho phép
            const eqo = sv2Obj(S.equip), eU = sv2Obj(S.equipU), eR = sv2Obj(S.equipR), eQ = sv2Obj(S.equipQ);
            for (const id of SV.cats) {
              if (svNum(eqo[id]) > SV_EQ_MAXT || svNum(eU[id]) > SV.upgMax || svNum(eR[id]) > SV.star.length || svNum(eQ[id]) > 2.0001) {
                await svFlag(env, me.id, cid, 'equip_range:' + id, 0, svNum(eqo[id]), SV_EQ_MAXT);
                if (enf) bad = true;
              }
            }
          }
          // [BÙA + NỘI TẠI] chỉ /sv/bua và /sv/nt được làm thay đổi: hạn bùa lớn hơn bản máy chủ giữ, hoặc nội tại khác bản máy chủ giữ = sửa file lưu
          const bu1 = S.bua && typeof S.bua === 'object' ? S.bua : {}, bu0 = S0.bua && typeof S0.bua === 'object' ? S0.bua : {};
          for (const id of Object.keys(bu1)) {
            if (svNum(bu1[id]) > Math.max(svNum(bu0[id]), Date.now()) + 60000) {
              await svFlag(env, me.id, cid, 'bua_forged:' + String(id).slice(0, 12), svNum(bu0[id]), svNum(bu1[id]), Date.now());
              if (String(env.SV_GOLD_ENFORCE || '1') === '1') bad = true;
            }
          }
          {   // [THỊT / ĐÙI] chỉ tăng bằng phần máy chủ đã ghi sổ (rơi quái, rương ải) + phần máy chủ tự cộng thẳng vào bản lưu (thưởng trận PK)
            const pe1 = S.pet && typeof S.pet === 'object' ? S.pet : {}, pe0 = S0.pet && typeof S0.pet === 'object' ? S0.pet : {};
            const dm = Math.floor(svNum(pe1.meat)) - Math.floor(svNum(pe0.meat)), dl = Math.floor(svNum(pe1.leg)) - Math.floor(svNum(pe0.leg));
            if (dm > 0 || dl > 0) {
              await ensurePetCr(env);
              const cr = (await env.DB.prepare('SELECT meat,leg FROM tk_svpetc WHERE user_id=?').bind(me.id).first()) || { meat: 0, leg: 0 };
              if (dm > svNum(cr.meat)) { bad = true; await svFlag(env, me.id, cid, 'meat_jump', svNum(pe0.meat), svNum(pe1.meat), svNum(pe0.meat) + svNum(cr.meat)); }
              if (dl > svNum(cr.leg)) { bad = true; await svFlag(env, me.id, cid, 'leg_jump', svNum(pe0.leg), svNum(pe1.leg), svNum(pe0.leg) + svNum(cr.leg)); }
              await env.DB.prepare('UPDATE tk_svpetc SET meat=MAX(0,meat-?),leg=MAX(0,leg-?) WHERE user_id=?').bind(Math.max(0, dm), Math.max(0, dl), me.id).run();
            }
          }
          for (const f of ['nt', 'ntp']) {
            if (JSON.stringify(S[f] || null) !== JSON.stringify(S0[f] || null)) {
              await svFlag(env, me.id, cid, f + '_forged', 0, 0, 0);
              if (String(env.SV_GOLD_ENFORCE || '1') === '1') bad = true;
            }
          }
        } catch (e) { /* lỗi kiểm tra → không chặn người chơi */ }
      }
    } catch (e) { /* lỗi kiểm tra → không chặn người chơi */ }
    if (bad && svBlock(env)) return J({ ok: false, hack: true });
    if (boxUse && (boxUse.ac || boxUse.aw || boxUse.av)) {
      await env.DB.prepare('UPDATE tk_svbal SET ac=MAX(0,ac-?),aw=MAX(0,aw-?),av=MAX(0,av-?) WHERE user_id=?').bind(boxUse.ac, boxUse.aw, boxUse.av, me.id).run();
    }
    if (dt > SV.smAnchorSec) {   // hết cửa sổ: dời mốc lên hiện tại (mốc KHÔNG bị làm mới bằng cách giảm số rồi tăng lại)
      await env.DB.prepare('UPDATE tk_sv SET sm=?,stn=?,gr=?,t=? WHERE user_id=? AND cid=?').bind(sm, inv, gr, now, me.id, cid).run();
    } else if (sm < row.sm || inv < row.stn) {   // chỉ hạ mốc, giữ nguyên thời điểm
      await env.DB.prepare('UPDATE tk_sv SET sm=MIN(sm,?),stn=MIN(stn,?) WHERE user_id=? AND cid=?').bind(sm, inv, me.id, cid).run();
    }
  } catch (e) { /* lỗi kiểm tra → không chặn người chơi */ }
  return null;
}

/* ═════ VƯỜN TÁO (chung server): góp vàng nâng cấp vườn, thu hoạch táo, BXH người góp ═════
   Game gọi: /orchard/state | /orchard/donate {amount} | /orchard/harvest | /orchard/rank
   Bảng tự tạo lần đầu (không cần chạy SQL tay). Trạng thái vườn là 1 dòng id=1, dùng chung mọi người chơi. */
const O_STOCK = 20, O_PER = 5, O_SLOT = 300000, O_PCD = 1800000, O_MAXLV = 20, O_BASE_GOLD = 1e8, O_BASE_UP = 3600000;
const oNeed = (l) => O_BASE_GOLD * Math.pow(2, l - 1);
const oUp = (l) => O_BASE_UP * Math.pow(2, l - 1);
let orchReady = null;
function ensureOrch(env) {
  if (!orchReady) orchReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_orch_state(id INTEGER PRIMARY KEY,lv INTEGER,gold INTEGER,up_until INTEGER,slot INTEGER,taken INTEGER)').run();
    await env.DB.prepare('INSERT OR IGNORE INTO tk_orch_state VALUES(1,1,0,0,0,0)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_orch_donors(user_id INTEGER PRIMARY KEY,total INTEGER NOT NULL DEFAULT 0)').run();
    await env.DB.prepare('CREATE INDEX IF NOT EXISTS tk_orch_donors_t ON tk_orch_donors(total)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_orch_claims(user_id INTEGER PRIMARY KEY,last INTEGER)').run();
  })().catch((e) => { orchReady = null; throw e; });
  return orchReady;
}
async function oState(env, now) {
  const DB = env.DB;
  // qua giờ nâng cấp → lên cấp, vàng về 0
  await DB.prepare('UPDATE tk_orch_state SET lv=MIN(lv+1,?),gold=0,up_until=0 WHERE id=1 AND up_until>0 AND up_until<=?').bind(O_MAXLV, now).run();
  // sang đợt táo mới → reset về 20 quả, không cộng dồn
  const slot = Math.floor(now / O_SLOT);
  await DB.prepare('UPDATE tk_orch_state SET slot=?,taken=0 WHERE id=1 AND slot<>?').bind(slot, slot).run();
  return await DB.prepare('SELECT lv,gold,up_until AS upUntil,slot,taken FROM tk_orch_state WHERE id=1').first();
}
/* ───────── [TÁO · MÁY CHỦ GIỮ] số táo thật nằm ở tk_apple; bản lưu của máy khách không được tự tăng táo ─────────
   Thu hoạch (+), ăn táo ngoài PK (/orchard/eat), ăn táo trong PK (/pk3/sync) đều đi qua đây; /save ghi đè S.apple bằng số của máy chủ. */
const APPLE_EAT_GAP = 9000;   // máy khách giãn 10 giây, máy chủ cho lệch 1 giây vì mạng
let appleReady = null;
function ensureApple(env) {
  if (!appleReady) appleReady = env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_apple(user_id INTEGER PRIMARY KEY,n INTEGER NOT NULL DEFAULT 0,eat_at INTEGER NOT NULL DEFAULT 0)').run().catch((e) => { appleReady = null; throw e; });
  return appleReady;
}
// Lần đầu của mỗi người: lấy số táo trong bản lưu hiện có làm mốc (tối đa 100000), từ đó máy chủ giữ.
async function appleRow(env, uid) {
  await ensureApple(env);
  const r = await env.DB.prepare('SELECT n,eat_at FROM tk_apple WHERE user_id=?').bind(uid).first();
  if (r) return { n: r.n | 0, eat_at: r.eat_at || 0, fresh: false };
  let n = 0;
  try {
    const sv = await env.DB.prepare('SELECT data FROM tk_saves WHERE user_id=?').bind(uid).first();
    const t = sv && (await unpackSave(sv.data));
    if (t) { const s = JSON.parse(JSON.parse(t)['chibi-rpg']); n = Math.max(0, Math.min(100000, Math.floor(Number(s.apple) || 0))); }
  } catch (e) { n = 0; }
  await env.DB.prepare('INSERT OR IGNORE INTO tk_apple(user_id,n,eat_at) VALUES(?,?,0)').bind(uid, n).run();
  const r2 = await env.DB.prepare('SELECT n,eat_at FROM tk_apple WHERE user_id=?').bind(uid).first();
  return { n: r2 ? r2.n | 0 : n, eat_at: r2 ? r2.eat_at || 0 : 0, fresh: true };
}
async function appleAdd(env, uid, g) {
  await appleRow(env, uid);
  await env.DB.prepare('UPDATE tk_apple SET n=n+? WHERE user_id=?').bind(Math.max(0, g | 0), uid).run();
  const r = await env.DB.prepare('SELECT n FROM tk_apple WHERE user_id=?').bind(uid).first();
  return r ? r.n | 0 : undefined;
}
// Ăn 1 quả trong PK: hết táo thật → false. Người mới được tạo mốc ngay lúc này thì không trừ (máy khách đã trừ trước khi lưu).
async function appleTakePk(env, uid) {
  const a = await appleRow(env, uid);
  if (a.fresh) return true;
  const r = await env.DB.prepare('UPDATE tk_apple SET n=n-1 WHERE user_id=? AND n>0').bind(uid).run();
  return !!(r.meta && r.meta.changes);
}
// /save: số táo trong bản lưu luôn bị ép về số của máy chủ (chỉ khi người đó đã có dòng tk_apple)
async function appleEnforce(env, uid, packed) {
  try {
    await ensureApple(env);
    const r = await env.DB.prepare('SELECT n FROM tk_apple WHERE user_id=?').bind(uid).first();
    if (!r) return packed;
    const t = await unpackSave(packed);
    if (!t) return packed;
    const outer = JSON.parse(t), s = JSON.parse(outer['chibi-rpg']);
    if ((Number(s.apple) || 0) === (r.n | 0)) return packed;
    s.apple = r.n | 0;
    outer['chibi-rpg'] = JSON.stringify(s);
    return await packSave(JSON.stringify(outer));
  } catch (e) { return packed; }
}

async function orchardRoute(path, b, me, env) {
  await ensureOrch(env);
  const DB = env.DB, now = Date.now(), uid = me.id;
  let s = await oState(env, now);
  const mine = await DB.prepare('SELECT last FROM tk_orch_claims WHERE user_id=?').bind(uid).first();
  const myLast = mine ? mine.last : 0;
  const out = (x) => J(Object.assign({ ok: 1, lv: s.lv, gold: s.gold, upUntil: s.upUntil, slot: s.slot, taken: s.taken, myLast, now }, x || {}));

  if (path === '/orchard/state') return out();

  if (path === '/orchard/rank') {
    const r = await DB.prepare('SELECT COALESCE(r.name,a.username) AS n,d.total AS t FROM tk_orch_donors d JOIN tk_accounts a ON a.id=d.user_id LEFT JOIN tk_rank r ON r.user_id=d.user_id ORDER BY d.total DESC LIMIT 20').all();
    const m = await DB.prepare('SELECT total FROM tk_orch_donors WHERE user_id=?').bind(uid).first();
    let meOut = null;
    if (m) {
      const c = await DB.prepare('SELECT COUNT(*) AS c FROM tk_orch_donors WHERE total>?').bind(m.total).first();
      meOut = { rank: c.c + 1, t: m.total };
    }
    return J({ ok: 1, list: r.results || [], me: meOut });
  }

  if (path === '/orchard/donate') {
    const a = Math.floor(Number(b.amount) || 0);
    if (a <= 0) return J({ ok: 0, msg: 'Số vàng không hợp lệ.' });
    if (s.upUntil > now) return J({ ok: 0, msg: 'Vườn đang được nâng cấp, chưa góp thêm được.' });
    if (s.lv >= O_MAXLV) return J({ ok: 0, msg: 'Vườn đã đạt cấp tối đa.' });
    const need = oNeed(s.lv), add = Math.min(a, need - s.gold);
    if (add <= 0) return J({ ok: 0, msg: 'Vườn đã đủ vàng.' });
    // cập nhật có điều kiện: nhiều người góp cùng lúc không bị ghi đè nhau
    const r = await DB.prepare('UPDATE tk_orch_state SET gold=gold+? WHERE id=1 AND lv=? AND gold=? AND up_until=0').bind(add, s.lv, s.gold).run();
    if (!r.meta || !r.meta.changes) return J({ ok: 0, msg: 'Có người vừa góp, thử lại nhé.' });
    await DB.prepare('INSERT INTO tk_orch_donors(user_id,total) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET total=total+?').bind(uid, add, add).run();
    if (s.gold + add >= need) {
      await DB.prepare('UPDATE tk_orch_state SET up_until=? WHERE id=1 AND up_until=0 AND gold>=?').bind(now + oUp(s.lv), need).run();
    }
    s = await oState(env, now);
    return out({ used: add });
  }

  if (path === '/orchard/eat') {   // ăn táo ngoài PK: máy chủ kiểm câm lặng + hồi chiêu + số táo rồi mới trừ
    let sil = 0;
    try { const sr = await DB.prepare('SELECT until FROM tk_sil WHERE user_id=?').bind(uid).first(); if (sr && sr.until > now) sil = sr.until - now; } catch (e) { sil = 0; }
    if (sil > 0) return J({ ok: 0, err: 'sil', sil, msg: 'Bạn đang bị CÂM LẶNG — không ăn được táo' });
    const a = await appleRow(env, uid);
    if (now - a.eat_at < APPLE_EAT_GAP) return J({ ok: 0, err: 'cd', n: a.n, msg: 'Chưa ăn được táo, đợi chút nhé.' });
    if (a.n <= 0) return J({ ok: 0, err: 'none', n: 0, msg: 'Hết táo! Đến Vườn Táo để thu hoạch 🍎' });
    const r = await DB.prepare('UPDATE tk_apple SET n=n-1,eat_at=? WHERE user_id=? AND n>0 AND eat_at<=?').bind(now, uid, now - APPLE_EAT_GAP).run();
    if (!r.meta || !r.meta.changes) return J({ ok: 0, err: 'cd', n: a.n, msg: 'Chưa ăn được táo, đợi chút nhé.' });
    return J({ ok: 1, n: a.n - 1 });
  }
  if (path === '/orchard/harvest') {
    if (now - myLast < O_PCD) return J({ ok: 0, err: 'cd', left: O_PCD - (now - myLast), msg: 'Bạn vừa thu hoạch, quay lại sau ít phút.' });
    const av = O_STOCK - s.taken;
    if (av <= 0) return J({ ok: 0, err: 'empty', msg: 'Hết táo đợt này, chờ vườn ra táo mới.' });
    const got = Math.min(O_PER, av);
    // khoá lượt của người này trước (chống bấm 2 lần), rồi mới trừ táo
    const c = await DB.prepare('INSERT INTO tk_orch_claims(user_id,last) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET last=? WHERE last<=?').bind(uid, now, now, now - O_PCD).run();
    if (!c.meta || !c.meta.changes) return J({ ok: 0, err: 'cd', msg: 'Bạn vừa thu hoạch rồi.' });
    const r = await DB.prepare('UPDATE tk_orch_state SET taken=taken+? WHERE id=1 AND slot=? AND taken+?<=?').bind(got, s.slot, got, O_STOCK).run();
    if (!r.meta || !r.meta.changes) {
      await DB.prepare('UPDATE tk_orch_claims SET last=? WHERE user_id=?').bind(myLast, uid).run();
      return J({ ok: 0, err: 'empty', msg: 'Có người vừa nhận hết táo, thử lại nhé.' });
    }
    s = await oState(env, now);
    let an; try { an = await appleAdd(env, uid, got); } catch (e) { an = undefined; }   // lỗi bảng táo → máy khách cộng tại chỗ như cũ
    return out({ got, myLast: now, n: an });
  }
  return J({ ok: 0, msg: 'Route không tồn tại.' });
}

/* ───────── CHỐNG ĐOÁN MẬT KHẨU: sai 5 lần → khóa 10 phút; hết khóa mà sai tiếp (lần 6, 7, 8… N) → lại khóa 10 phút. Đúng mật khẩu → xóa bộ đếm. ───────── */
const LF_MAX = 5, LF_LOCK_MS = 10 * 60 * 1000;
let lfReady = null;
function ensureLoginFail(env) {
  if (!lfReady) lfReady = (async () => {
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS tk_login_fail(username TEXT PRIMARY KEY, fails INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0, updated INTEGER NOT NULL)').run();
  })().catch((e) => { lfReady = null; throw e; });
  return lfReady;
}
function lockMsg(untilMs) {
  const sec = Math.max(1, Math.ceil((untilMs - Date.now()) / 1000));
  return J({ ok: false, locked: true, wait: sec, err: 'Nhập sai quá nhiều lần. Tài khoản bị khóa, vui lòng thử lại sau ' + Math.ceil(sec / 60) + ' phút' });
}
async function loginLocked(env, name) {
  if (!NAME.test(name)) return null;
  await ensureLoginFail(env);
  const r = await env.DB.prepare('SELECT locked_until FROM tk_login_fail WHERE username=?').bind(name).first();
  return r && r.locked_until > Date.now() ? lockMsg(r.locked_until) : null;
}
async function loginFail(env, name) {
  const bad = J({ ok: false, err: 'Sai tên tài khoản hoặc mật khẩu' });
  if (!NAME.test(name)) return bad;
  await ensureLoginFail(env);
  const now = Date.now();
  const r = await env.DB.prepare('SELECT fails FROM tk_login_fail WHERE username=?').bind(name).first();
  const f = (r ? r.fails : 0) + 1, lock = f >= LF_MAX ? now + LF_LOCK_MS : 0;
  await env.DB.prepare('INSERT INTO tk_login_fail(username,fails,locked_until,updated) VALUES(?,?,?,?) ON CONFLICT(username) DO UPDATE SET fails=excluded.fails, locked_until=excluded.locked_until, updated=excluded.updated').bind(name, f, lock, now).run();
  if (lock) return lockMsg(lock);
  return J({ ok: false, err: 'Sai tên tài khoản hoặc mật khẩu (còn ' + (LF_MAX - f) + ' lần thử)' });
}
async function loginOk(env, name) {
  if (!NAME.test(name)) return;
  await ensureLoginFail(env);
  await env.DB.prepare('DELETE FROM tk_login_fail WHERE username=?').bind(name).run();
}

const handler = {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    const url0 = new URL(req.url);
    if (req.method === 'GET' || req.method === 'HEAD') {
      if (url0.pathname === '/config') return getConfig(env);
      if (url0.pathname.startsWith('/media/')) return getMedia(req, env, url0.pathname.slice(7));
      if (url0.pathname.startsWith('/voice/')) return getMedia(req, env, 'v/' + url0.pathname.slice(7));
    }
    if (req.method === 'PUT' && url0.pathname === '/admin/upload') return adminUpload(req, env, url0);
    if (req.method === 'GET' && url0.pathname === '/time') { const t = Date.now(), v = new Date(t + 7 * 3600000); return J({ ok: true, t, day: v.toISOString().slice(0, 10), dow: v.getUTCDay() }); }
    if (req.method !== 'POST') return J({ ok: false, err: 'Chỉ nhận POST' }, 405);
    const path = new URL(req.url).pathname;
    let b = {};
    try { b = await req.json(); } catch (e) { return J({ ok: false, err: 'Dữ liệu sai' }, 400); }
    const name = String(b.u || '').trim().toLowerCase();

    try {
      if (path === '/register') {
        /* [ĐĂNG KÝ CHỈ CHỮ THƯỜNG + SỐ] CHỈ SỬA ĐÚNG CHỖ ĐƯỢC YÊU CẦU, KHÔNG XOÁ/VIẾT LẠI/DỌN CODE KHÁC — kiểm tra chuỗi gốc b.u; đăng nhập nick cũ không đổi */
        if (!/^[a-z0-9]{3,20}$/.test(String(b.u || ''))) return J({ ok: false, err: 'Tên tài khoản 3-20 ký tự: chỉ chữ thường a-z và số' });
        if (!okPw(b.p) || !/^[a-z0-9]+$/.test(b.p)) return J({ ok: false, err: 'Mật khẩu 6-64 ký tự: chỉ chữ thường a-z và số' });
        const salt = rnd(16), hash = await pbkdf2(b.p, salt);
        try { await env.DB.prepare('INSERT INTO tk_accounts(username,salt,hash,created) VALUES(?,?,?,?)').bind(name, salt, hash, Date.now()).run(); }
        catch (e) { return J({ ok: false, err: 'Tên tài khoản đã có người dùng' }); }
        const u = await env.DB.prepare('SELECT id FROM tk_accounts WHERE username=?').bind(name).first();
        return J({ ok: true, token: await newSession(env, u.id), user: name });
      }
      if (path === '/login') {
        const lk = await loginLocked(env, name); if (lk) return lk;
        const u = await env.DB.prepare('SELECT id,salt,hash FROM tk_accounts WHERE username=?').bind(name).first();
        const h = await pbkdf2(String(b.p || ''), u ? u.salt : '00'.repeat(16));
        if (!u || !same(h, u.hash)) return await loginFail(env, name);
        await loginOk(env, name);
        return J({ ok: true, token: await newSession(env, u.id), user: name });
      }
      if (path === '/link') {   // liên kết Gmail: phải đúng tên + mật khẩu
        const email = String(b.e || '').trim().toLowerCase();
        if (!EMAIL.test(email)) return J({ ok: false, err: 'Gmail không hợp lệ' });
        const lk2 = await loginLocked(env, name); if (lk2) return lk2;
        const u = await env.DB.prepare('SELECT id,salt,hash FROM tk_accounts WHERE username=?').bind(name).first();
        const h = await pbkdf2(String(b.p || ''), u ? u.salt : '00'.repeat(16));
        if (!u || !same(h, u.hash)) return await loginFail(env, name);
        await loginOk(env, name);
        await env.DB.prepare('UPDATE tk_accounts SET email=? WHERE id=?').bind(email, u.id).run();
        return J({ ok: true });
      }
      if (path === '/forgot') {
        const u = await env.DB.prepare('SELECT id,email FROM tk_accounts WHERE username=?').bind(name).first();
        if (!u) return J({ ok: false, err: 'Không tìm thấy tài khoản' });
        if (!u.email) return J({ ok: false, err: 'Tài khoản này chưa liên kết Gmail' });
        const old = await env.DB.prepare('SELECT sent FROM tk_codes WHERE name=?').bind(name).first();
        if (old && Date.now() - old.sent < RESEND_SEC * 1000) return J({ ok: false, err: 'Vui lòng đợi ' + RESEND_SEC + ' giây rồi gửi lại mã' });
        const c = code6(), now = Date.now();
        await env.DB.prepare('INSERT INTO tk_codes(name,code_hash,sent,expires,tries) VALUES(?,?,?,?,0) ON CONFLICT(name) DO UPDATE SET code_hash=excluded.code_hash,sent=excluded.sent,expires=excluded.expires,tries=0')
          .bind(name, await sha(name + '|' + c), now, now + CODE_MIN * 60000).run();
        const ok = await sendMail(env, u.email, 'Mã đặt lại mật khẩu game', 'Bạn vừa yêu cầu đặt lại mật khẩu cho tài khoản "' + name + '".\n\nMã của bạn: ' + c + '\nMã có hiệu lực ' + CODE_MIN + ' phút. Nếu không phải bạn yêu cầu, hãy bỏ qua email này.');
        return ok ? J({ ok: true }) : J({ ok: false, err: 'Không gửi được email, thử lại sau' });
      }
      if (path === '/reset') {
        if (!okPw(b.p) || !/^[a-z0-9]+$/.test(b.p)) return J({ ok: false, err: 'Mật khẩu mới 6-64 ký tự: chỉ chữ thường a-z và số' });/* [ĐĂNG KÝ CHỈ CHỮ THƯỜNG + SỐ] CHỈ SỬA ĐÚNG CHỖ ĐƯỢC YÊU CẦU, KHÔNG XOÁ/VIẾT LẠI/DỌN CODE KHÁC */
        const r = await env.DB.prepare('SELECT code_hash,expires,tries FROM tk_codes WHERE name=?').bind(name).first();
        if (!r || Date.now() > r.expires) return J({ ok: false, err: 'Mã đã hết hạn, hãy gửi lại mã' });
        if (r.tries >= MAX_TRIES) return J({ ok: false, err: 'Nhập sai quá nhiều lần, hãy gửi lại mã' });
        if (!same(await sha(name + '|' + String(b.code || '').trim()), r.code_hash)) {
          await env.DB.prepare('UPDATE tk_codes SET tries=tries+1 WHERE name=?').bind(name).run();
          return J({ ok: false, err: 'Mã không đúng' });
        }
        const u = await env.DB.prepare('SELECT id FROM tk_accounts WHERE username=?').bind(name).first();
        if (!u) return J({ ok: false, err: 'Không tìm thấy tài khoản' });
        await env.DB.prepare('DELETE FROM tk_codes WHERE name=?').bind(name).run();
        const salt = rnd(16), hash = await pbkdf2(b.p, salt);
        await env.DB.prepare('UPDATE tk_accounts SET salt=?,hash=? WHERE id=?').bind(salt, hash, u.id).run();
        await env.DB.prepare('DELETE FROM tk_sessions WHERE user_id=?').bind(u.id).run();   // đăng xuất mọi máy
        return J({ ok: true, token: await newSession(env, u.id), user: name });
      }

      const me = await userOf(req, env);
      if (!me) {
        let kk = false;
        try { const t0 = (req.headers.get('Authorization') || '').replace(/^Bearer\s+/i, ''); if (t0) { await ensureKick(env); kk = !!(await env.DB.prepare('SELECT 1 AS x FROM tk_kicked WHERE token_hash=?').bind(await sha(t0)).first()); } } catch (e) { /* bỏ qua */ }
        return J({ ok: false, err: kk ? 'Tài khoản vừa được đăng nhập ở nơi khác — bạn đã bị ngắt kết nối.' : 'Hết phiên, hãy đăng nhập lại', relogin: true, kicked: kk ? 1 : 0 }, 401);
      }
      me.ip = req.headers.get('CF-Connecting-IP') || ''; me.dev = String(req.headers.get('X-Dev') || '').slice(0, 64);   // dấu vết máy/mạng để chặn 2 acc của 1 người đánh nhau
      if (path === '/ping') {   // máy khách gọi mỗi ~5 giây: phiên bị đá thì trả 401 kicked ở trên; còn sống thì ghi dấu máy/mạng
        try { await ensurePk3s(env); await pk3sTouchFp(env, me); } catch (e) { /* bỏ qua */ }
        return J({ ok: true, t: Date.now() });
      }
      if (path === '/logout') {
        await env.DB.prepare('DELETE FROM tk_sessions WHERE token_hash=?').bind(me.th).run();
        return J({ ok: true });
      }
      if (path === '/load') {
        await trSettleSave(env, me.id);   // áp nốt giao dịch đã chốt mà save chưa có
        const r = await env.DB.prepare('SELECT data,updated FROM tk_saves WHERE user_id=?').bind(me.id).first();
        return J({ ok: true, data: r ? r.data : null, updated: r ? r.updated : 0 });
      }
      if (path === '/save' && Number(b.pv || 1) < Number(env.PROTO_MIN || 0)) return J({ ok: false, old: true, err: 'Game đã có bản mới, hãy tắt mở lại' });   // bản cũ không được ghi đè bản lưu
      if (path === '/save') { const _sv = (await svGuard(b, me, env)) || (await lockGuard(b, me, env)); if (_sv) return _sv; }
      if (path === '/save') { const _ac = (await acGuard3(b, me, env)) || (await acGuard2(b, me, env)) || (await acGuard(b, me, env)); if (_ac) return _ac; }
      if (path === '/save') {
        let d = typeof b.data === 'string' ? b.data : JSON.stringify(b.data || {});
        if (d.length > MAX_SAVE) return J({ ok: false, err: 'Dữ liệu nhân vật quá lớn' }, 413);
        const wl = {};
        d = await walletClamp(env, me.id, d, wl);
        d = await checkSave(env, me.id, d);
        d = await appleEnforce(env, me.id, d);   // số táo do máy chủ giữ
        d = await trEnforce(env, me.id, d);   // giao dịch nào chưa nằm trong S.trDone thì máy chủ tự áp (chống không trừ đồ)
        const now = Date.now();
        await env.DB.prepare('INSERT INTO tk_saves(user_id,data,updated) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET data=excluded.data,updated=excluded.updated').bind(me.id, d, now).run();
        await updateRank(env, me.id, d);
        return J(wl.items ? { ok: false, hack: true } : { ok: true, updated: now, wallet: wl.wallet, mt: wl.mt, sm: wl.sm, tn: wl.tn });   // có món lạ: đã lưu bản sạch, bắt máy khách tải lại
      }
      if (path === '/class/status' || path === '/class/claim') return classRoutes(path, b, me, env, req);
      if (path === '/credits' || path === '/credits/ack') return playerCredits(path, b, me, env);
      if (path.startsWith('/mail/')) return mailRoute(path, b, me, env);
      if (path === '/rank/power') return rankPower(b, me, env);
      if (path === '/chat/send') { delete b._v; return chatSend(b, me, env); }   // [SỬA LỖ] _v chỉ do voiceSend tạo; máy khách gửi thẳng _v sẽ lách giới hạn độ dài / ký tự
      if (path === '/chat/poll') return chatPoll(b, me, env);
      if (path === '/voice/send') return voiceSend(b, me, env);
      if (path === '/rtc/join') return rtcJoin(b, me, env);
      if (path === '/rtc/signal') return rtcSignal(b, me, env);
      if (path === '/rtc/poll') return rtcPoll(b, me, env);
      if (path === '/rtc/leave') return rtcLeave(b, me, env);
      if (path === '/map/sync') return mapSync(b, me, env);
      if (path.startsWith('/market/')) return marketRoute(path, b, me, env);
      if (path.startsWith('/reward/')) return rewardRoute(path, b, me, env);
      if (path.startsWith('/tieu/')) return tieuRoute(path, b, me, env);
      if (path.startsWith('/pb/')) return pbRoute(path, b, me, env);
      if (path.startsWith('/wb/') || path.startsWith('/bsk/')) return wbRoute(path, b, me, env);   // [BOSS THẾ GIỚI + KỸ NĂNG BOSS]
      if (path.startsWith('/ld/')) return ldRoute(path, b, me, env);
      if (path.startsWith('/duel/')) return duelRoute(path, b, me, env);
      if (path.startsWith('/cs/')) return csRoute(path, b, me, env);
      if (path.startsWith('/trade/')) return tradeRoute(path, b, me, env);
      if (path === '/guild/invite' || path === '/guild/iaccept' || path === '/guild/idecline') return guildInvRoute(path, b, me, env);   // mời vào lãnh địa
      if (path.startsWith('/guild/')) return guildRoute2(path, b, me, env);
      if (path.startsWith('/friend/') || path.startsWith('/party/') || path === '/soc/sync' || path === '/soc/near') return socRoute(path, b, me, env);
      if (path === '/pk/end' || path.startsWith('/lim/')) return limRoute(path, b, me, env);
      if (path.startsWith('/pk3/')) return pk3Route(path, b, me, env);
      if (path.startsWith('/pk3s/')) return pk3sRoute(path, b, me, env);   // [MÙA GIẢI] xếp hạng · rương · quà trận
      if (path.startsWith('/sv/')) return svRoute(path, b, me, env);
      if (path.startsWith('/orchard/')) return orchardRoute(path, b, me, env);
      if (path.startsWith('/admin/')) return adminJson(path, b, req, env);
      return J({ ok: false, err: 'Không có đường dẫn này' }, 404);
    } catch (e) {
      return J({ ok: false, err: 'Lỗi server' }, 500);
    }
  },
};

/* CORS theo domain: đặt biến ALLOWED_ORIGINS (vd: https://tenmien.com,https://www.tenmien.com) trong Cloudflare → Settings → Variables.
   Không đặt = như cũ (cho mọi nguồn). Gói ngoài handler để mỗi request tự có header riêng, không dùng chung biến toàn cục. */
/* ═════ [MÙA GIẢI PK 3 vs 3] bảng xếp hạng · chung kết · rương · ghép đội 80/20 · đội lẻ thắng luôn ═════
   Luật (chỉnh ở PK3S):
   · Mỗi mùa 200 trận (matches). endBy:'team' = mùa kết thúc khi có 1 đội đủ 200 trận · 'global' = khi tổng số trận của cả máy chủ trong mùa đủ 200.
   · Thắng +winPt điểm. Xếp hạng: điểm cao hơn trước; BẰNG ĐIỂM → tổng thời gian đánh (cộng dồn mọi trận) ÍT hơn xếp trên.
   · Hết mùa: top 8 đánh chung kết (1v8, 2v7, 3v6, 4v5 → 1v4, 2v3 → top1 vs top2 BO3). Máy chủ tự mô phỏng theo tỉ lệ thắng cả mùa.
   · Mỗi thành viên đội vào chung kết nhận 1 rương: tím = top 1, đỏ = top 2–4, xanh = top 5–8 (mở bằng /pk3s/open, máy chủ tự cộng vào bản lưu).
   · Quà mỗi trận (nhận ngay, /pk3s/claim): thắng đùi + 100k vàng, thua thịt nhỏ + 20k vàng.
   · Ghép đội: 80% chọn đội có sức mạnh gần nhất, 20% chọn đội lệch nhiều nhất trong hàng chờ. Đội lẻ chờ quá byeMs mà không còn đội nào → thắng luôn (tối đa byeDay lần/ngày).
   · Hết mùa → ngày hôm sau tự mở mùa mới (mọi người lập đội lại). Trong lúc mùa chạy vẫn vào đội/đánh bình thường. */
const PK3S = { matches: 200, endBy: 'team', winPt: 5, top: 8, near: 0.8, byeMs: 15000, byeDay: 3,
  rw: { win: { gold: 100000, leg: 1 }, lose: { gold: 20000, meat: 1 } },
  chest: { blue: { gold: 5e6, star: 1, stone: 10, gem: 100 }, red: { gold: 1e7, star: 2, stone: 20, gem: 200 }, purple: { gold: 2e7, star: 3, stone: 50, gem: 400 } } };
let pk3sReady = null;
function ensurePk3s(env) {
  if (!pk3sReady) pk3sReady = (async () => {
    const q = (s) => env.DB.prepare(s).run();
    await q('CREATE TABLE IF NOT EXISTS tk_pk3se(id INTEGER PRIMARY KEY AUTOINCREMENT,st INTEGER NOT NULL,phase TEXT NOT NULL,endday TEXT,res TEXT)');
    await q('CREATE TABLE IF NOT EXISTS tk_pk3t(season INTEGER NOT NULL,tk TEXT NOT NULL,ids TEXT NOT NULL,names TEXT NOT NULL,tn TEXT NOT NULL,m INTEGER NOT NULL DEFAULT 0,w INTEGER NOT NULL DEFAULT 0,pts INTEGER NOT NULL DEFAULT 0,tm INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(season,tk))');
    await q('CREATE INDEX IF NOT EXISTS tk_pk3t_r ON tk_pk3t(season,pts DESC,tm)');
    await q('CREATE TABLE IF NOT EXISTS tk_pk3c(user_id INTEGER NOT NULL,tier TEXT NOT NULL,n INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(user_id,tier))');
    await q('CREATE TABLE IF NOT EXISTS tk_pk3mr(mid INTEGER PRIMARY KEY,season INTEGER,t INTEGER,dur INTEGER NOT NULL DEFAULT 0)');
    await q('CREATE TABLE IF NOT EXISTS tk_pk3rw(mid INTEGER NOT NULL,user_id INTEGER NOT NULL,PRIMARY KEY(mid,user_id))');
    await q('CREATE TABLE IF NOT EXISTS tk_pk3by(id INTEGER PRIMARY KEY AUTOINCREMENT,qid INTEGER NOT NULL,k TEXT NOT NULL,ids TEXT NOT NULL,names TEXT NOT NULL,tn TEXT NOT NULL,t INTEGER NOT NULL,done INTEGER NOT NULL DEFAULT 0)');
    await q('CREATE INDEX IF NOT EXISTS tk_pk3by_q ON tk_pk3by(qid,k)');
    await q('CREATE TABLE IF NOT EXISTS tk_pk3bd(tk TEXT NOT NULL,d TEXT NOT NULL,n INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(tk,d))');
    try { await q('ALTER TABLE tk_pk3q ADD COLUMN t0 INTEGER NOT NULL DEFAULT 0'); } catch (e) { /* đã có cột */ }
    await q('CREATE TABLE IF NOT EXISTS tk_pk3fp(user_id INTEGER PRIMARY KEY,ip TEXT NOT NULL,dev TEXT NOT NULL,t INTEGER NOT NULL)');
    try { await q('ALTER TABLE tk_pk3rw ADD COLUMN d TEXT'); } catch (e) { /* đã có cột */ }
  })().catch((e) => { pk3sReady = null; throw e; });
  return pk3sReady;
}
/* ── chống 1 người cầm 2 tài khoản đánh nhau cày điểm: 2 đội có thành viên trùng THIẾT BỊ (X-Dev) hoặc trùng IP thì không bao giờ được ghép ── */
PK3S.fp = { dev: true, ip: true, days: 3 };   // ip:false nếu người chơi hay dùng chung mạng (quán net, 4G chia sẻ IP)
async function pk3sTouchFp(env, me) {
  if (!me.ip && !me.dev) return;
  const now = Date.now();
  await env.DB.prepare('INSERT INTO tk_pk3fp(user_id,ip,dev,t) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET ip=excluded.ip,dev=excluded.dev,t=excluded.t WHERE ip<>excluded.ip OR dev<>excluded.dev OR t<excluded.t-120000')
    .bind(me.id, me.ip || '', me.dev || '', now).run();
}
async function pk3sLinked(env, idsA, idsB) {
  const A = pk3Ids(idsA), B = pk3Ids(idsB), all = A.concat(B);
  if (!all.length) return false;
  const rows = (await env.DB.prepare('SELECT user_id,ip,dev FROM tk_pk3fp WHERE t>? AND user_id IN (' + all.map(() => '?').join(',') + ')').bind(Date.now() - PK3S.fp.days * 864e5, ...all).all()).results || [];
  const fa = rows.filter((r) => A.includes(r.user_id)), fb = rows.filter((r) => B.includes(r.user_id));
  return fa.some((x) => fb.some((y) => (PK3S.fp.dev && x.dev && x.dev === y.dev) || (PK3S.fp.ip && x.ip && x.ip === y.ip)));
}
const pk3sKey = (ids) => pk3Ids(Array.isArray(ids) ? ids.join(',') : ids).sort((a, b) => a - b).join(',');
async function pk3sCur(env, now) {
  const day = pk3Day(now);
  let s = await env.DB.prepare('SELECT id,st,phase,endday,res FROM tk_pk3se ORDER BY id DESC LIMIT 1').first();
  if (!s || (s.phase === 'done' && s.endday !== day)) {     // chưa có mùa / mùa cũ đã kết thúc từ hôm trước → mở mùa mới
    const r = await env.DB.prepare('INSERT INTO tk_pk3se(st,phase) VALUES(?,?)').bind(now, 'qual').run();
    s = { id: r.meta.last_row_id, st: now, phase: 'qual', endday: '', res: null };
  }
  return s;
}
async function pk3sBump(env, sid, idsStr, namesStr, tn, win, dur) {
  const tk = pk3sKey(idsStr);
  await env.DB.prepare('INSERT INTO tk_pk3t(season,tk,ids,names,tn,m,w,pts,tm) VALUES(?,?,?,?,?,1,?,?,?) ON CONFLICT(season,tk) DO UPDATE SET m=m+1,w=w+excluded.w,pts=pts+excluded.pts,tm=tm+excluded.tm,names=excluded.names,tn=excluded.tn')
    .bind(sid, tk, tk, String(namesStr || ''), String(tn || 'Chiến đội'), win ? 1 : 0, win ? PK3S.winPt : 0, Math.max(0, Math.round(dur || 0))).run();
}
// ghi điểm + thời gian cho CẢ 2 đội của 1 trận đã chốt (chỉ 1 lần mỗi trận)
async function pk3sSettle(env, m, w, now) {
  await ensurePk3s(env);
  const dur = m.ts > 0 ? Math.max(0, Math.min(PK3.fightMs, now - m.ts)) : 0;
  const ins = await env.DB.prepare('INSERT OR IGNORE INTO tk_pk3mr(mid,season,t,dur) VALUES(?,0,?,?)').bind(m.id, now, dur).run();
  if (!(ins.meta && ins.meta.changes)) return;
  const s = await pk3sCur(env, now);
  if (s.phase !== 'qual') return;                   // mùa đã kết thúc trong ngày: trận vẫn có quà, không tính điểm
  await env.DB.prepare('UPDATE tk_pk3mr SET season=? WHERE mid=?').bind(s.id, m.id).run();
  await pk3sBump(env, s.id, m.a_ids, m.a_names, m.a_tn, w === 0, dur);
  await pk3sBump(env, s.id, m.b_ids, m.b_names, m.b_tn, w === 1, dur);
  await pk3sCheckEnd(env, s, now);
}
async function pk3sCheckEnd(env, s, now) {
  let hit = false;
  if (PK3S.endBy === 'global') { const r = await env.DB.prepare('SELECT SUM(m) AS n FROM tk_pk3t WHERE season=?').bind(s.id).first(); hit = ((r && r.n) || 0) / 2 >= PK3S.matches; }
  else { const r = await env.DB.prepare('SELECT MAX(m) AS n FROM tk_pk3t WHERE season=?').bind(s.id).first(); hit = ((r && r.n) || 0) >= PK3S.matches; }
  if (hit) await pk3sFinish(env, s, now);
}
const pk3sLbl = (r) => String(r.tn || 'Chiến đội') + ' · ' + String(r.names || '').split('|')[0];
function pk3sPair(L) { const p = [], k = L.length; for (let i = 0; i < Math.floor(k / 2); i++) p.push([L[i], L[k - 1 - i]]); if (k % 2) p.push([L[(k - 1) / 2], null]); return p; }
function pk3sPlayoff(rows) {
  const T = rows.map((r, i) => ({ i, tk: r.tk, n: pk3sLbl(r), wr: r.m ? r.w / r.m : 0.5 }));
  const place = {}, rounds = [];
  const duel = (a, b) => (!a ? b : !b ? a : (Math.random() < 1 / (1 + Math.exp(-8 * (a.wr - b.wr))) ? a : b));
  const play = (pairs, name, lz) => {
    const ms = [], win = [];
    pairs.forEach(([a, b]) => { if (!a && !b) return; const w = duel(a, b), l = w === a ? b : a; win.push(w); if (l) { place[l.tk] = lz; ms.push({ a: a.n, b: b.n, w: w.n }); } });
    if (ms.length) rounds.push({ name, ms });
    return win.sort((x, y) => x.i - y.i);
  };
  const S = T.slice(); while (S.length < 8) S.push(null);
  let L = play([[S[0], S[7]], [S[1], S[6]], [S[2], S[5]], [S[3], S[4]]], 'Tứ kết', 5);
  if (L.length >= 3) L = play(pk3sPair(L), 'Bán kết', 3);
  let champ = L[0] || null;
  if (L.length >= 2) {
    const A = L[0], B = L[1]; let sa = 0, sb = 0;
    while (sa < 2 && sb < 2) { if (duel(A, B) === A) sa++; else sb++; }
    champ = sa > sb ? A : B; const ru = sa > sb ? B : A;
    place[ru.tk] = 2; rounds.push({ name: 'Chung kết BO3', ms: [{ a: A.n, b: B.n, w: champ.n, sc: Math.max(sa, sb) + ' – ' + Math.min(sa, sb) }] });
  }
  if (champ) place[champ.tk] = 1;
  return { rounds, champ: champ ? champ.n : '', place };
}
const pk3sTier = (p) => (p === 1 ? 'purple' : p <= 4 ? 'red' : 'blue');
async function pk3sFinish(env, s, now) {
  const u = await env.DB.prepare("UPDATE tk_pk3se SET phase='done',endday=? WHERE id=? AND phase='qual'").bind(pk3Day(now), s.id).run();
  if (!(u.meta && u.meta.changes)) return;
  const rows = (await env.DB.prepare('SELECT tk,ids,names,tn,m,w,pts,tm FROM tk_pk3t WHERE season=? ORDER BY pts DESC,tm ASC,m ASC,tk ASC LIMIT ?').bind(s.id, PK3S.top).all()).results || [];
  const res = rows.length >= 2 ? pk3sPlayoff(rows) : { rounds: [], champ: rows[0] ? pk3sLbl(rows[0]) : '', place: rows[0] ? { [rows[0].tk]: 1 } : {} };
  res.top = rows.map((r) => ({ tk: r.tk, ids: r.ids, n: pk3sLbl(r), pts: r.pts, tm: r.tm, m: r.m }));
  const st = [];
  rows.forEach((r) => { const p = res.place[r.tk]; if (!p) return; const tier = pk3sTier(p); pk3Ids(r.ids).forEach((uid) => st.push(env.DB.prepare('INSERT INTO tk_pk3c(user_id,tier,n) VALUES(?,?,1) ON CONFLICT(user_id,tier) DO UPDATE SET n=n+1').bind(uid, tier))); });
  if (st.length) await env.DB.batch(st);
  await env.DB.prepare('UPDATE tk_pk3se SET res=? WHERE id=?').bind(JSON.stringify(res), s.id).run();
}
// quà mỗi trận: máy chủ cộng thẳng vào bản lưu (giống Túi đá), mỗi người mỗi trận đúng 1 lần
async function pk3sGrantMatch(env, uid, key, win) {
  const day = pk3Day(Date.now());
  const ins = await env.DB.prepare('INSERT OR IGNORE INTO tk_pk3rw(mid,user_id,d) VALUES(?,?,?)').bind(key, uid, day).run();
  if (!(ins.meta && ins.meta.changes)) return { already: 1 };
  const cn = await env.DB.prepare('SELECT COUNT(*) AS n FROM tk_pk3rw WHERE user_id=? AND d=?').bind(uid, day).first();
  if (cn && cn.n > LIM.pkDay) { await env.DB.prepare('DELETE FROM tk_pk3rw WHERE mid=? AND user_id=?').bind(key, uid).run(); return { err: 'Hôm nay đã hết lượt nhận thưởng PK (' + LIM.pkDay + ' trận/ngày)' }; }   // chống báo trận quá giới hạn ngày để vét quà
  const rw = win ? PK3S.rw.win : PK3S.rw.lose;
  const r = await svEdit(env, uid, async (S) => {
    S.gold = svNum(S.gold) + rw.gold;
    if (rw.leg || rw.meat) { if (!S.pet || typeof S.pet !== 'object') S.pet = {}; if (rw.leg) S.pet.leg = (S.pet.leg | 0) + rw.leg; if (rw.meat) S.pet.meat = (S.pet.meat | 0) + rw.meat; }
    return { changed: true };
  });
  if (!r || r.err) { await env.DB.prepare('DELETE FROM tk_pk3rw WHERE mid=? AND user_id=?').bind(key, uid).run(); return { err: (r && r.err) || 'Lỗi máy chủ' }; }
  return { gold: rw.gold, leg: rw.leg || 0, meat: rw.meat || 0, svV: r.svV };
}
async function pk3sRoute(path, b, me, env) {
  await ensurePk3s(env);
  const DB = env.DB, now = Date.now(), uid = me.id;
  const bad = (err) => J({ ok: false, err });
  if (path === '/pk3s/news') {           // Tin mới: nhà vô địch + Top 8 của các mùa đã kết thúc (6 mùa gần nhất)
    const ss = (await DB.prepare('SELECT id,endday,res FROM tk_pk3se WHERE res IS NOT NULL ORDER BY id DESC LIMIT 6').all()).results || [];
    const seasons = [];
    for (const s of ss) {
      let R; try { R = JSON.parse(s.res); } catch (e) { continue; }
      const tks = (R.top || []).map((t) => t.tk);
      if (!tks.length) continue;
      const rows = (await DB.prepare('SELECT tk,names,tn,m,w,pts,tm FROM tk_pk3t WHERE season=? AND tk IN (' + tks.map(() => '?').join(',') + ')').bind(s.id, ...tks).all()).results || [];
      const by = {}; rows.forEach((r) => { by[r.tk] = r; });
      const top = (R.top || []).map((t, i) => ({ i, tk: t.tk, place: (R.place || {})[t.tk] || 9 })).sort((a, b) => a.place - b.place || a.i - b.i)
        .map((x) => { const r = by[x.tk] || {}; return { place: x.place, n: r.tn || 'Chiến đội', names: String(r.names || '').split('|').join(', '), pts: r.pts | 0, m: r.m | 0, tm: r.tm | 0 }; });
      seasons.push({ season: s.id, day: s.endday || '', top });
    }
    return J({ ok: true, seasons });
  }
  if (path === '/pk3s/state') {
    const s = await pk3sCur(env, now);
    const top = ((await DB.prepare('SELECT tk,ids,names,tn,m,w,pts,tm FROM tk_pk3t WHERE season=? ORDER BY pts DESC,tm ASC,m ASC,tk ASC LIMIT 10').bind(s.id).all()).results || [])
      .map((r) => ({ n: pk3sLbl(r), m: r.m, pts: r.pts, tm: r.tm, me: pk3Ids(r.ids).includes(uid) ? 1 : 0 }));
    const mr = await DB.prepare("SELECT tk,names,tn,m,w,pts,tm FROM tk_pk3t WHERE season=? AND (','||ids||',') LIKE ? ORDER BY m DESC LIMIT 1").bind(s.id, '%,' + uid + ',%').first();
    let mine = null;
    if (mr) { const rk = await DB.prepare('SELECT COUNT(*) AS n FROM tk_pk3t WHERE season=? AND (pts>? OR (pts=? AND tm<?))').bind(s.id, mr.pts, mr.pts, mr.tm).first(); mine = { n: pk3sLbl(mr), m: mr.m, pts: mr.pts, tm: mr.tm, rank: ((rk && rk.n) || 0) + 1 }; }
    const cr = (await DB.prepare('SELECT tier,n FROM tk_pk3c WHERE user_id=?').bind(uid).all()).results || [];
    const ch = { purple: 0, red: 0, blue: 0 }; cr.forEach((r) => { if (r.tier in ch) ch[r.tier] = r.n | 0; });
    let last = null;
    const ls = await DB.prepare('SELECT id,res FROM tk_pk3se WHERE res IS NOT NULL ORDER BY id DESC LIMIT 1').first();
    if (ls) { try { const R = JSON.parse(ls.res); let my = 0; (R.top || []).forEach((t) => { if (pk3Ids(t.ids).includes(uid)) my = R.place[t.tk] || 0; }); last = { season: ls.id, champ: R.champ, rounds: R.rounds, top: (R.top || []).map((t) => ({ n: t.n, pts: t.pts, tm: t.tm, m: t.m })), place: my, tier: my ? pk3sTier(my) : '' }; } catch (e) { /* bỏ qua */ } }
    return J({ ok: true, season: s.id, phase: s.phase, max: PK3S.matches, winPt: PK3S.winPt, top, mine, ch, last });
  }
  if (path === '/pk3s/claim') {          // nhận quà 1 trận đã chốt (đùi/thịt + vàng) — gọi qua __svCall để bản lưu được đồng bộ trước
    const mid = Math.floor(Number(b.mid)) || 0;
    const m = await DB.prepare('SELECT * FROM tk_pk3m WHERE id=?').bind(mid).first();
    if (!m || !(pk3Ids(m.a_ids).includes(uid) || pk3Ids(m.b_ids).includes(uid))) return bad('Không có trận này');
    const w = await pk3Decide(env, m, now);
    if (w < 0) return bad('Trận chưa chốt kết quả');
    await pk3sSettle(env, m, w, now);
    const win = w === (pk3Ids(m.a_ids).includes(uid) ? 0 : 1);
    const g = await pk3sGrantMatch(env, uid, mid, win);
    if (g.err) return bad(g.err);
    const mr = await DB.prepare('SELECT dur FROM tk_pk3mr WHERE mid=?').bind(mid).first();
    return J({ ok: true, win: win ? 1 : 0, pts: win ? PK3S.winPt : 0, dur: mr ? mr.dur : 0, ...g });
  }
  if (path === '/pk3s/bye') {            // đội lẻ không có đối thủ → thắng luôn (máy chủ đã xếp sẵn ở /pk3/match)
    const rd = Math.floor(Number(b.rd)) || 0, k = pk3Day(now) + ':' + rd, p = await socPartyOf(env, uid), qid = p ? p.leader : uid;
    const r = await DB.prepare('SELECT * FROM tk_pk3by WHERE qid=? AND k=? AND t>? ORDER BY id DESC LIMIT 1').bind(qid, k, now - 180000).first();
    if (!r || !pk3Ids(r.ids).includes(uid)) return bad('Không có lượt thắng đội lẻ');
    let dur = 60000;
    if (!r.done) {
      const u = await DB.prepare('UPDATE tk_pk3by SET done=1 WHERE id=? AND done=0').bind(r.id).run();
      if (u.meta && u.meta.changes) {
        const s = await pk3sCur(env, now);
        if (s.phase === 'qual') {
          const tr = await DB.prepare('SELECT m,tm FROM tk_pk3t WHERE season=? AND tk=?').bind(s.id, pk3sKey(r.ids)).first();
          if (tr && tr.m > 0) dur = Math.round(tr.tm / tr.m);
          await pk3sBump(env, s.id, r.ids, r.names, r.tn, true, dur);
          await pk3sCheckEnd(env, s, now);
        }
      }
    }
    const g = await pk3sGrantMatch(env, uid, -r.id, true);
    if (g.err) return bad(g.err);
    return J({ ok: true, win: 1, bye: 1, pts: PK3S.winPt, dur, ...g });
  }
  if (path === '/pk3s/open') {           // mở rương: trừ rương + tung quà + cộng thẳng vào bản lưu
    const tier = String(b.k || ''), C = PK3S.chest[tier];
    if (!C) return bad('Rương không hợp lệ');
    const dec = await DB.prepare('UPDATE tk_pk3c SET n=n-1 WHERE user_id=? AND tier=? AND n>0').bind(uid, tier).run();
    if (!(dec.meta && dec.meta.changes)) return bad('Bạn không có rương này');
    const stars = {}, stones = {};
    for (let i = 0; i < C.star; i++) { const lv = 1 + Math.floor(Math.random() * 10); stars[lv] = (stars[lv] | 0) + 1; }
    for (let i = 0; i < C.stone; i++) { const id = SV.cats[Math.floor(Math.random() * SV.cats.length)]; stones[id] = (stones[id] | 0) + 1; }
    const r = await svEdit(env, uid, async (S) => {
      if (!S.stones || typeof S.stones !== 'object') S.stones = {};
      if (!S.sao || typeof S.sao !== 'object') S.sao = {};
      S.gold = svNum(S.gold) + C.gold; S.gem = svNum(S.gem) + C.gem;
      Object.keys(stones).forEach((id) => { S.stones[id] = Math.floor(svNum(S.stones[id])) + stones[id]; });
      Object.keys(stars).forEach((lv) => { S.sao[lv] = Math.floor(svNum(S.sao[lv])) + stars[lv]; });
      return { changed: true, grant: C.stone + C.star };
    });
    if (!r || r.err) { await DB.prepare('UPDATE tk_pk3c SET n=n+1 WHERE user_id=? AND tier=?').bind(uid, tier).run(); return bad((r && r.err) || 'Lỗi máy chủ'); }
    return J({ ok: true, k: tier, gold: C.gold, gem: C.gem, stars, stones, svV: r.svV });
  }
  return J({ ok: false, err: 'Không có đường dẫn này' }, 404);
}

/* ═════ [MỤC 6] ĐÒN ĐÁNH PK TRỰC TIẾP — MÁY CHỦ TỰ TÍNH SÁT THƯƠNG ═════
   server.js gọi hàm này khi nhận tin 'hit' qua WebSocket. Máy khách chỉ báo hệ số đòn (hm) + tên mục tiêu; sức đánh/bạo kích/né/giáp/đỡ + hiệu ứng khiên/Susano lấy từ bảng tk_pk3s (chỉ số thật đã chốt lúc vào trận).
   Trả về null nếu đòn không hợp lệ (không trong trận, mục tiêu không thuộc đội địch, ai đó đã ngã ...). cache: đối tượng riêng của từng kết nối, giữ thông tin trận vài giây để đỡ truy vấn. */
export async function pk3DirectHit(env, uid, toName, hmIn, cache) {
  await ensurePk3(env);
  const DB = env.DB, now = Date.now();
  const nn = (v, lo, hi) => { v = Number(v); return Number.isFinite(v) ? Math.max(lo, Math.min(hi, v)) : lo; };
  let c = cache && cache.until > now ? cache : null;
  if (!c) {
    const mm = await DB.prepare('SELECT s.mid AS mid FROM tk_pk3s s JOIN tk_pk3m m ON m.id=s.mid WHERE s.user_id=? AND m.win=-1 ORDER BY s.mid DESC LIMIT 1').bind(uid).first();
    if (!mm) return null;
    const m = await DB.prepare('SELECT a_ids,b_ids,a_names,b_names FROM tk_pk3m WHERE id=? AND win=-1').bind(mm.mid).first();
    if (!m) return null;
    const A = pk3Ids(m.a_ids), B = pk3Ids(m.b_ids), side = A.includes(uid) ? 0 : B.includes(uid) ? 1 : -1;
    if (side < 0) return null;
    c = { mid: mm.mid, enIds: side ? A : B, enNames: (side ? m.a_names : m.b_names).split('|'), until: now + 4000 };
    if (cache) Object.assign(cache, c);
  }
  const i = c.enNames.indexOf(String(toName)); if (i < 0) return null;
  const tuid = c.enIds[i];
  const cols = 'user_id,hp,mx,at,cr,ar,ev,cs,ab,pr,bk,bb,dw,dwt,sut,sul,suc,sm5,gt,gm,shx,sht,shm';
  const mine = await DB.prepare('SELECT ' + cols + ' FROM tk_pk3s WHERE mid=? AND user_id=?').bind(c.mid, uid).first();
  const tg = await DB.prepare('SELECT ' + cols + ' FROM tk_pk3s WHERE mid=? AND user_id=?').bind(c.mid, tuid).first();
  if (!mine || !tg || !(mine.hp > 0) || !(tg.hp > 0)) return null;
  mine.cls = await pk3Cls(env, uid); tg.cls = await pk3Cls(env, tuid);
  // hệ số đòn: kẹp từng đòn + tổng mỗi giây (cột dw/dwt dùng chung cách tính với đường cũ). Người chơi thật ~ 40 hệ số/giây; đặt PK_HM_SEC trong biến môi trường nếu cần nới.
  const HM_SEC = Number(env.PK_HM_SEC || 45);
  let win = mine.dwt > now - 1000 ? mine.dw : 0;
  let hm = Math.min(nn(hmIn, 0, PK3.hmHit * 1.5), HM_SEC - win);
  if (hm > 0) hm = pk3Allow(env, c.mid, uid, tuid, mine.cls, (await pk3Stats(env, uid, now)).nt, hm, now);
  if (!(hm > 0)) return null;
  win += hm;
  const aMul = pk3DmgMods(mine, {}, now), tMul = pk3DmgMods({}, tg, now).take;
  const n = Math.min(12, Math.max(1, Math.ceil(hm / 1.5))), per = hm / n;
  const sur = (o, d, p) => 1 + Math.floor(Math.max(0, o - d) / 10) * p / 100;
  const mulS = sur(mine.pr, tg.ev, 0.1) * sur(mine.ab, tg.ar, 0.1) * sur(mine.bb, tg.bk, 0.05);
  const critP = Math.max(0, Math.min(100, mine.cr + aMul.crit - tg.cs)) / 100, evaP = Math.min(0.9, Math.max(0, tg.ev - mine.pr) / 100);
  const red = Math.min(0.9, Math.max(0, tg.ar - mine.ab) * 0.001), blkP = Math.min(0.9, Math.max(0, tg.bk - mine.bb) / 100);
  let dmg = 0, dg = 0, ck = 0;
  for (let j = 0; j < n; j++) {
    if (Math.random() < evaP) { dg++; continue; }
    let d = mine.at * per * mulS * aMul.atk * aMul.dmg * (1 + (Math.random() * 2 - 1) * PK3.dmgJit);
    if (Math.random() < critP) { d *= PK3.critMul; ck++; }
    d *= (1 - red) * tMul;
    if (Math.random() < blkP) d *= 0.5;
    dmg += Math.max(1, d);
  }
  dmg = Math.round(dmg);
  await DB.prepare('UPDATE tk_pk3s SET hp=MAX(0,hp-?),dg=dg+?,ck=ck+?,td=td+? WHERE mid=? AND user_id=? AND hp>0').bind(dmg, dg, ck, dmg, c.mid, tuid).run();
  await DB.prepare('UPDATE tk_pk3s SET dw=?,dwt=? WHERE mid=? AND user_id=?').bind(win, mine.dwt > now - 1000 ? mine.dwt : now, c.mid, uid).run();
  return { tuid, dmg, dg, ck, hp: Math.max(0, Math.round(tg.hp - dmg)), mx: Math.round(tg.mx) };
}

/* ═════ [MỤC 6b] CỪU SÁT: TỈ LỆ MÁU MẤT DO MÁY CHỦ TÍNH (cùng công thức PK: bạo kích / giáp / né / đỡ) ═════ */
function csHitFrac(att, tg, hm) {
  const n = Math.min(12, Math.max(1, Math.ceil(hm / 1.5))), per = hm / n;
  const sur = (o, d, p) => 1 + Math.floor(Math.max(0, o - d) / 10) * p / 100;
  const mulS = sur(att.pr, tg.ev, 0.1) * sur(att.ab, tg.ar, 0.1) * sur(att.bb, tg.bk, 0.05);
  const critP = Math.max(0, Math.min(100, att.cr - tg.cs)) / 100, evaP = Math.min(0.9, Math.max(0, tg.ev - att.pr) / 100);
  const red = Math.min(0.9, Math.max(0, tg.ar - att.ab) * 0.001), blkP = Math.min(0.9, Math.max(0, tg.bk - att.bb) / 100);
  let dmg = 0;
  for (let j = 0; j < n; j++) {
    if (Math.random() < evaP) continue;
    let d = att.at * per * mulS * (1 + (Math.random() * 2 - 1) * PK3.dmgJit);
    if (Math.random() < critP) d *= PK3.critMul;
    d *= (1 - red);
    if (Math.random() < blkP) d *= 0.5;
    dmg += Math.max(1, d);
  }
  return Math.max(0, Math.min(1, dmg / Math.max(1, tg.mx)));
}

/* ═════ [MỤC 7] CHOÁNG / CHẬM / KÉO / HỒI MÁU ĐỒNG ĐỘI / GIÁP ẢO: MÁY CHỦ KIỂM RỒI MỚI CHUYỂN ═════
   server.js gọi hàm này cho tin 'cc' (khống chế lên đối thủ) và 'al' (hồi máu / giáp ảo lên đồng đội). Trước đây máy chủ chỉ chuyển nguyên tin, máy nhận tự kiểm tra.
   Giờ máy chủ:
   · 'cc': người gửi phải còn sống trong 1 trận PK3 đang diễn ra, mục tiêu phải thuộc ĐỘI ĐỐI PHƯƠNG, còn sống, đang không miễn nhiễm (cột im). Choáng/chậm bị kẹp ≤ stunMax/slowMax và có ngân sách:
     mỗi mục tiêu chỉ nhận tối đa ~1 giây khống chế cho mỗi giây thật trôi qua (dự trữ 8 giây) → sửa máy cũng không thể khoá cứng đối thủ. Kéo (pl) cách nhau ≥ pullCd.
   · 'al': hồi máu chỉ nhận từ phái Chữa lành (healCls), giáp ảo chỉ từ phái p4Cls, đủ giãn cách; lượng hồi bị kẹp theo SỨC ĐÁNH THẬT × healAtk × nội tại (×1,5 dung sai); chỉ tới đồng đội còn sống và đứng gần (allyR).
   Trả về mảng {uid, msg} cần gửi đi (rỗng/null = bỏ). st: đối tượng riêng của từng kết nối, giữ trận + ngân sách. */
export async function pk3Relay(env, uid, m, st) {
  await ensurePk3(env);
  const DB = env.DB, now = Date.now();
  const nn = (v, lo, hi) => { v = Number(v); return Number.isFinite(v) ? Math.max(lo, Math.min(hi, v)) : lo; };
  let c = st.c && st.c.until > now ? st.c : null;
  if (!c) {
    const mm = await DB.prepare('SELECT s.mid AS mid FROM tk_pk3s s JOIN tk_pk3m m ON m.id=s.mid WHERE s.user_id=? AND m.win=-1 ORDER BY s.mid DESC LIMIT 1').bind(uid).first();
    if (!mm) return null;
    const mt = await DB.prepare('SELECT a_ids,b_ids,a_names,b_names FROM tk_pk3m WHERE id=? AND win=-1').bind(mm.mid).first();
    if (!mt) return null;
    const A = pk3Ids(mt.a_ids), B = pk3Ids(mt.b_ids), side = A.includes(uid) ? 0 : B.includes(uid) ? 1 : -1;
    if (side < 0) return null;
    c = { mid: mm.mid, myIds: side ? B : A, myNames: (side ? mt.b_names : mt.a_names).split('|'), enIds: side ? A : B, enNames: (side ? mt.a_names : mt.b_names).split('|'), until: now + 4000 };
    st.c = c;
  }
  const cols = 'user_id,hp,mx,x,y,im', row = (id) => DB.prepare('SELECT ' + cols + ' FROM tk_pk3s WHERE mid=? AND user_id=?').bind(c.mid, id).first();
  const mine = await row(uid);
  if (!mine || !(mine.hp > 0)) return null;
  const names = typeof m.to === 'string' ? [m.to] : Array.isArray(m.to) ? m.to.slice(0, 6).filter((x) => typeof x === 'string') : [];
  if (!names.length) return null;
  const out = [];
  st.cc = st.cc || {}; st.al = st.al || {};
  if (m.k === 'cc') {
    for (const nm of names) {
      const i = c.enNames.indexOf(nm); if (i < 0) continue;
      const tuid = c.enIds[i], tg = await row(tuid);
      if (!tg || !(tg.hp > 0) || (tg.im || 0) > now) continue;
      const bk = st.cc[tuid] || (st.cc[tuid] = { su: 8, sw: 8, t: now, pl: 0 });
      const el = Math.max(0, (now - bk.t) / 1000); bk.t = now; bk.su = Math.min(8, bk.su + el); bk.sw = Math.min(8, bk.sw + el);
      const stn = Math.min(nn(m.st, 0, PK3.stunMax), bk.su), slw = Math.min(nn(m.sl, 0, PK3.slowMax), bk.sw);
      bk.su -= stn; bk.sw -= slw;
      let pl = null;
      if (Array.isArray(m.pl) && m.pl.length === 2 && now - bk.pl >= PK3.pullCd) { pl = [nn(m.pl[0], 0, 1), nn(m.pl[1], 0, 1)]; bk.pl = now; }
      if (!(stn > 0 || slw > 0 || pl)) continue;
      out.push({ uid: tuid, msg: { k: 'cc', st: Math.round(stn * 1000) / 1000, sl: Math.round(slw * 1000) / 1000, sm: nn(m.sm, 1, 3), pl } });
    }
    return out;
  }
  if (m.k === 'al') {
    const rk = await DB.prepare('SELECT cls FROM tk_rank WHERE user_id=?').bind(uid).first(), cls = rk && rk.cls;
    const sts = await pk3Stats(env, uid, now);
    const msg = { k: 'al' };
    if (Number(m.hp) > 0) {
      if (cls !== PK3.healCls || now - (st.al.hp || 0) < PK3.s2Gap - 600) return null;
      st.al.hp = now;
      msg.hp = Math.round(Math.min(nn(m.hp, 0, 1e9), sts.at * PK3.healAtk * pk3Fx(sts.nt, 1) * 1.5 + 1));
    } else if (Number(m.arm) > 0) {
      if (cls !== PK3.p4Cls || now - (st.al.arm || 0) < PK3.p4Cd - 600) return null;
      st.al.arm = now;
      msg.arm = Math.min(nn(m.arm, 0, 0.2), PK3.armPct * pk3Fx(sts.nt, 2) * 1.2);
    } else return null;
    for (const nm of names) {
      const i = c.myNames.indexOf(nm); if (i < 0 || c.myIds[i] === uid) continue;
      const tg = await row(c.myIds[i]);
      if (!tg || !(tg.hp > 0)) continue;
      if (tg.x >= 0 && mine.x >= 0 && Math.hypot(tg.x - mine.x, tg.y - mine.y) > PK3.allyR * 1.5) continue;
      out.push({ uid: c.myIds[i], msg });
    }
    return out;
  }
  return null;
}

/* ═════ [MỤC 8 · LÕI] TÀ HỒN · LÕI MÔ PHỎNG (bản gốc: tahon_sim_core.js — có kiểm thử tahon_sim_test.mjs) ═════ */
const thsLib = (() => {
/* ═════════════════════════════════════════════════════════════════════════════
   TÀ HỒN · LÕI MÔ PHỎNG CHIẾN ĐẤU (THUẦN LOGIC — KHÔNG VẼ, KHÔNG PHỤ THUỘC NỀN TẢNG)
   Phạm vi bản này: Tà Hồn SOLO · phái 1 (Kiếm khách) + phái 2 (Hắc Diệm) + phái 3 (phi tiêu) + phái 4 (Thương) + phái 5 (Chữa lành) + phái 6 (Thương nữ thánh quang) + phái 7 (Chiến binh chuỳ lửa) + phái 8 (Cung thủ lửa) + phái 9 (Kiếm sĩ đại đao) + phái 10 (Pháp sư sừng tím) + phái 11 (Sát thủ móng vuốt) + phái 12 (Quyền sư găng lửa) + phái 13 (Búa sấm sét). Phái khác → máy chủ báo "off", game chạy đường cũ.

   Nguyên tắc (theo đúng video): máy khách vẫn tự chạy để chơi mượt, máy chủ chạy song song và GIỮ KẾT QUẢ CUỐI.
   Máy khách KHÔNG báo sát thương. Máy khách chỉ báo SỰ KIỆN: "tung skill i" và "đòn trúng phân thân k với hệ số hm".
   Máy chủ kiểm tra sự kiện có hợp lệ không (hồi chiêu, nhịp đánh, skill đang chạy, mỗi phân thân chỉ dính 1 lần/chiêu)
   rồi TỰ TÍNH sát thương bằng đúng công thức của hàm hit() trong game, với chỉ số lấy từ bản lưu của máy chủ.

   Số liệu lấy từ code game (index.html):
     • Đòn thường: hệ số 1, nhịp 0,55 giây (h.atkT = .55)                                   [dòng 1678, 2674]
     • Hồi chiêu 5 skill: 20 / 20 / 25 / 40 / 80 giây (SK.mx)                                [dòng 3339]
     • Skill 1 Đột Thích: 200% Sức đánh, trúng 1 lần mỗi mục tiêu trên đường, CD 20 giây      [dòng 18282]
     • Skill 2 Băng Trận: 5 giây, mỗi 0,5 giây gây 35% Sức đánh, CD 20 giây                    [dòng 18209]
     • Skill 3 Nguyệt Ảnh: 200% Sức đánh, 1 lần mỗi mục tiêu, CD 25 giây                       [dòng 18140]
     • Skill 4 Khiên: 10 giây, với Kiếm = +10% bạo kích (×NF(3)), CD 40 giây                   [dòng 3391, 2674]
     • Skill 5 Susano: 20 giây, +10% Sức đánh (×NB(4)), CD 80 giây                              [dòng 3393, 2674]
     • Giáp quái = cấp × 5 (phân thân không phải boss → không ×1,5); né tránh = 0             [dòng 2674]
     • Máu 1 phân thân = round(round(60 + 36×10^1.75) × hpx), hpx = 3 / 6 / 12, 4 phân thân  [dòng 29022, 21634]
     • Nội tại (S.nt.v): CHỈ 1 dòng khác 0, mỗi dòng 1–50% (hồi chiêu tối đa 30%)             [dòng 27897]
   ═════════════════════════════════════════════════════════════════════════════ */

const hmOf = (p, i, k) => SKILLS['phai-' + p].chieu[i].hm[k];

const THS = {
  clones: 4,
  battleMs: 300000,                 // 5 phút một trận (BATTLE trong game)
  star: { 1: { L: 10, hpx: 3 }, 2: { L: 18, hpx: 6 }, 3: { L: 28, hpx: 12 } },
  hpBase: Math.round(60 + 36 * Math.pow(10, 1.75)),
  basicSec: 0.55,                   // nhịp đòn thường
  basicBurst: 2.5,                  // cho dồn tối đa 2,5 đòn (mạng chập chờn gửi dồn)
  globalCd: 1,                      // SK.global = 1 giây giữa 2 lần tung skill
  cd: [20, 20, 25, 40, 80],         // SK.mx
  slackMs: 1500,                    // dung sai đồng hồ / độ trễ mạng khi kiểm tra hồi chiêu
  globalSlackMs: 400,
  armorPerLevel: 5,
  // thời gian duy trì TỐI ĐA (cấp skill cao nhất: KN1-3 gấp đôi, KN4 20s, KN5 40s) — để không chặn nhầm người cấp cao
  dur: { bt: 10, shield: 20, sus: 40, eg: 20, eb: 20 },   // eb = Ưng Nộ (phái 3) skDur(1,10) → 20s
  btPulseSec: 0.5, btPulseSlackMs: 150,
  nguyetAnhTtlMs: 1900,             // tung → trúng lúc 0,6s, kết thúc 1,5s
  dotThichTtlMs: 1100,              // tung → trúng lúc 0,12s, kết thúc 0,55s
  egCdMs: 60000,                    // GIẢ ĐỊNH: Đại Bàng bật tối đa 1 lần / 60 giây (chưa đọc được hồi chiêu thật trong code) — chỉnh nếu khác
  maxEvPerSec: 14,                  // trần số sự kiện/giây (chống spam)
  p3: {
    rowTtlMs: 1500,                 // Liên Phi bay T = 0,95s (+ dung sai)
    ringTtlMs: 1600,                // Địa Tiêu bay T = 1,03s (+ dung sai)
  },
  sp: {
    skyTtlMs: 1500,                 // Thiên Thương: TT = 1,5s (đòn trúng ở 0,6s)
    trapTtlMs: 1700,                // Thương Trận: TT = 1,6s (đòn trúng ở 0,42s) + dung sai
    dashTtlMs: 1000,                // Lướt: T = 0,22s + dung sai
  },
  mg: {
    beamN: 6, beamHm: 2.2 / 6,
    beamTtlMs: 2000,                // KK.T = 1,7s + dung sai
    global: [0.8, 0.6, 0.35, 1, 1],
    shieldAtk: 1.05,
    maxEvPerSec: 32,                // Kiếm Khí: 6 tia × 4 phân thân = 24 sự kiện trong ~0,65s + đòn thường → trần chung 14/giây sẽ từ chối nhầm
  },
  hl: {
    phxTtlMs: 4500,                 // DUR 3,6s (+ dung sai): nổ chính ở ~1,31s, nhịp phụ ở ~1,77s và ~2,23s
    phxMain: 1.4, phxTick: 0.4, phxTickMax: 2,
    rainTtlMs: 2600,                // M_TT = 2,1s: thương rơi 0,66–1,16s, nổ cuối 1,3s
    rainHm: 0.35, rainMax: 6, novaHm: 0.9,
    global: [1, 1, 0.35, 1, 1],     // Lướt (Tăng tốc) nghỉ chung 0,35s
    maxEvPerSec: 60,                // Phượng Hoàng (12 sự kiện) chồng Mưa Thương (6 thương × 4 phân thân + nổ = 28) trong cùng 1 giây khi tung liên tiếp; tổng sát thương vẫn bị chặn bởi số lần trúng / lượt tung
  },
  ch: {
    cbHm: 1.7, cbSwings: 3,
    cbTtlMs: 13500,                 // DUR 6s ×2 ở cấp skill cao nhất = 12s (+ dung sai)
    quakeTtlMs: 2000,               // Địa Chấn: nổ ở 0,76s, T = 1,2s (+ dung sai)
    quakeHm: 2.2,
    spikeTtlMs: 1500,               // Gai Đất: trúng 0,31–0,64s (+ dung sai)
    spikeHm: 2.3,
    global: [0.6, 1.2, 0.6, 1, 1],
  },
  cu: {
    mainHm: 0.6, sparkHm: 0.45, sparkMax: 4,
    fireTtlMs: 3000,                // tên chính ≤ 0,72s + đốm sống 1,7s (+ dung sai)
    rainHm: 0.275, rainMax: 8,
    rainTtlMs: 2500,                // mũi cuối rơi ≈ 1,85s (+ dung sai)
    arrowHm: 2.2,
    arrowTtlMs: 1500,               // buông dây 0,17s + bay tối đa 0,82s (+ dung sai)
    global: [0.6, 0.7, 0.7, 1, 1],
    maxEvPerSec: 40,                // Mưa Lửa: 8 mũi × 4 phân thân rơi dồn trong ~1s
  },
  gk: {
    slashTtlMs: 1500,               // Lướt Chém: TT = 0,62s (+ dung sai)
    slashHm: 2.2,
    quakeTtlMs: 2300,               // Phá Địa Đao: nứt đất 1,06–1,3s, T = 1,75s (+ dung sai)
    quakeHm: 2.4,
    buffSec: 16.45,                 // Gồng Khí: DUR 8s ×2 ở cấp skill cao nhất + 0,45s dồn khí
    global: [0.62, 0.55, 1.75, 1, 1],
  },
  ph: {
    skullHm: 2.2, skullTtlMs: 1500,   // Đầu Lâu: T = 1,1s (+ dung sai)
    gateHm: 1.9, gateTickHm: 0.5, gateTtlMs: 2200,   // Cổng Địa Ngục: T = 1,75s (+ dung sai)
    ventHm: 2.4, ventTtlMs: 2300,     // Ma Vực: T = 1,8s (+ dung sai)
    global: [0.8, 0.8, 0.8, 1, 1],
  },
  as: {
    dashHm: 2.3, dashTtlMs: 1500,             // Ảnh Độn Trảm: T = 0,8s (+ dung sai)
    mainHm: 2.4,                               // dùng chung Hoán Ảnh (D2) và Ẩn Sát (CLAW)
    swapSpHm: 1.2, swapTtlMs: 1500, swapCrit: 50, spreadMax: 3,   // Hoán Ảnh: nhát chém ở 0,32s, T = 1,1s
    clawSpHm: 1.44, clawCrit: 50, clawTtlMs: 12000, clawSpreadMs: 800,   // Ẩn Sát: tàng hình 3s + ARMW 8s = 11s (+ dung sai)
    global: [0.5, 0.5, 0.6, 1, 1],
  },
  qs: {
    fistHm: 0.8, fistMax: 3, fistTtlMs: 2000,       // Phân Thân Quyền: đấm ở ≤0,77s (+ dung sai khung hình)
    chainHm: 2.4, chainTtlMs: 2500,                 // Xích Long Câu: cú đấm ở 0,86s, kết thúc 1,25s
    quakeHm: 2.2, quakeTtlMs: 3000,                 // Long Phá Địa: rồng quét 0,7s → ~2,2s
    global: [0.6, 0.7, 0.8, 1, 1],
    maxEvPerSec: 40,                                // 3 nắm × 4 phân thân = 12 sự kiện dồn trong 0,12s + đòn thường + skill liền kề
  },
  bs: {
    dashHm: 2.2, dashTtlMs: 1500,                   // Lôi Thiểm: trúng ở 0,48s
    boltHm: 2.4, boltMax: 3, boltTtlMs: 2500,       // Thiên Lôi: 3 đợt (0,85–1,25s) + lệch tia ≤0,15s (+ dung sai)
    hammerHm: 2.2, hammerMax: 3, hammerTtlMs: 1800, // Búa Sấm: đập ở 0,53s, tối đa 3 mục tiêu / lượt (hm 2,2 dùng chung với Lôi Thiểm)
    shieldAtk: 1.10, susAtk: 1.02,
    global: [0.5, 0.6, 0.7, 1, 1],
    maxEvPerSec: 40,                                // Thiên Lôi: 4 mục tiêu / đợt, đợt cách 0,2s + Búa Sấm / đòn thường chen vào
  },
  hac: {
    scyTtlMs: 1500, scyMax: 3,      // Liềm Tím: T = 1,0s, đòn trúng ở ~0,5s; tối đa 3 mục tiêu / lượt
    wolfTtlMs: 1700,                // Hổ: sói bay T = 1,15s (+ dung sai)
    venomTtlMs: 1500,               // Phun Độc: đòn đầu trúng trong 0,5–0,98s
    poolFromMs: 800, poolToMs: 4800,    // bãi độc hoạt động 0,95s → 3,6s sau khi tung (+ dung sai)
    poolTickSec: 0.6, poolTickSlackMs: 900, poolMaxTicks: 6,   // mỗi 0,6s / phân thân (thực tế tối đa 5 nhịp)
    hoBuffSec: 4,                   // Hổ +20% sát thương: tối đa 4s (skDur(1,1,4) ở cấp cao nhất)
  },
};
/* hệ số của lõi kiểm đòn lấy từ bảng SKILLS */
Object.assign(THS.mg, { beamHm: hmOf(5, 0, 'tia') });
Object.assign(THS.hl, { phxMain: hmOf(6, 0, 'no'), phxTick: hmOf(6, 0, 'nhip'), rainHm: hmOf(6, 1, 'tia'), novaHm: hmOf(6, 1, 'no') });
Object.assign(THS.ch, { cbHm: hmOf(7, 0, 'vung'), quakeHm: hmOf(7, 1, 'don'), spikeHm: hmOf(7, 2, 'don') });
Object.assign(THS.cu, { mainHm: hmOf(8, 0, 'ten'), sparkHm: hmOf(8, 0, 'dom'), rainHm: hmOf(8, 1, 'ten'), arrowHm: hmOf(8, 2, 'don') });
Object.assign(THS.gk, { slashHm: hmOf(9, 0, 'don'), quakeHm: hmOf(9, 2, 'don') });
Object.assign(THS.ph, { skullHm: hmOf(10, 0, 'don'), gateHm: hmOf(10, 1, 'dau'), gateTickHm: hmOf(10, 1, 'phu'), ventHm: hmOf(10, 2, 'don') });
Object.assign(THS.as, { dashHm: hmOf(11, 0, 'don'), mainHm: hmOf(11, 1, 'chinh'), swapSpHm: hmOf(11, 1, 'lan'), clawSpHm: hmOf(11, 2, 'lan') });
Object.assign(THS.qs, { fistHm: hmOf(12, 0, 'nam'), chainHm: hmOf(12, 1, 'don'), quakeHm: hmOf(12, 2, 'don') });
Object.assign(THS.bs, { dashHm: hmOf(13, 0, 'don'), boltHm: hmOf(13, 1, 'tia'), hammerHm: hmOf(13, 2, 'don') });

const num = (v, d = 0) => { v = Number(v); return Number.isFinite(v) ? v : d; };
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));

/** Máu 1 phân thân. */
function thsCloneHp(star) {
  const c = THS.star[star] || THS.star[1];
  return Math.round(THS.hpBase * c.hpx);
}

/** Chỉ số chiến đấu từ bản lưu (S = JSON.parse(save['chibi-rpg'])). `now` = giờ máy chủ (ms). */
function thsStats(S, now) {
  S = S && typeof S === 'object' ? S : {};
  const cls = S.cls ? String(S.cls) : 'phai-1';
  const raw = S.nt && Array.isArray(S.nt.v) ? S.nt.v : [];
  const nt = [];
  for (let i = 0; i < 9; i++) {
    const cap = i <= 5 ? 50 : i <= 7 ? 30 : 150;
    nt.push(clamp(Math.floor(num(raw[i])), 0, cap));
  }
  // game chỉ cho ra 1 dòng khác 0 → nếu bản lưu có nhiều dòng thì chỉ nhận dòng lớn nhất (chặn sửa bản lưu)
  let best = -1, bv = 0;
  for (let i = 0; i < 8; i++) if (nt[i] > bv) { bv = nt[i]; best = i; }
  for (let i = 0; i < 8; i++) if (i !== best) nt[i] = 0;
  const bua = S.bua && typeof S.bua === 'object' ? S.bua : {};
  return {
    cls,
    atk: Math.max(10, num(S.atk)),
    crit: clamp(num(S.crit), 0, 100),
    armorBreak: Math.max(0, num(S.armorBreak)),
    nt,
    buaDmgUntil: num(bua.b_dmg),
    buaCritUntil: num(bua.b_crit),
    skLv: [0, 1, 2, 3, 4].map((i) => { const v = Math.floor(num(S['skLv' + (i + 1)])); return v >= 1 && v <= 11 ? v : 1; }),   // cấp skill 1–5 (clampL của game: 1..11)
    now0: now || 0,
  };
}

const thsIsKiem = (S) => !S || !S.cls || String(S.cls) === 'phai-1';

/** Hồ sơ phái đang được mô phỏng: 'kiem' (phai-1) · 'hac' (phai-2 Hắc Diệm) · null = chưa hỗ trợ → game chạy đường cũ. */
const thsProfile = (S) => {
  const c = !S || !S.cls ? 'phai-1' : String(S.cls);
  return c === 'phai-1' ? 'kiem' : c === 'phai-2' ? 'hac' : c === 'phai-3' ? 'p3' : c === 'phai-4' ? 'sp' : c === 'phai-5' ? 'mg' : c === 'phai-6' ? 'hl' : c === 'phai-7' ? 'ch' : c === 'phai-8' ? 'cu' : c === 'phai-9' ? 'gk' : c === 'phai-10' ? 'ph' : c === 'phai-11' ? 'as' : c === 'phai-12' ? 'qs' : c === 'phai-13' ? 'bs' : null;
};

/** Tạo phiên trận mới. */
function thsNew(stats, star, now) {
  star = [1, 2, 3].includes(star) ? star : 1;
  const hp1 = thsCloneHp(star);
  return {
    star, t0: now, stats, max: hp1, prof: thsProfile({ cls: stats && stats.cls }) || 'kiem',
    hp: Array.from({ length: THS.clones }, () => hp1),
    tot: 0, won: false, tw: 0,
    basic: { allow: THS.basicBurst, t: now },
    cdAt: [0, 0, 0, 0, 0], lastCast: 0,
    cast: { 0: null, 2: null },           // lượt tung đang chạy: { t, hit:Set }
    hc: { scy: null, wolf: null, venom: null }, dmgUntil: 0,   // Hắc Diệm: lượt Liềm Tím / Hổ / Phun Độc đang chạy · Hổ +20% sát thương
    btUntil: 0, btLast: [0, 0, 0, 0], p3: { row: null, ring: null }, sp: { sky: null, trap: null, dash: null }, mg: { kk: null }, hl: { phx: null, rain: null }, ch: { cb: null, quake: null, spike: null }, cu: { fire: null, rain: null, arrow: null }, gk: { slash: null, quake: null }, ph: { skull: null, gate: null, vent: null }, as: { dash: null, swap: null, claw: null }, qs: { fist: null, chain: null, quake: null }, bs: { dash: null, bolt: null, hammer: null }, gapMs: THS.globalCd * 1000, ebUntil: 0, lastSk: { i: -1, t: 0 },
    shieldUntil: 0, susUntil: 0, egUntil: 0, egNext: 0,
    ev: { sec: 0, n: 0 },
    stat: { rej: 0, basic: 0, skill: 0, crit: 0 },
  };
}

/** Hệ số nhân tương đối theo nội tại (NB trong game): 1,10 với +20% → 1,12. */
const bf = (nt, i, f) => { const m = 1 + num(nt[1 + i]) / 100; return m === 1 ? f : 1 + (f - 1) * m; };

/** Sát thương MỘT đòn — chép đúng hàm hit() của game (phái Kiếm). src: -1 = đòn thường, 0..4 = skill đang gây sát thương. */
function thsDamage(s, src, hm, now, rnd = Math.random) {
  const st = s.stats, nt = st.nt;
  let atk = st.atk;
  {  // CẤP SKILL (S.skLv1..5): trong 4s sau khi tung skill 1–4 mọi đòn ×sMult(cấp, skill đó) · Susano đang bật ×sMult(cấp skill 5)   [game: module cấp skill, __ATKDOWN, dòng ~34621-34636]
    const sm = (l, i) => Math.pow([1.2, 1.2, 1.25, 1.3, 1.35][i] || 1.2, l - 1), lk = s.lastSk, L = st.skLv || [1, 1, 1, 1, 1];
    if (lk && lk.i >= 0 && lk.i <= 3 && now - lk.t <= 4000 && L[lk.i] > 1) atk *= sm(L[lk.i], lk.i);
    if (s.susUntil > now && L[4] > 1) atk *= sm(L[4], 4);
  }
  const hac = s.prof === 'hac', T = (SKILLS[st.cls] || SKILLS['phai-1']).chieu;
  if (s.susUntil > now && T[4].atk !== 1) atk *= bf(nt, 4, T[4].atk);   // Susano
  if (s.egUntil > now) atk *= bf(nt, 4, T[4].atk);                     // phái 3: Đại Bàng
  if (s.shieldUntil > now && T[3].atk !== 1) atk *= bf(nt, 3, T[3].atk); // Khiên
  let dm = hm * (src < 0 ? 1 + nt[0] / 100 : 1 + nt[1 + src] / 100);   // __nt.dm(HM)
  if ((hac || s.prof === 'gk') && s.dmgUntil > now) dm *= bf(nt, 1, 1.2);           // Hổ: +20% sát thương (SK.t.dmgBuff)
  if (st.buaDmgUntil > now) dm *= 1.3;                         // Bùa Sát Thương
  if (s.egUntil > now) dm *= bf(nt, 4, T[4].dmg);              // Đại Bàng: +sát thương
  const armor = s.armor != null ? s.armor : (THS.star[s.star] || THS.star[1]).L * THS.armorPerLevel;
  const ab = st.armorBreak;
  const sur = 1 + Math.floor(Math.max(0, ab - armor) / 10) * 0.1 / 100;            // surplusDmg(phá giáp, giáp, .1)
  const red = 1 - Math.min(0.9, Math.max(0, armor - ab) * 0.001);                  // 1 giáp = 0,1%, tối đa 90%
  const base = Math.max(1, Math.round(atk * dm * sur * red));
  let cp = st.crit;
  if (s.shieldUntil > now && T[3].cm) cp += T[3].cm * (1 + num(nt[4]) / 100);   // Khiên: chí mạng
  if (st.buaCritUntil > now) cp += 20;
  if (s.susUntil > now && T[4].cm) cp += T[4].cm * (1 + num(nt[5]) / 100);   // Susano: chí mạng
  cp += s.critX || 0;                                                                // Hoán Ảnh / Ẩn Sát: +50% bạo kích cho từng đòn                                              // Bùa Bạo Kích
  const crit = rnd() < Math.min(1, cp / 100);
  return { dmg: crit ? base * 2 : base, crit };
}

const near = (a, b) => Math.abs(a - b) < 1e-6;
const rej = (s, why) => { s.stat.rej++; return { ok: false, why }; };

/** Tung skill. Trả { ok, why? }. */
function thsCast(s, i, now) {
  const r = thsCast0(s, i, now);
  if (r.ok) thsFixDur(s, Math.floor(num(i, -1)), now);
  return r;
}
/* [SỬA] thời gian duy trì theo CẤP SKILL, đúng công thức durT() của game (trước đây luôn lấy mức cấp cao nhất) */
function thsFixDur(s, i, now) {
  const L = s.stats.skLv || [1, 1, 1, 1, 1];
  const d = (j, base, mx) => { const l = L[j] || 1, T = mx ? Math.max(base, mx) : j === 3 ? Math.max(base, 20) : j === 4 ? Math.max(base, 40) : base * 2; return (l <= 1 ? base : base + (T - base) * (l - 1) / 10) * 1000; };
  if (i === 3) s.shieldUntil = now + d(3, ...(SKILLS[s.stats.cls] || SKILLS['phai-1']).chieu[3].giay);
  else if (i === 4) { const g = (SKILLS[s.stats.cls] || SKILLS['phai-1']).chieu[4].giay;
    if (s.prof === 'p3') s.egUntil = now + d(4, ...g); else s.susUntil = now + d(4, ...g); }
  else if (i === 1) {
    if (s.prof === 'kiem') s.btUntil = now + d(1, 5);
    else if (s.prof === 'p3') s.ebUntil = now + d(1, 10);
    else if (s.prof === 'hac') s.dmgUntil = now + d(1, 1, 4);
    else if (s.prof === 'gk') s.dmgUntil = now + d(1, 8) + 450;
  }
}
function thsCast0(s, i, now) {
  i = Math.floor(num(i, -1));
  if (i < 0 || i > 4) return rej(s, 'slot');
  if (s.won || now - s.t0 > THS.battleMs + 30000) return rej(s, 'over');
  const gap = s.gapMs || THS.globalCd * 1000;                    // khoảng nghỉ chung của lần tung trước (phái 5: 0,35–0,8s)
  if (now + THS.globalSlackMs * gap / 1000 < s.lastCast + gap) return rej(s, 'global');
  if (now + THS.slackMs < s.cdAt[i]) return rej(s, 'cd');
  const nt = s.stats.nt;
  const red = (i === 3 ? nt[7] : nt[6]) / 100;                  // "Hồi chiêu Khiên" / "Hồi chiêu kỹ năng"
  s.cdAt[i] = now + ((SKILLS[s.stats.cls] || SKILLS['phai-1']).chieu[i].cd) * (1 - red) * 1000;
  s.lastCast = now;
  s.gapMs = (s.prof === 'mg' ? THS.mg.global[i] : s.prof === 'hl' ? THS.hl.global[i] : s.prof === 'ch' ? THS.ch.global[i] : s.prof === 'cu' ? THS.cu.global[i] : s.prof === 'gk' ? THS.gk.global[i] : s.prof === 'ph' ? THS.ph.global[i] : s.prof === 'as' ? THS.as.global[i] : s.prof === 'qs' ? THS.qs.global[i] : s.prof === 'bs' ? THS.bs.global[i] : THS.globalCd) * 1000;
  s.stat.skill++;
  s.lastSk = { i, t: now };
  if (s.prof === 'p3') {
    if (i === 0) s.p3.row = { t: now, hit: new Set() };
    else if (i === 1) s.ebUntil = now + THS.dur.eb * 1000;
    else if (i === 2) s.p3.ring = { t: now, hit: new Set() };
    return { ok: true };
  }
  if (s.prof === 'as') {
    if (i === 0) s.as.dash = { t: now, hit: new Set() };                                   // Ảnh Độn Trảm
    else if (i === 1) s.as.swap = { t: now, main: false, k0: -1, sp: new Set() };          // Hoán Ảnh
    else if (i === 2) s.as.claw = { t: now, used: false, k0: -1, tm: 0, sp: new Set() };   // Ẩn Sát: chuẩn bị đòn cào chữ X
    return { ok: true };
  }
  if (s.prof === 'qs') {
    if (i === 0) s.qs.fist = { t: now, n: [0, 0, 0, 0] };                       // Phân Thân Quyền
    else if (i === 1) s.qs.chain = { t: now, used: false };                     // Xích Long Câu
    else if (i === 2) s.qs.quake = { t: now, hit: new Set() };                  // Long Phá Địa
    return { ok: true };
  }
  if (s.prof === 'bs') {
    if (i === 0) s.bs.dash = { t: now, hit: new Set() };                        // Lôi Thiểm
    else if (i === 1) s.bs.bolt = { t: now, n: [0, 0, 0, 0] };                  // Thiên Lôi
    else if (i === 2) s.bs.hammer = { t: now, hit: new Set() };                 // Búa Sấm
    return { ok: true };
  }
  if (s.prof === 'ph') {
    if (i === 0) s.ph.skull = { t: now, hit: new Set() };                      // Đầu Lâu Lửa Tím
    else if (i === 1) s.ph.gate = { t: now, a: new Set(), b: new Set() };      // Cổng Địa Ngục
    else if (i === 2) s.ph.vent = { t: now, hit: new Set() };                  // Ma Vực Bùng Nổ
    return { ok: true };
  }
  if (s.prof === 'gk') {
    if (i === 0) s.gk.slash = { t: now, hit: new Set() };         // Lướt Chém
    else if (i === 1) s.dmgUntil = now + THS.gk.buffSec * 1000;   // Gồng Khí: +20% sát thương (không gây sát thương)
    else if (i === 2) s.gk.quake = { t: now, hit: new Set() };    // Phá Địa Đao
    return { ok: true };
  }
  if (s.prof === 'cu') {
    if (i === 0) s.cu.fire = { t: now, main: false, sp: 0 };      // Hỏa Tinh Truy Kích
    else if (i === 1) s.cu.rain = { t: now, n: [0, 0, 0, 0] };    // Mưa Lửa
    else if (i === 2) s.cu.arrow = { t: now, hit: new Set() };    // Hỏa Tiễn
    return { ok: true };
  }
  if (s.prof === 'ch') {
    if (i === 0) s.ch.cb = { t: now, n: 0 };                      // Chùy Bùng Cháy: mở 3 cú vung có hệ số 1,7
    else if (i === 1) s.ch.quake = { t: now, hit: new Set() };    // Địa Chấn
    else if (i === 2) s.ch.spike = { t: now, hit: new Set() };    // Gai Đất
    return { ok: true };
  }
  if (s.prof === 'hl') {
    if (i === 0) s.hl.phx = { t: now, main: new Set(), tick: [0, 0, 0, 0] };
    else if (i === 1) s.hl.rain = { t: now, n: [0, 0, 0, 0], nova: new Set() };
    return { ok: true };
  }
  if (s.prof === 'mg') {
    if (i === 0) s.mg.kk = { t: now, n: [0, 0, 0, 0] };            // Kiếm Khí; skill 2 (Chữa lành) và 3 (Tăng tốc) không gây sát thương
    return { ok: true };
  }
  if (s.prof === 'sp') {
    if (i === 0) s.sp.sky = { t: now, hit: new Set() };
    else if (i === 1) s.sp.trap = { t: now, hit: new Set() };
    else if (i === 2) s.sp.dash = { t: now, hit: new Set() };
    return { ok: true };
  }
  if (s.prof === 'hac') {
    if (i === 0) s.hc.scy = { t: now, hit: new Set() };
    else if (i === 1) { s.hc.wolf = { t: now, hit: new Set() }; s.dmgUntil = now + THS.hac.hoBuffSec * 1000; }
    else if (i === 2) s.hc.venom = { t: now, hit: new Set(), pool: [0, 0, 0, 0], n: [0, 0, 0, 0], first: [0, 0, 0, 0] };
    return { ok: true };
  }
  if (i === 0) s.cast[0] = { t: now, hit: new Set() };
  else if (i === 1) { s.btUntil = now + THS.dur.bt * 1000; s.btLast = [0, 0, 0, 0]; }
  else if (i === 2) s.cast[2] = { t: now, hit: new Set() };
  return { ok: true };
}

/** Bật Đại Bàng (nguồn hệ số chưa kiểm chứng được → chỉ cho theo cửa sổ + hồi tối thiểu). */
function thsEagle(s, now) {
  if (s.prof === 'p3') return s.egUntil > now ? { ok: true } : rej(s, 'eg');   // phái 3: Đại Bàng bật bằng skill 5 (thsCast) — sự kiện 'e' chỉ xác nhận
  if (now < s.egNext) return rej(s, 'eg');
  s.egUntil = now + THS.dur.eg * 1000; s.egNext = now + THS.egCdMs;
  return { ok: true };
}

/** Một đòn trúng phân thân k với hệ số hm. */
function thsHit(s, k, hm, now, rnd = Math.random) {
  k = Math.floor(num(k, -1)); hm = num(hm, -1);
  if (k < 0 || k >= s.hp.length) return rej(s, 'target');
  if (s.won) return rej(s, 'over');
  if (now - s.t0 > THS.battleMs + 30000) return rej(s, 'time');
  // trần số sự kiện mỗi giây
  const sec = Math.floor(now / 1000);
  if (s.ev.sec !== sec) { s.ev.sec = sec; s.ev.n = 0; }
  if (++s.ev.n > (s.prof === 'mg' ? THS.mg.maxEvPerSec : s.prof === 'hl' ? THS.hl.maxEvPerSec : s.prof === 'cu' ? THS.cu.maxEvPerSec : s.prof === 'qs' ? THS.qs.maxEvPerSec : s.prof === 'bs' ? THS.bs.maxEvPerSec : THS.maxEvPerSec)) return rej(s, 'spam');
  if (!(s.hp[k] > 0)) return rej(s, 'dead');

  let src = -2;
  const basicOk = () => {                                       // đòn thường: xô nhịp 0,55s
    const b = s.basic;
    const asp = s.prof === 'p3' ? (s.ebUntil > now ? bf(s.stats.nt, 1, 1.2) : 1) * (s.egUntil > now ? bf(s.stats.nt, 4, 1.1) : 1) : 1;   // ASPM của game (Ưng Nộ × Đại Bàng)
    b.allow = Math.min(THS.basicBurst, b.allow + (now - b.t) / 1000 / (THS.basicSec / asp)); b.t = now;
    if (b.allow < 1) return false;
    b.allow -= 1; s.stat.basic++; return true;
  };
  if (s.prof === 'p3') {
    const P = THS.p3, once = (c, ttl) => c && now - c.t <= ttl && !c.hit.has(k);
    if (near(hm, 1)) { if (!basicOk()) return rej(s, 'rate'); src = -1; }
    else if (near(hm, hmOf(3, 0, 'don'))) { const c = s.p3.row; if (!once(c, P.rowTtlMs)) return rej(s, 'skill'); c.hit.add(k); src = 0; }        // Liên Phi
    else if (near(hm, hmOf(3, 2, 'don'))) { const c = s.p3.ring; if (!once(c, P.ringTtlMs)) return rej(s, 'skill'); c.hit.add(k); src = 2; }     // Địa Tiêu
    else return rej(s, 'hm');
  } else if (s.prof === 'hac') {
    const H = THS.hac, once = (c, ttl, max) => c && now - c.t <= ttl && !c.hit.has(k) && (!max || c.hit.size < max);
    if (near(hm, 1)) { if (!basicOk()) return rej(s, 'rate'); src = -1; }
    else if (near(hm, hmOf(2, 0, 'don'))) { const c = s.hc.scy; if (!once(c, H.scyTtlMs, H.scyMax)) return rej(s, 'skill'); c.hit.add(k); src = 0; }     // Liềm Tím
    else if (near(hm, hmOf(2, 1, 'don'))) { const c = s.hc.wolf; if (!once(c, H.wolfTtlMs)) return rej(s, 'skill'); c.hit.add(k); src = 1; }            // Hổ
    else if (near(hm, hmOf(2, 2, 'phun'))) { const c = s.hc.venom; if (!once(c, H.venomTtlMs)) return rej(s, 'skill'); c.hit.add(k); src = 2; }          // Phun Độc (đòn phun)
    else if (near(hm, hmOf(2, 2, 'bai'))) {                                                                                                              // Phun Độc (nhịp bãi độc)
      const c = s.hc.venom, dt = c ? now - c.t : -1;
      if (!c || dt < H.poolFromMs || dt > H.poolToMs) return rej(s, 'pool');
      if (c.n[k] > 0 && now < c.first[k] + c.n[k] * H.poolTickSec * 1000 - H.poolTickSlackMs) return rej(s, 'pool-rate');   // kiểm theo TÍCH LUỸ từ nhịp đầu (mạng trễ rồi dồn không bị chặn nhầm)
      if (c.n[k] >= H.poolMaxTicks) return rej(s, 'pool-max');
      if (!c.n[k]) c.first[k] = now; c.pool[k] = now; c.n[k]++; src = 2;
    } else return rej(s, 'hm');
  } else if (s.prof === 'hl') {
    const W = THS.hl, ph = s.hl.phx, rn = s.hl.rain;
    if (near(hm, 1)) { if (!basicOk()) return rej(s, 'rate'); src = -1; }
    else if (near(hm, W.phxMain)) { if (!(ph && now - ph.t <= W.phxTtlMs && !ph.main.has(k))) return rej(s, 'skill'); ph.main.add(k); src = 0; }                 // Phượng Hoàng: nổ chính 1 lần / mục tiêu
    else if (near(hm, W.phxTick)) { if (!(ph && now - ph.t <= W.phxTtlMs && ph.tick[k] < W.phxTickMax)) return rej(s, 'skill'); ph.tick[k]++; src = 0; }       // 2 nhịp nổ phụ
    else if (near(hm, W.rainHm)) { if (!(rn && now - rn.t <= W.rainTtlMs && rn.n[k] < W.rainMax)) return rej(s, 'skill'); rn.n[k]++; src = 1; }               // Mưa Thương: tối đa 6 ngọn / mục tiêu
    else if (near(hm, W.novaHm)) { if (!(rn && now - rn.t <= W.rainTtlMs && !rn.nova.has(k))) return rej(s, 'skill'); rn.nova.add(k); src = 1; }                // vụ nổ cuối 1 lần / mục tiêu
    else return rej(s, 'hm');
  } else if (s.prof === 'as') {
    const A = THS.as;
    if (near(hm, 1)) { if (!basicOk()) return rej(s, 'rate'); src = -1; }
    else if (near(hm, A.dashHm)) { const c = s.as.dash; if (!(c && now - c.t <= A.dashTtlMs && !c.hit.has(k))) return rej(s, 'skill'); c.hit.add(k); src = 0; }   // Ảnh Độn Trảm
    else if (near(hm, A.mainHm)) {                                // 2,4 = Hoán Ảnh (mục tiêu chính) HOẶC Ẩn Sát (đòn cào chính — ăn nhịp đòn thường)
      const w = s.as.swap, c = s.as.claw;
      if (w && now - w.t <= A.swapTtlMs && !w.main) { w.main = true; w.k0 = k; src = 1; s.critX = A.swapCrit; }
      else if (c && now - c.t <= A.clawTtlMs && !c.used) { if (!basicOk()) return rej(s, 'rate'); c.used = true; c.k0 = k; c.tm = now; src = 2; s.critX = A.clawCrit; }
      else return rej(s, 'skill');
    }
    else if (near(hm, A.swapSpHm)) { const w = s.as.swap; if (!(w && w.main && now - w.t <= A.swapTtlMs && k !== w.k0 && !w.sp.has(k) && w.sp.size < A.spreadMax)) return rej(s, 'skill'); w.sp.add(k); src = 1; s.critX = A.swapCrit; }   // Hoán Ảnh: lan
    else if (near(hm, A.clawSpHm)) { const c = s.as.claw; if (!(c && c.used && now - c.tm <= A.clawSpreadMs && k !== c.k0 && !c.sp.has(k) && c.sp.size < A.spreadMax)) return rej(s, 'skill'); c.sp.add(k); src = 2; s.critX = A.clawCrit; }   // Ẩn Sát: lan
    else return rej(s, 'hm');
  } else if (s.prof === 'qs') {
    const Q = THS.qs;
    if (near(hm, 1)) { if (!basicOk()) return rej(s, 'rate'); src = -1; }
    else if (near(hm, Q.fistHm)) {                                // Phân Thân Quyền: mỗi nắm 0,8, tối đa 3 nắm / mục tiêu / lượt tung
      const c = s.qs.fist;
      if (!(c && now - c.t <= Q.fistTtlMs && c.n[k] < Q.fistMax)) return rej(s, 'skill');
      c.n[k]++; src = 0;
    }
    else if (near(hm, Q.chainHm)) {                               // Xích Long Câu: đúng 1 cú đấm / lượt tung (chỉ mục tiêu bị câu)
      const c = s.qs.chain;
      if (!(c && now - c.t <= Q.chainTtlMs && !c.used)) return rej(s, 'skill');
      c.used = true; src = 1;
    }
    else if (near(hm, Q.quakeHm)) { const c = s.qs.quake; if (!(c && now - c.t <= Q.quakeTtlMs && !c.hit.has(k))) return rej(s, 'skill'); c.hit.add(k); src = 2; }   // Long Phá Địa: 1 lần / mục tiêu
    else return rej(s, 'hm');
  } else if (s.prof === 'bs') {
    const B = THS.bs;
    if (near(hm, 1)) { if (!basicOk()) return rej(s, 'rate'); src = -1; }
    else if (near(hm, B.dashHm)) {                                // hệ số 2,2 dùng chung Lôi Thiểm (skill 1) và Búa Sấm (skill 3): mỗi lượt tung 1 lần / mục tiêu
      const a = s.bs.dash, d = s.bs.hammer;
      if (a && now - a.t <= B.dashTtlMs && !a.hit.has(k)) { a.hit.add(k); src = 0; }
      else if (d && now - d.t <= B.hammerTtlMs && !d.hit.has(k) && d.hit.size < B.hammerMax) { d.hit.add(k); src = 2; }
      else return rej(s, 'skill');
    }
    else if (near(hm, B.boltHm)) {                                // Thiên Lôi: 3 đợt sét → tối đa 3 tia / mục tiêu / lượt tung
      const c = s.bs.bolt;
      if (!(c && now - c.t <= B.boltTtlMs && c.n[k] < B.boltMax)) return rej(s, 'skill');
      c.n[k]++; src = 1;
    }
    else return rej(s, 'hm');
  } else if (s.prof === 'ph') {
    const P = THS.ph, once = (c, ttl) => c && now - c.t <= ttl && !c.hit.has(k);
    if (near(hm, 1)) { if (!basicOk()) return rej(s, 'rate'); src = -1; }
    else if (near(hm, P.skullHm)) { const c = s.ph.skull; if (!once(c, P.skullTtlMs)) return rej(s, 'skill'); c.hit.add(k); src = 0; }                  // Đầu Lâu
    else if (near(hm, P.gateHm)) { const c = s.ph.gate; if (!(c && now - c.t <= P.gateTtlMs && !c.a.has(k))) return rej(s, 'skill'); c.a.add(k); src = 1; }       // Cổng: đòn đầu
    else if (near(hm, P.gateTickHm)) { const c = s.ph.gate; if (!(c && now - c.t <= P.gateTtlMs && !c.b.has(k))) return rej(s, 'skill'); c.b.add(k); src = 1; }  // Cổng: đòn phụ
    else if (near(hm, P.ventHm)) { const c = s.ph.vent; if (!once(c, P.ventTtlMs)) return rej(s, 'skill'); c.hit.add(k); src = 2; }                  // Ma Vực
    else return rej(s, 'hm');
  } else if (s.prof === 'gk') {
    const G = THS.gk, once = (c, ttl) => c && now - c.t <= ttl && !c.hit.has(k);
    if (near(hm, 1)) { if (!basicOk()) return rej(s, 'rate'); src = -1; }
    else if (near(hm, G.slashHm)) { const c = s.gk.slash; if (!once(c, G.slashTtlMs)) return rej(s, 'skill'); c.hit.add(k); src = 0; }   // Lướt Chém
    else if (near(hm, G.quakeHm)) { const c = s.gk.quake; if (!once(c, G.quakeTtlMs)) return rej(s, 'skill'); c.hit.add(k); src = 2; }   // Phá Địa Đao
    else return rej(s, 'hm');
  } else if (s.prof === 'cu') {
    const U = THS.cu;
    if (near(hm, 1)) { if (!basicOk()) return rej(s, 'rate'); src = -1; }
    else if (near(hm, U.mainHm)) { const c = s.cu.fire; if (!(c && now - c.t <= U.fireTtlMs && !c.main)) return rej(s, 'skill'); c.main = true; src = 0; }                       // tên chính: 1 lần / lượt tung
    else if (near(hm, U.sparkHm)) { const c = s.cu.fire; if (!(c && now - c.t <= U.fireTtlMs && c.sp < U.sparkMax)) return rej(s, 'skill'); c.sp++; src = 0; }   // đốm lửa: tối đa 4 / lượt tung
    else if (near(hm, U.rainHm)) { const c = s.cu.rain; if (!(c && now - c.t <= U.rainTtlMs && c.n[k] < U.rainMax)) return rej(s, 'skill'); c.n[k]++; src = 1; }      // Mưa Lửa: tối đa 8 mũi / mục tiêu
    else if (near(hm, U.arrowHm)) { const c = s.cu.arrow; if (!(c && now - c.t <= U.arrowTtlMs && !c.hit.has(k))) return rej(s, 'skill'); c.hit.add(k); src = 2; }       // Hỏa Tiễn: 1 lần / mục tiêu
    else return rej(s, 'hm');
  } else if (s.prof === 'ch') {
    const C = THS.ch, once = (c, ttl) => c && now - c.t <= ttl && !c.hit.has(k);
    if (near(hm, 1)) { if (!basicOk()) return rej(s, 'rate'); src = -1; }
    else if (near(hm, C.cbHm)) {                                  // cú vung có Chùy Bùng Cháy: vẫn là 1 đòn thường (ăn nhịp 0,55s), tối đa 3 cú / lượt tung
      const c = s.ch.cb;
      if (!(c && now - c.t <= C.cbTtlMs && c.n < C.cbSwings)) return rej(s, 'skill');
      if (!basicOk()) return rej(s, 'rate');
      c.n++; src = 0;
    }
    else if (near(hm, C.quakeHm)) { const c = s.ch.quake; if (!once(c, C.quakeTtlMs)) return rej(s, 'skill'); c.hit.add(k); src = 1; }   // Địa Chấn
    else if (near(hm, C.spikeHm)) { const c = s.ch.spike; if (!once(c, C.spikeTtlMs)) return rej(s, 'skill'); c.hit.add(k); src = 2; }   // Gai Đất
    else return rej(s, 'hm');
  } else if (s.prof === 'mg') {
    const M = THS.mg;
    if (near(hm, 1)) { if (!basicOk()) return rej(s, 'rate'); src = -1; }
    else if (near(hm, M.beamHm)) {                                // 1 tia Kiếm Khí: tối đa 6 tia / mục tiêu / lượt tung
      const c = s.mg.kk;
      if (!(c && now - c.t <= M.beamTtlMs && c.n[k] < M.beamN)) return rej(s, 'skill');
      c.n[k]++; src = 0;
    }
    else return rej(s, 'hm');
  } else if (s.prof === 'sp') {
    const Q = THS.sp, once = (c, ttl) => c && now - c.t <= ttl && !c.hit.has(k);
    if (near(hm, 1)) { if (!basicOk()) return rej(s, 'rate'); src = -1; }
    else if (near(hm, hmOf(4, 0, 'don'))) {                                       // hệ số 2,0 dùng chung Thiên Thương (skill 1) và Lướt (skill 3): mỗi lượt tung 1 lần / mục tiêu
      const a = s.sp.sky, d = s.sp.dash;
      if (once(a, Q.skyTtlMs)) { a.hit.add(k); src = 0; }
      else if (once(d, Q.dashTtlMs)) { d.hit.add(k); src = 2; }
      else return rej(s, 'skill');
    }
    else if (near(hm, hmOf(4, 1, 'don'))) { const c = s.sp.trap; if (!once(c, Q.trapTtlMs)) return rej(s, 'skill'); c.hit.add(k); src = 1; }   // Thương Trận
    else return rej(s, 'hm');
  } else if (near(hm, 1)) {                                     // đòn thường: xô nhịp 0,55s
    if (!basicOk()) return rej(s, 'rate');
    src = -1;
  } else if (near(hm, hmOf(1, 1, 'nhip'))) {                                  // nhịp Băng Trận
    if (now > s.btUntil + 400) return rej(s, 'bt');
    if (now < s.btLast[k] + THS.btPulseSec * 1000 - THS.btPulseSlackMs) return rej(s, 'bt-rate');
    s.btLast[k] = now; src = 1;
  } else if (near(hm, hmOf(1, 0, 'don'))) {                                     // Đột Thích hoặc Nguyệt Ảnh: 1 lần / phân thân / lượt tung
    const c0 = s.cast[0], c2 = s.cast[2];
    if (c0 && now - c0.t <= THS.dotThichTtlMs && !c0.hit.has(k)) { c0.hit.add(k); src = 0; }
    else if (c2 && now - c2.t <= THS.nguyetAnhTtlMs && !c2.hit.has(k)) { c2.hit.add(k); src = 2; }
    else return rej(s, 'skill');
  } else return rej(s, 'hm');

  const r = thsDamage(s, src, hm, now, rnd); s.critX = 0;
  const real = Math.min(r.dmg, s.hp[k]);
  s.hp[k] -= real; s.tot += real; if (r.crit) s.stat.crit++;
  if (s.hp.every((h) => h <= 0)) { s.won = true; s.tw = now; }
  return { ok: true, k, d: real, crit: r.crit, src };
}

/** Dựng lại phiên khi máy chủ khởi động lại giữa trận: dồn sát thương đã ghi sổ lần lượt vào các phân thân. */
function thsRestore(s, tot) {
  let left = Math.max(0, Math.floor(num(tot)));
  for (let k = 0; k < THS.clones && left > 0; k++) { const d = Math.min(left, s.hp[k]); s.hp[k] -= d; left -= d; }
  s.tot = Math.max(0, Math.floor(num(tot)) - left);
  return s;
}

/** Trần lý thuyết sát thương/giây của phái Kiếm với chỉ số này (dùng để đối chiếu / kiểm thử). */
function thsMaxDps(stats, star) {
  const s = thsNew(stats, star, 0), now = 1;
  s.susUntil = s.shieldUntil = s.egUntil = 1e15;
  const crit = () => 0.999999;                                   // luôn bạo kích
  const basic = thsDamage(s, -1, 1, now, crit).dmg / THS.basicSec;
  return basic;
}
return { THS, thsCloneHp, thsStats, thsIsKiem, thsProfile, thsNew, thsDamage, thsCast, thsEagle, thsHit, thsRestore, thsMaxDps };
})();

/* ═════ [MỤC 8] TÀ HỒN · MÁY CHỦ MÔ PHỎNG THỜI GIAN THỰC (solo · phái 1 Kiếm khách + phái 2 Hắc Diệm) ═════
   Chạy trong máy chủ Node sẵn có, qua đường WebSocket /live (cùng chỗ nhận tin 'hit' của PK). Máy chủ gọi:
     thSimHandle(env, uid, m, send) khi nhận tin { k:'th', ... } từ máy khách · thSimClose(env, uid) khi người chơi rớt kết nối.
   Máy khách báo SỰ KIỆN (a:'start' | 'c' tung skill | 'h' đòn trúng | 'e' Đại Bàng); máy chủ tự tính sát thương bằng lõi bên trên,
   ghi tổng vào sổ tk_bhit (map 'th') → /reward/thwin dùng nguyên logic cũ (cần sổ >= 85% tổng máu 4 phân thân).
   Có phiên mô phỏng đang chạy → /reward/thhit (máy khách tự báo sát thương) bị VÔ HIỆU cho phiên đó.
   Biến môi trường TH_SIM_STRICT=1 → phái đã có mô phỏng (Kiếm, Hắc Diệm) BẮT BUỘC dùng mô phỏng (không còn đường báo cũ). Mặc định tắt: chạy thử trước, ổn mới bật. */
const thsSessions = new Map();   // uid → { s: phiên mô phỏng, key: 'th'+giờ vào, last, flushed, timer }
// [EXP DO MÁY CHỦ TÍNH] khớp công thức trong killMon của game: cấp · cờ · kỹ năng bang · cấp quái · bùa EXP
async function svKillFac(env, uid) {
  const S = await thsLoadSave(env, uid), now = Date.now();
  let tt = 0;
  try {
    const m = await env.DB.prepare('SELECT guild_id FROM tk_gmem WHERE user_id=?').bind(uid).first();
    if (m) { const g = await env.DB.prepare('SELECT state FROM tk_guilds WHERE id=?').bind(m.guild_id).first(), st = tieuStateOf(g); tt = Math.max(0, Number(st.shared && st.shared.sk && st.shared.sk.tt) || 0); }
  } catch (e) { /* không có bang */ }
  const b = S.bua || {}, bua = b.b_x4 > now ? 4 : b.b_x3 > now ? 3 : b.b_x2 > now ? 2 : 1;
  const flag = S.flag == null ? 1 : (S.flag === 9 ? 1.1 : 1.05);
  return { t: now, k: (8 + Math.max(1, Number(S.lv) || 1) * 3) * flag * (1 + 0.02 * tt) * bua };
}
async function thsLoadSave(env, uid) {
  try {
    const r = await env.DB.prepare('SELECT data FROM tk_saves WHERE user_id=?').bind(uid).first();
    const t = r && (await unpackSave(r.data)), o = t && JSON.parse(t), S = o && JSON.parse(o['chibi-rpg'] || 'null');
    return S && typeof S === 'object' ? S : {};
  } catch (e) { return {}; }
}
async function thsFlush(env, uid, x) {
  const dmg = Math.floor(x.s.tot);
  if (x.flushed === dmg) return;
  x.flushed = dmg;
  // chỉ ghi khi sổ còn đúng phiên này (nếu đã vào phiên mới thì thstart đã đổi khoá → không ghi đè)
  await env.DB.prepare("UPDATE tk_bhit SET dmg=?,t=? WHERE user_id=? AND map='th' AND k=?").bind(dmg, Date.now(), uid, x.key).run();
}
function thsLater(env, uid, x) {
  if (x.timer) return;
  x.timer = setTimeout(() => { x.timer = 0; thsFlush(env, uid, x).catch(() => { x.flushed = -1; }); }, 1200);
}
function thSimFreezes(env, uid, S0, key) {   // true = phiên này do máy chủ mô phỏng giữ sổ → bỏ qua số máy khách tự báo
  const x = thsSessions.get(uid);
  if (x && x.key === key) return true;
  return String(env.TH_SIM_STRICT == null ? '1' : env.TH_SIM_STRICT) !== '0' && !!thsLib.thsProfile(S0);   // [SỬA] mặc định BẬT chặn như game lớn; đặt TH_SIM_STRICT=0 để chỉ ghi log
}
async function thSimFlushNow(env, uid) {
  const x = thsSessions.get(uid);
  if (!x) return;
  if (x.timer) { clearTimeout(x.timer); x.timer = 0; }
  await thsFlush(env, uid, x);
}
export async function thSimHandle(env, uid, m, send0) {
  const send = (o) => { try { send0({ k: 'th', ...o }); } catch (e) { /* kết nối đóng */ } };
  const now = Date.now(), a = m && m.a, q = (m && m.q) | 0;
  try {
    if (a === 'start') {
      await ensureThSolo(env); await ensureBHit(env);
      const row = await env.DB.prepare('SELECT s,t0,won FROM tk_thsolo WHERE user_id=?').bind(uid).first();
      if (!row || row.won !== 0 || !row.t0 || now - row.t0 > RW_TH.maxMs) return send({ a: 'off', why: 'no-session' });
      const S0 = await thsLoadSave(env, uid);
      if (!thsLib.thsProfile(S0)) return send({ a: 'off', why: 'class' });   // phái chưa làm mô phỏng (hiện có: phai-1 Kiếm, phai-2 Hắc Diệm, phai-3 phi tiêu, phai-4 Thương, phai-5 Chữa lành, phai-6 Thương nữ thánh quang, phai-7 Chiến binh chuỳ lửa, phai-8 Cung thủ lửa, phai-9 Kiếm sĩ đại đao, phai-10 Pháp sư sừng tím, phai-11 Sát thủ móng vuốt, phai-12 Quyền sư găng lửa, phai-13 Búa sấm sét) → game chạy đường cũ
      const key = 'th' + row.t0;
      let x = thsSessions.get(uid);
      if (!x || x.key !== key) {
        for (const [u, y] of thsSessions) if (now - y.s.t0 > RW_TH.maxMs + 60000) thsSessions.delete(u);   // dọn phiên quá hạn
        const s = thsLib.thsNew(thsLib.thsStats(S0, now), row.s, row.t0);   // chỉ số CHỐT lúc vào sân, không đổi giữa trận
        const bh = await env.DB.prepare("SELECT k,dmg FROM tk_bhit WHERE user_id=? AND map='th'").bind(uid).first();
        if (bh && bh.k === key && svNum(bh.dmg) > 0) thsLib.thsRestore(s, svNum(bh.dmg));   // máy chủ khởi động lại giữa trận
        x = { s, key, flushed: -1, timer: 0 }; thsSessions.set(uid, x);
      }
      return send({ a: 'hi', hp: x.s.hp, max: x.s.max, tot: x.s.tot, w: x.s.won ? 1 : 0, q });
    }
    const x = thsSessions.get(uid);
    if (!x) return send({ a: 'off', why: 'no-sim', q });
    const s = x.s;
    if (a === 'c') {
      const r = thsLib.thsCast(s, m.i, now);
      return send(r.ok ? { a: 'k', i: m.i | 0, q } : { a: 'x', why: r.why, q });
    }
    if (a === 'e') {
      const r = thsLib.thsEagle(s, now);
      return send(r.ok ? { a: 'k', i: 5, q } : { a: 'x', why: r.why, q });
    }
    if (a === 'h') {
      const list = Array.isArray(m.h) ? m.h.slice(0, 20) : [], out = [];
      let bad = '';
      for (const p of list) {
        const r = thsLib.thsHit(s, p && p[0], p && p[1], now);
        if (r.ok) out.push([r.k, r.d, r.crit ? 1 : 0]); else bad = r.why;
      }
      if (s.won) { if (x.timer) { clearTimeout(x.timer); x.timer = 0; } await thsFlush(env, uid, x); }   // thắng: ghi sổ NGAY rồi mới báo
      else if (out.length) thsLater(env, uid, x);
      return send({ a: 'r', r: out, hp: s.hp, tot: Math.floor(s.tot), w: s.won ? 1 : 0, q, x: bad });
    }
    if (a === 'sync') return send({ a: 'hi', hp: s.hp, max: s.max, tot: Math.floor(s.tot), w: s.won ? 1 : 0, q });
  } catch (e) { send({ a: 'off', why: 'err', q }); }
}
export async function thSimClose(env, uid) {
  try { await thSimFlushNow(env, uid); } catch (e) { /* bỏ qua */ }
}

export default {
  async fetch(req, env, ctx) {
    const res = await handler.fetch(req, env, ctx);
    const list = String(env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (!list.length) return res;
    const origin = req.headers.get('Origin') || '';
    const h = new Headers(res.headers);
    if (list.includes(origin)) h.set('Access-Control-Allow-Origin', origin); else h.delete('Access-Control-Allow-Origin');
    h.append('Vary', 'Origin');
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
  },
};
