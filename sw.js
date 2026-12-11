/* sw.js MỚI — KHÔNG giữ bản game cũ nữa.
   Khi trình duyệt thấy file này (tự kiểm tra mỗi lần mở game), nó thay sw.js cũ, xoá sạch bộ nhớ đệm cũ
   và tải lại các tab game đang mở → ai cũng chạy bản mới nhất, không cần xoá lịch sử.
   Trang (HTML) luôn lấy thẳng từ máy chủ; ảnh/âm thanh vẫn để trình duyệt tự lưu như bình thường. */
self.addEventListener('install', function (e) { self.skipWaiting(); });
self.addEventListener('activate', function (e) {
  e.waitUntil(
    caches.keys()
      .then(function (ks) { return Promise.all(ks.map(function (k) { return caches.delete(k); })); })
      .then(function () { return self.clients.claim(); })
      .then(function () { return self.clients.matchAll({ type: 'window' }); })
      .then(function (cs) { cs.forEach(function (c) { try { c.navigate(c.url); } catch (x) {} }); })
  );
});
self.addEventListener('fetch', function (e) {
  var r = e.request;
  if (r.method !== 'GET') return;
  if (r.mode === 'navigate') {
    e.respondWith(fetch(r, { cache: 'no-store' }).catch(function () { return fetch(r); }));
  }
  /* các file khác: không can thiệp, để trình duyệt tải bình thường */
});
