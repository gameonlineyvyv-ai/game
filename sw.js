/* (SỬA 2026-12-31) lưu ảnh trong máy để lần sau khỏi tải lại. NHẮC: chỉ sửa đúng chỗ, không xoá/dọn code khác.
   Đổi ảnh mà giữ nguyên tên có mã (vd n_img_1a2b3c4d5e.webp) thì phải đổi tên mới, hoặc đổi KHO thành anh-v2. */
var KHO='anh-v1';
var CO_MA=/\/assets\/[^?]*_[0-9a-f]{8,}\.(webp|png|jpg)$/;
self.addEventListener('install',function(e){self.skipWaiting()});
self.addEventListener('activate',function(e){e.waitUntil(caches.keys().then(function(k){return Promise.all(k.map(function(x){return x===KHO?null:caches.delete(x)}))}).then(function(){return self.clients.claim()}))});
self.addEventListener('fetch',function(e){
  var r=e.request;
  if(r.method!=='GET'||r.headers.get('range')||!CO_MA.test(r.url))return; /* không phải ảnh có mã: để trình duyệt tự gọi mạng, SW không xen vào */
  e.respondWith(caches.open(KHO).then(function(c){
    return c.match(r.url).then(function(co){
      if(co)return co;
      return fetch(r).then(function(m){
        if(m.status===200)e.waitUntil(c.put(r.url,m.clone()).catch(function(){}));
        return m})})
  }).catch(function(){return fetch(r)}))
});
