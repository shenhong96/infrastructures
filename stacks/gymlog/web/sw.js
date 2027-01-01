// The server sets CACHE to a hash of web/, so any change installs a fresh copy.
const CACHE = 'gymlog-dev';
const SHELL = ['./', 'index.html', 'app.css', 'app.js', 'merge.js', 'trend.js', 'heart.js', 'vendor/preact.umd.js', 'vendor/hooks.umd.js', 'vendor/htm.umd.js',
  'manifest.webmanifest', 'icon-192.png', 'icon-512.png', 'apple-touch-icon.png'];

self.addEventListener('install', e => e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(
  caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim())));

self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== location.origin || url.pathname.startsWith('/api/')) return;
  const key = e.request.mode === 'navigate' ? 'index.html' : e.request;
  e.respondWith(caches.open(CACHE).then(async c => (await c.match(key, { ignoreSearch: true })) || fetch(e.request)));
});
