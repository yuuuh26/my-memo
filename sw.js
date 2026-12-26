/* My Memo v1.0.5 — Service Worker
 * Precaches ONLY static application assets under a versioned cache name.
 * Atomic update: if any asset fails to fetch, deletes the partial cache and fails install
 * so the active version remains intact. Never stores user data in Cache Storage.
 */

const APP_VERSION = '1.0.5';
const CACHE_PREFIX = 'my-memo-static-';
const CACHE_NAME = CACHE_PREFIX + 'v' + APP_VERSION;

const PRECACHE_ASSETS = [
  './',
  './index.html',
  './styles.css',
  './main.js',
  './ui-views.js',
  './session.js',
  './vault.js',
  './vault-store.js',
  './core-format.js',
  './core-crypto.js',
  './argon2-worker.js',
  './generator.js',
  './search.js',
  './manifest.webmanifest',
  './vendor/hash-wasm-argon2.umd.min.js',
  './vendor/hash-wasm-LICENSE.txt',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/icon-maskable-512.png'
];

function resolveAssetUrl(relPath) {
  return new URL(relPath, self.registration.scope).href;
}

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);
    try {
      const fetched = [];
      for (const relPath of PRECACHE_ASSETS) {
        const targetUrl = resolveAssetUrl(relPath);
        const req = new Request(targetUrl, { cache: 'reload', credentials: 'same-origin' });
        const res = await fetch(req);
        if (!res || !res.ok || res.type !== 'basic') {
          throw new Error('Asset fetch failed: ' + relPath);
        }
        fetched.push([new Request(targetUrl), res]);
      }
      for (const [req, res] of fetched) {
        await cache.put(req, res);
      }
    } catch (err) {
      await caches.delete(CACHE_NAME);
      throw err;
    }
    // Never force-reload active sessions; wait for all tabs to close before switching versions
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(
      keys
        .filter((key) => key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME)
        .map((oldKey) => caches.delete(oldKey))
    );
  })());
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  const scopeUrl = new URL(self.registration.scope);
  if (!url.href.startsWith(scopeUrl.href)) return;

  const allowSet = new Set(PRECACHE_ASSETS.map(resolveAssetUrl));

  if (req.mode === 'navigate') {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);
      const cachedIndex = await cache.match(resolveAssetUrl('./index.html'));
      if (cachedIndex) return cachedIndex;
      const cachedRoot = await cache.match(resolveAssetUrl('./'));
      if (cachedRoot) return cachedRoot;
      return fetch(req);
    })());
    return;
  }

  const normalizedHref = url.origin + url.pathname;
  if (allowSet.has(normalizedHref)) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);
      const cached = await cache.match(normalizedHref);
      if (cached) return cached;
      return fetch(req);
    })());
  }
});

self.addEventListener('message', (event) => {
  const data = event.data;
  if (!data || typeof data !== 'object') return;
  if (data.type === 'GET_VERSION' && event.ports && event.ports[0]) {
    event.ports[0].postMessage({
      version: APP_VERSION,
      cacheName: CACHE_NAME,
      assetCount: PRECACHE_ASSETS.length
    });
  }
});
