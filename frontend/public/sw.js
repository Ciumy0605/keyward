/* PWA service worker.
   - HTML / navigations: NETWORK-FIRST so a fresh deploy is picked up immediately
     (fixes stale index.html pointing at purged asset hashes -> "stuck loading").
   - Hashed build assets (/assets/*): cache-first (filenames are content-hashed,
     so they are immutable and safe to cache forever).
   - API and any cross-origin request: never touched.
   Bump CACHE on every shape change so old caches are purged on activate. */
const CACHE = "vault-static-v4";
const STATIC = ["/icon.svg", "/manifest.webmanifest"];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE).then((c) => c.addAll(STATIC)).catch(() => {}));
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  // Only handle our own origin. The API lives on a different host and must pass
  // straight through (opaque cross-origin responses must not be cached).
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api")) return;

  // Navigations / HTML: network-first, fall back to cache only when offline.
  if (req.mode === "navigate" || url.pathname === "/" || url.pathname.endsWith(".html")) {
    event.respondWith(
      fetch(req)
        .then((resp) => {
          const clone = resp.clone();
          caches.open(CACHE).then((c) => c.put("/", clone));
          return resp;
        })
        .catch(() => caches.match(req).then((hit) => hit || caches.match("/")))
    );
    return;
  }

  // Hashed, immutable build assets: cache-first.
  if (url.pathname.startsWith("/assets/") || STATIC.includes(url.pathname)) {
    event.respondWith(
      caches.match(req).then((hit) => {
        if (hit) return hit;
        return fetch(req)
          .then((resp) => {
            // Only store real responses: caching an error page under an asset
            // URL would serve that error forever, since this branch is
            // cache-first and would never refetch.
            if (resp && resp.ok) {
              const clone = resp.clone();
              caches.open(CACHE).then((c) => c.put(req, clone));
            }
            return resp;
          })
          .catch(
            () =>
              // Offline and never cached. Answer with a real (failed) response
              // instead of letting the promise reject: a rejection here surfaces
              // as an unhandled error in the console and tells the page nothing.
              new Response("", {
                status: 504,
                statusText: "Risorsa non disponibile offline",
              })
          );
      })
    );
  }
});
