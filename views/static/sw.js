// Service worker Check Trade : rend l'appli installable et affiche une page hors ligne.
// Ne met JAMAIS en cache /api/* (données perso) : seulement le squelette (icônes, page hors ligne).
const CACHE = "checktrade-v1";
const SHELL = ["/offline", "/static/icons/icon-192.png", "/manifest.webmanifest"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener("fetch", (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== location.origin || url.pathname.startsWith("/api/")) return;
  if (req.mode === "navigate") {
    // Page : toujours le réseau (version à jour) ; page hors ligne si pas de connexion.
    e.respondWith(fetch(req).catch(() => caches.match("/offline")));
    return;
  }
  if (url.pathname.startsWith("/static/icons/")) {
    e.respondWith(caches.match(req).then((hit) => hit || fetch(req)));
  }
});
