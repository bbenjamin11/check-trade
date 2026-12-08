// Service worker Check Trade : rend l'appli installable, affiche une page hors ligne et les
// notifications push (notify/push.py : {title, body, url, tag}).
// Ne met JAMAIS en cache /api/* (données perso) : seulement le squelette (icônes, page hors ligne).
const CACHE = "checktrade-v2";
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

self.addEventListener("push", (e) => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (err) { /* message illisible */ }
  e.waitUntil(self.registration.showNotification(d.title || "Check Trade", {
    body: d.body || "",
    icon: "/static/icons/icon-192.png",
    badge: "/static/icons/icon-192.png",
    tag: d.tag || undefined,
    renotify: !!d.tag,
    data: { url: d.url || "/" },
  }));
});

// Clic : réutilise une fenêtre ouverte de l'appli (sinon en ouvre une) sur la bonne page.
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const url = new URL((e.notification.data && e.notification.data.url) || "/", self.location.origin).href;
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((wins) => {
    for (const w of wins) if ("navigate" in w) return w.focus().then((c) => c.navigate(url));
    return self.clients.openWindow(url);
  }));
});
