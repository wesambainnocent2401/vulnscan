"use strict";

/* VulnScan service worker.
   - Keeps the app shell (page, styles, script, icons) so the app opens offline.
   - Never stores scan or verification traffic: reports are never cached. */

const VERSION = "vulnscan-v1";
const SHELL = ["/", "/static/style.css", "/static/app.js", "/static/icon-192.png"];
const NEVER_CACHE = /^\/(scan|verify|health|vulnscan-verify\.txt|\.well-known)/;

const OFFLINE_PAGE =
  "<!doctype html><html lang='en'><head><meta charset='utf-8'>" +
  "<meta name='viewport' content='width=device-width,initial-scale=1'>" +
  "<title>VulnScan is offline</title>" +
  "<style>body{font:18px/1.6 Georgia,serif;margin:0;padding:2rem 1.25rem;" +
  "background:#F2F4F6;color:#11233A}h1{font:800 1.8rem system-ui,sans-serif;" +
  "margin:0 0 .5rem}p{max-width:34rem}</style></head><body>" +
  "<h1>You are offline</h1><p>VulnScan needs an internet connection to scan a " +
  "website. Reconnect and open the app again.</p></body></html>";

self.addEventListener("install", function (event) {
  event.waitUntil(
    caches.open(VERSION)
      .then(function (cache) { return cache.addAll(SHELL); })
      .then(function () { return self.skipWaiting(); })
  );
});

self.addEventListener("activate", function (event) {
  event.waitUntil(
    caches.keys()
      .then(function (keys) {
        return Promise.all(keys.filter(function (key) { return key !== VERSION; })
          .map(function (key) { return caches.delete(key); }));
      })
      .then(function () { return self.clients.claim(); })
  );
});

function cacheable(url) {
  return url.pathname === "/" ||
    url.pathname.indexOf("/static/") === 0 ||
    url.pathname === "/manifest.webmanifest";
}

self.addEventListener("fetch", function (event) {
  const request = event.request;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (NEVER_CACHE.test(url.pathname)) return;

  if (request.mode === "navigate") {
    event.respondWith(
      fetch(request)
        .then(function (response) {
          if (response.ok && cacheable(url)) {
            const copy = response.clone();
            caches.open(VERSION).then(function (cache) { cache.put(request, copy); });
          }
          return response;
        })
        .catch(function () {
          return caches.match(request)
            .then(function (hit) { return hit || caches.match("/"); })
            .then(function (hit) {
              return hit || new Response(OFFLINE_PAGE, {
                headers: { "Content-Type": "text/html; charset=utf-8" }
              });
            });
        })
    );
    return;
  }

  if (!cacheable(url)) return;
  event.respondWith(
    fetch(request)
      .then(function (response) {
        if (response.ok) {
          const copy = response.clone();
          caches.open(VERSION).then(function (cache) { cache.put(request, copy); });
        }
        return response;
      })
      .catch(function () { return caches.match(request); })
  );
});
