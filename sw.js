// Shows notifications when the site is closed
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

const windows = () => self.clients.matchAll({ type: 'window', includeUncontrolled: true });

self.addEventListener('push', e => e.waitUntil((async () => {
  let d = {};
  try { d = e.data.json(); } catch (_) {}
  // The open page plays its own sound, so no notification on top of it
  if ((await windows()).some(c => c.visibilityState === 'visible' && c.focused)) return;
  const o = { body: d.b || '', icon: 'icon.png', badge: 'badge.png', lang: 'he', dir: 'rtl',
    tag: (d.g || 'x') + '-' + Date.now(), data: { u: d.u || '', g: d.g || '' } };
  if (d.snd === false) o.silent = true;
  else if (d.vib !== false) o.vibrate = [90, 50, 90];
  await self.registration.showNotification(d.t || 'חסר אחד', o);
  const n = (await self.registration.getNotifications()).length;
  if (self.navigator.setAppBadge) await self.navigator.setAppBadge(n).catch(() => {});
})()));

self.addEventListener('notificationclick', e => {
  e.notification.close();
  const u = e.notification.data?.u || '';
  e.waitUntil((async () => {
    const w = (await windows())[0];
    if (w) { w.postMessage({ go: u }); return w.focus(); }
    return self.clients.openWindow('./' + u);
  })());
});
