const CACHE_NAME = 'valhalla-shell-v1';

self.addEventListener('install', event => {
  self.skipWaiting();
});

self.addEventListener('activate', event => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', event => {
  let data = {};

  try {
    data = event.data ? event.data.json() : {};
  } catch (e) {
    data = { body: event.data?.text() || '' };
  }

  const title = data.title || 'VALHALLA';

  const options = {
    body: data.body || 'Новое событие в VALHALLA',
    icon: '/icons/valhalla-icon.svg',
    badge: '/icons/valhalla-icon.svg',
    tag: data.tag || 'valhalla',
    data: { url: data.url || '/' },
    renotify: false
  };

  event.waitUntil(
    self.registration.showNotification(title, options)
  );
});

self.addEventListener('notificationclick', event => {
  event.notification.close();

  const target = new URL(
    event.notification.data?.url || '/',
    self.location.origin
  ).href;

  event.waitUntil((async () => {
    const list = await clients.matchAll({
      type: 'window',
      includeUncontrolled: true
    });

    for (const client of list) {
      if ('focus' in client) {
        await client.focus();
        if ('navigate' in client) await client.navigate(target);
        return;
      }
    }

    if (clients.openWindow) await clients.openWindow(target);
  })());
});
