// timeout.js (authlas): tells the server there is REAL USER ACTIVITY, for the
// inactivity timeout.
//
// Only user events on the page count: mouse, keyboard, wheel, scrolling and
// touches. Shiny's internal events ('shiny:inputchanged', 'shiny:recalculating')
// no longer count: in an app that refreshes itself (invalidateLater,
// reactivePoll, ...) every recalculation used to renew the session, so it never
// expired, and every recalculated output also sent a message to the server.
//
// At most one notice is sent every INTERVAL_MS (the first one as soon as there
// is activity). Expiry is still decided by the server (secure_server_*:
// timeout = minutes; it checks .tok$is_valid_timeout every 30 s), so the
// maximum error is INTERVAL_MS, negligible next to a timeout in minutes.
(function () {
  'use strict';
  var INTERVAL_MS = 15000;
  var EVENTS = ['mousedown', 'mousemove', 'keydown', 'wheel', 'scroll', 'touchstart'];
  var counter = 0, last = 0;

  function activity() {
    var now = Date.now();
    if (now - last < INTERVAL_MS) return;
    if (!window.Shiny || typeof window.Shiny.setInputValue !== 'function') return;  // Shiny not ready yet
    last = now;
    counter += 1;
    try {
      // The value changes on every notice so the server's observeEvent always fires.
      window.Shiny.setInputValue('.shinymanager_timeout', counter);
    } catch (e) { /* disconnected session: nothing to renew */ }
  }

  // capture: true to see the event even if a component stops its propagation;
  // passive: never blocks scrolling.
  EVENTS.forEach(function (ev) {
    document.addEventListener(ev, activity, { capture: true, passive: true });
  });
})();
