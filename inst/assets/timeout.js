// timeout.js (authlas): tells the server there is REAL USER ACTIVITY, for the
// inactivity timeout, and shows the "your session is about to end" warning.
//
// Only user events on the page count: mouse, keyboard, wheel, scrolling and
// touches. Shiny's internal events ('shiny:inputchanged', 'shiny:recalculating')
// no longer count: in an app that refreshes itself (invalidateLater,
// reactivePoll, ...) every recalculation used to renew the session, so it never
// expired, and every recalculated output also sent a message to the server.
//
// At most one notice is sent every INTERVAL_MS (the first one as soon as there
// is activity). Expiry is still decided by the server (secure_server_*:
// timeout = minutes), so the maximum error is INTERVAL_MS, negligible next to a
// timeout in minutes.
//
// Warning: `timeout_warning` minutes before the timeout the server sends
// 'authlas_timeout_warning' {seconds, text, button}; a dialog counts down and
// its button (or any activity) sends a notice at once, which renews the
// session; the server then sends 'authlas_timeout_hide'.
(function () {
  'use strict';
  var INTERVAL_MS = 15000;
  var EVENTS = ['mousedown', 'mousemove', 'keydown', 'wheel', 'scroll', 'touchstart'];
  var DIALOG_ID = 'authlas-timeout-warning';
  var counter = 0, last = 0, countdown = null;

  function notify() {
    if (!window.Shiny || typeof window.Shiny.setInputValue !== 'function') return false;  // Shiny not ready yet
    last = Date.now();
    counter += 1;
    try {
      // The value changes on every notice so the server's observeEvent always fires.
      window.Shiny.setInputValue('.shinymanager_timeout', counter);
    } catch (e) { /* disconnected session: nothing to renew */ }
    return true;
  }

  function activity() {
    // While the warning is shown, activity renews the session at once (at most
    // one notice per second until the server hides the dialog).
    var gap = document.getElementById(DIALOG_ID) ? 1000 : INTERVAL_MS;
    if (Date.now() - last < gap) return;
    notify();
  }

  // capture: true to see the event even if a component stops its propagation;
  // passive: never blocks scrolling.
  EVENTS.forEach(function (ev) {
    document.addEventListener(ev, activity, { capture: true, passive: true });
  });

  // ---- Warning dialog --------------------------------------------------------
  // Plain DOM, so it works whatever the app's UI is. No inline styles: the look
  // comes from timeout.css (classes below, CSS variables --authlas-timeout-*,
  // all selectors inside :where() so any rule of the app wins). The layer keeps
  // the id DIALOG_ID, which tells activity() that the dialog is open.
  //   .authlas-timeout            layer that dims the page
  //   .authlas-timeout__dialog    box (role="alertdialog")
  //   .authlas-timeout__text      message, with the countdown
  //   .authlas-timeout__actions   button row
  //   .authlas-timeout__button    "Continue" button
  var TEXT_ID = 'authlas-timeout-text';

  function hide() {
    if (countdown) { clearInterval(countdown); countdown = null; }
    var el = document.getElementById(DIALOG_ID);
    if (el) el.parentNode.removeChild(el);
  }

  function element(tag, cls) {
    var el = document.createElement(tag);
    el.className = cls;
    return el;
  }

  function show(msg) {
    hide();
    var deadline = Date.now() + (Number(msg.seconds) || 0) * 1000;
    var template = String(msg.text || '');

    var overlay = element('div', 'authlas-timeout');
    overlay.id = DIALOG_ID;

    var box = element('div', 'authlas-timeout__dialog');
    box.setAttribute('role', 'alertdialog');
    box.setAttribute('aria-modal', 'true');
    box.setAttribute('aria-live', 'assertive');
    box.setAttribute('aria-labelledby', TEXT_ID);
    box.setAttribute('aria-describedby', TEXT_ID);

    var text = element('p', 'authlas-timeout__text');
    text.id = TEXT_ID;

    var actions = element('div', 'authlas-timeout__actions');
    var button = element('button', 'authlas-timeout__button');
    button.type = 'button';
    button.textContent = String(msg.button || 'Continue');
    button.addEventListener('click', function () { notify(); hide(); });

    actions.appendChild(button);
    box.appendChild(text);
    box.appendChild(actions);
    overlay.appendChild(box);
    document.body.appendChild(overlay);

    function tick() {
      var s = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
      text.textContent = template.replace('%s', s);
    }
    tick();
    countdown = setInterval(tick, 1000);
    try { button.focus(); } catch (e) {}
  }

  function register() {
    if (!window.Shiny || typeof window.Shiny.addCustomMessageHandler !== 'function') return;
    window.Shiny.addCustomMessageHandler('authlas_timeout_warning', show);
    window.Shiny.addCustomMessageHandler('authlas_timeout_hide', function (msg) { hide(); });
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', register);
  } else {
    register();
  }
})();
