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

  // ---- Warning dialog (plain DOM, so it works whatever the app's UI is) ----
  function hide() {
    if (countdown) { clearInterval(countdown); countdown = null; }
    var el = document.getElementById(DIALOG_ID);
    if (el) el.parentNode.removeChild(el);
  }

  function show(msg) {
    hide();
    var deadline = Date.now() + (Number(msg.seconds) || 0) * 1000;
    var template = String(msg.text || '');

    var overlay = document.createElement('div');
    overlay.id = DIALOG_ID;
    overlay.style.cssText = 'position:fixed;inset:0;z-index:2147483000;display:flex;' +
      'align-items:center;justify-content:center;background:rgba(0,0,0,.45);' +
      'font-family:Roboto,Helvetica,Arial,sans-serif;';

    var box = document.createElement('div');
    box.setAttribute('role', 'alertdialog');
    box.setAttribute('aria-modal', 'true');
    box.setAttribute('aria-live', 'assertive');
    box.style.cssText = 'background:#fff;color:rgba(0,0,0,.87);border-radius:4px;' +
      'box-shadow:0 11px 15px -7px rgba(0,0,0,.2),0 24px 38px 3px rgba(0,0,0,.14);' +
      'padding:24px;max-width:420px;margin:16px;font-size:16px;line-height:1.5;';

    var text = document.createElement('p');
    text.style.cssText = 'margin:0 0 20px 0;';

    var actions = document.createElement('div');
    actions.style.cssText = 'text-align:right;';
    var button = document.createElement('button');
    button.type = 'button';
    button.textContent = String(msg.button || 'Continue');
    button.style.cssText = 'background:#1976d2;color:#fff;border:0;border-radius:4px;' +
      'padding:6px 16px;font-size:14px;font-weight:500;letter-spacing:.03em;' +
      'text-transform:uppercase;cursor:pointer;';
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
