/* Keyboard submit + value sync for the local (server) variant.

   muiMaterial TextField.shinyInput reports its value to Shiny debounced by
   250 ms, so a submit that follows the last keystroke (or a password-manager
   autofill) closely could reach the server with stale credentials. Before any
   login submit (Enter in a field, or a click on the button) the current DOM
   values of sm_email / sm_password are pushed explicitly, and only then is the
   submit triggered. Shiny sends input changes in order, so the server always
   sees the fresh values before the sm_login event.

   Works with any custom login_ui whose <input> elements carry the documented
   ids (TextField.shinyInput puts its inputId on the inner <input>). */
(function () {
  var FIELDS = ["sm_email", "sm_password"];

  function syncCredentials() {
    if (!window.Shiny || !Shiny.setInputValue) return;
    FIELDS.forEach(function (id) {
      var el = document.getElementById(id);
      if (el && "value" in el) Shiny.setInputValue(id, el.value);
    });
  }

  function isEnter(e) {
    return e.key === "Enter" && !e.isComposing && !e.shiftKey && !e.altKey &&
      !e.ctrlKey && !e.metaKey;
  }

  function clickById(id) {
    var btn = document.getElementById(id);
    if (btn && !btn.disabled) btn.click();
  }

  // Capture phase: runs before React's own handlers on the button, so the
  // synced values are queued ahead of the click event.
  document.addEventListener("click", function (e) {
    var t = e.target;
    if (t && t.closest && t.closest("#sm_login")) syncCredentials();
  }, true);

  document.addEventListener("keydown", function (e) {
    if (!isEnter(e) || !e.target) return;
    var id = e.target.id;
    if (FIELDS.indexOf(id) !== -1) {
      e.preventDefault();
      clickById("sm_login");        // the click listener above syncs first
    } else if (e.target.classList && e.target.classList.contains("sm-2fa-cell")) {
      // twofa.js keeps input$sm_2fa_code current on every keystroke.
      e.preventDefault();
      clickById("sm_2fa_submit");
    }
  }, true);
})();
