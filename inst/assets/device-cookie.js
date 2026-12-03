/* Device-remember cookie bridge for the local (server) variant.
   Exposes the device cookie to Shiny (input$shinymanager_device) on connect,
   and lets the server set/clear it via custom messages.

   The cookie name comes from secure_app_local(device_cookie = ) through the
   data-name attribute of #sm-device-cookie (default "shinymanager_device").
   It is scoped to the app's directory (location.pathname up to the last "/"),
   so apps served under different paths of the same host keep separate
   cookies, and it is marked Secure when the page is served over https. */
$(function () {
  function cookieName() {
    var el = document.getElementById("sm-device-cookie");
    var name = el && el.getAttribute("data-name");
    return name && /^[A-Za-z0-9_-]+$/.test(name) ? name : "shinymanager_device";
  }

  function cookiePath() {
    var p = window.location.pathname || "/";
    return p.substring(0, p.lastIndexOf("/") + 1) || "/";
  }

  function attributes(maxAge) {
    return ";path=" + cookiePath() + ";max-age=" + maxAge + ";SameSite=Lax" +
      (window.location.protocol === "https:" ? ";Secure" : "");
  }

  // With several cookies of the same name, browsers list the most specific
  // path first, so the first match is this app's own cookie.
  function getCookie(name) {
    var m = document.cookie.match("(^|;)\\s*" + name + "\\s*=\\s*([^;]+)");
    return m ? m.pop() : "";
  }

  $(document).on("shiny:connected", function () {
    Shiny.setInputValue("shinymanager_device", getCookie(cookieName()));
  });

  Shiny.addCustomMessageHandler("shinymanager_set_device_cookie", function (msg) {
    var maxAge = msg.max_age || 86400;
    document.cookie = cookieName() + "=" + msg.value + attributes(maxAge);
  });

  Shiny.addCustomMessageHandler("shinymanager_clear_device_cookie", function (msg) {
    document.cookie = cookieName() + "=" + attributes(0);
  });
});
