# authlas <img src="man/figures/logo.svg" align="right" height="139" alt="authlas logo" />

[![r-universe](https://sciordia.r-universe.dev/badges/authlas)](https://sciordia.r-universe.dev/authlas)

Authentication and access container for Shiny apps, with two deployment variants
that share one package. All authentication UI is built with
[muiMaterial](https://felixluginbuhl.com/muiMaterial/) (Material UI).

The name nods to Atlas, the Titan who upheld the sky: `authlas` upholds and
controls the authentication and access gate of your application.

1. **webR / external** — for apps running in the browser with webR/WebAssembly.
   Authentication is delegated to an external provider (Auth0/OIDC) or simply
   gated by a button. There is no credentials form, and the application HTML
   stays hidden inside the container until access is granted.
2. **local / server** — for apps hosted on a real server (code not exposed).
   Credential login against a [duckdb](https://duckdb.org/) user store, with
   passwords hashed using Argon2id and a Pushover two-factor step.

Heavy dependencies for the server variant (`DBI`, `duckdb`, `sodium`, `openssl`,
`pushoverr`) are declared in `Suggests` and loaded on demand, so the package
still installs in webR — the webR path never touches them.

The authentication screens are rendered with `muiMaterial::muiMaterialPage()` +
`CssBaseline()` (Bootstrap suppressed), following muiMaterial's guidance. Do not
mix `shiny::fluidPage()` with Material UI components on the same page; when your
protected app uses muiMaterial, build its UI from muiMaterial components too (see
the examples below) rather than `fluidPage()`.

## Install

Binaries of the latest release are published on
[r-universe](https://sciordia.r-universe.dev/authlas):

```r
install.packages("authlas",
                 repos = c("https://sciordia.r-universe.dev", "https://cloud.r-project.org"))
```

In webR (WebAssembly), for the external variant:

```r
install.packages("authlas",
                 repos = c("https://sciordia.r-universe.dev", "https://repo.r-wasm.org"))
```

To pin an exact version (e.g. in a Dockerfile), install a tag from GitHub:

```r
remotes::install_github("sciordia/authlas@v0.7.0")
```

The local / server variant also needs its `Suggests`:

```r
install.packages(c("DBI", "duckdb", "sodium", "openssl", "pushoverr"))
```

## Variant 1 — webR / external

Delegate to an external provider, or use `welcome_panel()` as a button-only gate
(no login). The button injects a configurable identity that
`check_credentials_external()` authorizes.

```r
library(shiny)
library(authlas)

ui <- secure_app_external(
  ui = tagList(
    muiMaterial::CssBaseline(),
    muiMaterial::Box(sx = list(p = 3),
      muiMaterial::Typography("Protected app", variant = "h4"),
      verbatimTextOutput("auth"))
  ),
  waiting_ui = welcome_panel(
    muiMaterial::Typography("Welcome to the application", variant = "h5"),
    logo = "https://www.r-project.org/logo/Rlogo.png",
    button_label = "Enter",
    button_id = "no_login"
  )
)

server <- function(input, output, session) {
  auth <- secure_server_external(
    check_credentials = check_credentials_external(),  # open gate
    external_input = "no_login",
    timeout = 0
  )
  output$auth <- renderPrint(reactiveValuesToList(auth))
}

shinyApp(ui, server)
```

For Auth0/OIDC, restrict by email/domain and push the identity from JavaScript:

```r
check_credentials_external(allowed_domains = "cnb.csic.es", require_verified_email = TRUE)
```

```js
Shiny.setInputValue("auth0_user", {
  email: user.email, name: user.name, sub: user.sub,
  email_verified: user.email_verified, auth_provider: "auth0"
}, { priority: "event" });
```

Full example: `system.file("examples", "welcome_webr.R", package = "authlas")`.

## Variant 2 — local / server (login + 2FA)

Email + password against duckdb, then a 6-digit Pushover code (valid 30s, with
attempt limiting). A per-device cookie can skip 2FA for a while. The user profile
is exposed to the session like the external variant's `user_info`.

Whether the 2FA step is required, and how long a remembered device skips it, are
decided **per user** and stored in the database:

- `twofa_enabled` (default `TRUE`) — set to `FALSE` to log a user straight into
  the app once the password matches, with no Pushover step.
- `device_ttl_hours` — per-user lifetime of the "remember this device" token;
  when unset (`NULL`), the server's `device_ttl_hours` (default 24) applies.

Set them at creation with `add_user(...)` or change them later for an existing
user with `set_user_settings(db, user, twofa_enabled = ..., device_ttl_hours = ...)`
(`user` = user_id or email; pass `device_ttl_hours = NA` to clear the override). Databases created by older
versions gain these columns automatically the first time they are opened.

```r
library(shiny)
library(authlas)

Sys.setenv(AUTHLAS_KEY = "<a-long-random-secret>")  # encrypts stored Pushover keys

# One-off provisioning
db <- "users.duckdb"
create_user_db(db)
add_user(db, email = "user@example.org", password = "S3cr3t!",
         pushover_user_key = "<user-pushover-key>", name = "User", role = "admin",
         profile = list(lab = "Genomics"),
         twofa_enabled = TRUE, device_ttl_hours = 24)   # per-user 2FA policy

ui <- secure_app_local(
  ui = tagList(
    muiMaterial::CssBaseline(),
    muiMaterial::Box(sx = list(p = 3),
      muiMaterial::Typography("Protected app", variant = "h4"),
      verbatimTextOutput("auth"))
  )
)

server <- function(input, output, session) {
  auth <- secure_server_local(
    check_credentials = check_credentials_local(db),
    db = db,
    pushover_app_token = Sys.getenv("PUSHOVER_APP")
  )
  output$auth <- renderPrint(reactiveValuesToList(auth))
}

shinyApp(ui, server)
```

- **Passwords** are hashed one-way with Argon2id (`sodium`).
- **Pushover user keys** are encrypted with authenticated encryption (libsodium
  secretbox, XSalsa20-Poly1305, via `sodium`) under the master key from the
  `AUTHLAS_KEY` environment variable (the legacy `SHINYMANAGER_KEY` is still
  honored as a fallback). Keys stored by authlas < 0.6 (AES-CBC) are still read,
  and are rewritten in the new format after the first successful 2FA send;
  `reencrypt_secrets(db)` rewrites all of them at once.
- Set `PUSHOVER_APP` to your Pushover application (API) token.

### Custom screens and messages

The login and 2FA screens can be replaced without copying any authlas internals:
pass your own UI (a tag, or a function; a `twofa_ui` function receives the code
window in seconds) to `secure_app_local(login_ui = , twofa_ui = )`. A custom
screen only has to carry the documented ids (`sm_email`, `sm_password`,
`sm_login`, `sm_login_error`; `sm_2fa_1`..`sm_2fa_6`, `sm_2fa_submit`,
`sm_twofa_error`; see `?local-screens`). The building blocks are exported:
`local_login_ui()` / `local_twofa_ui()` (the defaults, with editable texts),
`local_twofa_cells()`, `local_twofa_timer()` and `local_centered()`. Enter
submits both screens. The auth page only loads the Roboto font; if your screens
use Material Icons, load the icon font with
`page_args = list(useMaterialIconsFilled = TRUE)` (any option of
`muiMaterial::muiMaterialPage()` except `suppressBootstrap`).

The texts produced by the server (errors, Pushover body) are set with
`secure_server_local(messages = list(...))`; see `?local_messages` for the names.

```r
ui <- secure_app_local(
  ui = app_ui, language = "en",
  login_ui = local_login_ui(title = "Sign in", password_label = "Password",
                            login_label = "Sign in", cancel_label = NULL),
  twofa_ui = function(seconds) local_twofa_ui(seconds, title = "Two-step verification")
)
# in the server:
secure_server_local(check_credentials_local(db), db = db,
                    messages = list(invalid_credentials = "Wrong email or password."))
```

Full example (incl. a no-Pushover testing tip):
`system.file("examples", "local_auth.R", package = "authlas")`.

### Brute-force protection

- **Passwords:** after `max_login_failures` (default 5) failures for the same email
  or in the same session, logins are refused for `lockout_minutes` (default 15)
  without hashing anything. Unknown emails get the same answer, in about the same
  time, as wrong passwords.
- **2FA:** at most `max_resends` (default 3) resends per login, and `max_sends`
  (default 5) codes per user every `send_window_minutes` (default 15).

The counters live in the database (`login_attempts`, `twofa_sends`), so they hold
across reloads and sessions. Databases from older versions get the new tables
automatically, once per process.

### Managing users

Use the API instead of SQL on authlas' tables; `user` is a `user_id` or an email:

```r
get_user(db, "user@example.org")            # public data, never secrets
list_users(db, role = "admin")              # the same for every user (data frame)
set_password(db, "user@example.org", "N3w-secret",
             except = current_token())      # also closes the user's other sessions
set_role(db, "user@example.org", "admin")
set_name(db, "user@example.org", "Ana")     # NULL/NA/"" removes it
set_twofa(db, "user@example.org", "<pushover-key>")  # NULL disables 2FA
get_pushover_key(db, "user@example.org")    # decrypted key: a secret, server-side only
count_devices(db, "user@example.org"); forget_devices(db, "user@example.org")
delete_user(db, "user@example.org")         # user, devices, codes and sessions
```

`revoke_sessions(user_id, except = NULL)` closes all open sessions of a user at
once (e.g. "log out my other sessions").

To ask for the current password in an account page (before changing it or
disabling 2FA), use `check_password()`: it counts failures with the same lockout
as the login, so a stolen session cannot guess passwords from there.

```r
ok <- check_password(db, auth$user_id, input$current_password)
if (!is.null(attr(ok, "locked_minutes"))) {
  msg <- sprintf(local_messages()$login_locked, attr(ok, "locked_minutes"))
} else if (isTRUE(ok)) {
  set_password(db, auth$user_id, input$new_password, except = current_token())
}
```

### Remembered devices

The "remember this device" cookie is scoped to the app's path and marked `Secure`
over https; the database stores only its SHA-256. Give each app its own cookie
name with `secure_app_local(device_cookie = "myapp_device")` when several apps
share host and path.

## Inactivity timeout

`secure_server_*(timeout = 15)` closes a session after 15 minutes without user
activity on the page (mouse, keyboard, wheel, scroll, touch). Automatic refreshes
(`invalidateLater`, `reactivePoll`, outputs recalculating) do not count, so an idle
tab of a self-refreshing app does expire.

One minute before (`timeout_warning = 1`; `0` disables it) a dialog counts down
the seconds left with a button that keeps the session open; any activity on the
page does the same. Its texts are `timeout_warning` / `timeout_continue` in
`local_messages()` for the local variant, and follow `language` in the external
one.

The dialog is styled by `timeout.css` through CSS variables, and every authlas
selector has zero specificity (`:where()`), so any rule of the app wins without
`!important`:

```css
:root {
  --authlas-timeout-bg: #222;            /* box background (#fff) */
  --authlas-timeout-fg: #eee;            /* text (rgba(0,0,0,.87)) */
  --authlas-timeout-accent: #90caf9;     /* button (#1976d2) */
  --authlas-timeout-accent-fg: #000;     /* button text (#fff) */
}
/* also: --authlas-timeout-backdrop, -radius, -button-radius, -font, -shadow,
   -button-transform; or target the classes .authlas-timeout,
   .authlas-timeout__dialog, __text, __actions, __button */
```

Generic rules of the app apply too: with Bootstrap loaded, its `button` reset
makes the button text normal case and 16px.

## Logout

Both variants render a floating logout button (`fab_button()`) that removes the
local session token. To use your own control instead, pass
`logout_button = FALSE` to `secure_app_*()` and call `logout(session)` from the
server. In the external variant, supplying `logout_url` redirects
the browser to the provider's logout URL after clearing the token; alternatively
`logout_callback = "globalFnName"` calls a JavaScript function:

```js
window.globalFnName = function(message) {
  // Auth0 SDK logout flow here.
};
```

## Public API

```r
# External / webR variant
secure_app_external(); secure_server_external(); check_credentials_external()
welcome_panel()

# Local / server variant
secure_app_local(); secure_server_local(); check_credentials_local()
create_user_db(); add_user(); set_user_settings()
get_user(); list_users(); set_password(); set_role(); set_name(); set_twofa()
get_pushover_key(); check_password(); delete_user()
count_devices(); forget_devices()
local_login_ui(); local_twofa_ui(); local_twofa_cells(); local_twofa_timer()
local_centered(); local_messages()
hash_password(); verify_password(); encrypt_secret(); decrypt_secret(); reencrypt_secrets()

# Shared
logout(); revoke_sessions(); current_token()
fab_button(); use_language(); set_labels(); get_labels()
```

## License & provenance

GPL-3. `authlas` was originally derived from the
[shinymanager](https://github.com/datastorm-open/shinymanager) package (GPL-3)
and has since evolved into a standalone package with a different feature set.
