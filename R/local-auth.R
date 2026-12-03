#' Local (server) authentication helpers
#'
#' Use these helpers when the application runs on a server (not webR) and you
#' want credential-based login with a duckdb user store and Pushover two-factor
#' authentication. The application code is not exposed to the browser, so a real
#' login form is shown. Passwords are hashed with Argon2id and the per-user
#' Pushover key is stored encrypted. All heavy dependencies are Suggests.
#'
#' @param db Path to the duckdb file, or an open DBIConnection.
#' @param allowed_roles Optional character vector of roles allowed to log in. If
#'   \code{NULL}, any user in the database may log in.
#'
#' @return \code{check_credentials_local()} returns a validation function that
#'   takes \code{user} (email) and \code{password} and returns a list with
#'   \code{result}, \code{expired}, \code{authorized}, \code{user_info}, and the
#'   per-user policy fields \code{twofa_enabled} (logical) and
#'   \code{device_ttl_hours} (numeric or \code{NA}). The policy fields are kept
#'   out of \code{user_info} (which is exposed to the app and stored in the
#'   session token).
#'
#' @seealso A runnable example app:
#'   \code{system.file("examples", "local_auth.R", package = "authlas")}.
#'
#' @name local-authentication
#' @export
check_credentials_local <- function(db, allowed_roles = NULL) {
  force(db)
  function(user, password = NULL) {
    email <- normalize_email(user)
    password <- if (is.null(password) || !length(password) || is.na(password[1])) "" else as.character(password[1])
    row <- if (nzchar(email)) with_con(db, function(con) db_get_user(con, email)) else NULL

    fail <- list(result = FALSE, expired = FALSE, authorized = FALSE, user_info = NULL)
    if (is.null(row)) {
      # Same work (and so about the same time) as for an existing user, so the
      # response time does not reveal which emails have an account.
      verify_password(password, dummy_password_hash())
      return(fail)
    }
    if (!verify_password(password, row$password_hash)) return(fail)
    if (!is.null(allowed_roles) && !isTRUE(tolower(row$role) %in% tolower(allowed_roles))) {
      return(fail)
    }

    # Build the public user_info: never expose password hash or Pushover key.
    info <- list(
      user_id = row$user_id,
      user = row$email,
      email = row$email,
      name = if (is.na(row$name)) row$email else row$name,
      role = row$role,
      auth_provider = "local"
    )
    if (!is.na(row$profile)) {
      extra <- tryCatch(jsonlite::fromJSON(row$profile), error = function(e) NULL)
      if (length(extra)) info <- utils::modifyList(info, as.list(extra))
    }

    # Per-user auth policy is returned at top level (not inside user_info, which
    # is public/stored in the token). Missing/NA falls back to secure defaults.
    twofa_enabled <- if (is.null(row$twofa_enabled) || is.na(row$twofa_enabled)) TRUE else isTRUE(row$twofa_enabled)
    device_ttl_hours <- if (is.null(row$device_ttl_hours) || is.na(row$device_ttl_hours)) NA_real_ else as.numeric(row$device_ttl_hours)

    list(result = TRUE, expired = FALSE, authorized = TRUE, user_info = info,
         twofa_enabled = twofa_enabled, device_ttl_hours = device_ttl_hours)
  }
}

# Argon2id hash of a random password, computed once per process; unknown emails
# are verified against it so they cost the same as a wrong password.
dummy_password_hash <- function() {
  if (is.null(.authlas_state$dummy_hash)) {
    .authlas_state$dummy_hash <- hash_password(random_token(16))
  }
  .authlas_state$dummy_hash
}

# --- screens (muiMaterial) -------------------------------------------------
#
# Both screens are rendered statically into the auth page and toggled with
# conditionalPanel(output.sm_stage). muiMaterial components (pure React) are kept
# as siblings of plain elements (2FA cells, error text); the error messages are
# ordinary Shiny textOutputs, never embedded inside a React subtree. Rendering
# muiMaterial statically (as opposed to via renderUI) is what lets shiny.react
# initialize its runtime correctly.

#' Screens of the local (server) authentication page
#'
#' Building blocks of the login and two-factor screens shown by
#' \code{\link{secure_app_local}()}. \code{local_login_ui()} and
#' \code{local_twofa_ui()} are the default screens (their texts can be changed
#' through the arguments); pass them, or your own UI, to the \code{login_ui} /
#' \code{twofa_ui} arguments of \code{secure_app_local()}.
#'
#' @section Building your own screens:
#' A custom screen can use any layout or components (muiMaterial is
#' recommended, since the auth page is a \code{muiMaterialPage()}), as long as
#' it carries the input/output ids that \code{\link{secure_server_local}()}
#' listens to:
#'
#' \strong{Login screen} (\code{login_ui})
#' \describe{
#'   \item{\code{sm_email}}{Text input with the email (e.g.
#'     \code{muiMaterial::TextField.shinyInput("sm_email", ...)}). Required.}
#'   \item{\code{sm_password}}{Password input. Required.}
#'   \item{\code{sm_login}}{Button that submits the credentials. Required.}
#'   \item{\code{sm_login_error}}{\code{textOutput()} for the login errors.
#'     Required.}
#'   \item{\code{sm_cancel}}{Button that clears both fields. Optional.}
#' }
#'
#' \strong{2FA screen} (\code{twofa_ui})
#' \describe{
#'   \item{\code{sm_2fa_1} ... \code{sm_2fa_6}}{The six code cells (class
#'     \code{sm-2fa-cell}); use \code{local_twofa_cells()}. They are assembled
#'     into \code{input$sm_2fa_code} by the bundled JavaScript. Required.}
#'   \item{\code{sm_2fa_submit}}{Button that validates the code. Required.}
#'   \item{\code{sm_twofa_error}}{\code{textOutput()} for the 2FA errors.
#'     Required.}
#'   \item{\code{sm_2fa_resend}}{Button that sends a new code. Optional.}
#'   \item{\code{sm_2fa_cancel}}{Button that returns to the login screen.
#'     Optional.}
#'   \item{\code{sm-2fa-timer}}{Countdown element; use
#'     \code{local_twofa_timer()}. Optional.}
#' }
#'
#' Pressing Enter in \code{sm_email} / \code{sm_password} submits the login, and
#' pressing Enter in a code cell submits the 2FA code. The current field values
#' are sent to the server before the submit event (muiMaterial text fields
#' otherwise report their value with a 250 ms delay), so this works with any
#' input whose DOM element carries the documented id.
#'
#' @param title,instructions Screen heading and (2FA) explanatory text.
#' @param email_label,password_label Labels of the credential fields.
#' @param login_label,cancel_label,submit_label,resend_label Button labels.
#' @param expires_label Text of the countdown; \code{\%s} is replaced by the
#'   live number of seconds.
#' @param seconds Seconds shown by the countdown (match the server's
#'   \code{twofa_window}).
#' @param ... Elements placed in the centered card.
#'
#' @return A UI tag (list).
#'
#' @examples
#' # Default screens with English texts
#' login <- local_login_ui(title = "Sign in", password_label = "Password",
#'                         login_label = "Sign in", cancel_label = "Clear")
#'
#' # A fully custom 2FA screen
#' twofa <- function(seconds) {
#'   local_centered(
#'     muiMaterial::Typography("Enter your code", variant = "h5"),
#'     local_twofa_cells(),
#'     local_twofa_timer(seconds, label = "Expires in %s s"),
#'     shiny::textOutput("sm_twofa_error"),
#'     muiMaterial::Button.shinyInput("sm_2fa_submit", "Verify", variant = "contained")
#'   )
#' }
#'
#' @name local-screens
NULL

#' @rdname local-screens
#' @export
local_centered <- function(...) {
  tags$div(
    style = paste0(
      "display:flex;flex-direction:column;align-items:center;",
      "justify-content:center;min-height:100vh;padding:16px;"
    ),
    tags$div(
      class = "sm-local-card",
      style = "width:100%;max-width:420px;text-align:center;",
      ...
    )
  )
}

#' @rdname local-screens
#' @export
local_login_ui <- function(title = "Acceso",
                           email_label = "Email",
                           password_label = "Contrase\u00f1a",
                           login_label = "Acceder",
                           cancel_label = "Cancelar") {
  local_centered(
    muiMaterial::Typography(title, variant = "h5", gutterBottom = TRUE),
    muiMaterial::TextField.shinyInput(
      "sm_email", label = email_label, type = "email",
      fullWidth = TRUE, margin = "normal"
    ),
    muiMaterial::TextField.shinyInput(
      "sm_password", label = password_label, type = "password",
      fullWidth = TRUE, margin = "normal"
    ),
    tags$div(
      style = "display:flex;gap:8px;justify-content:center;margin-top:16px;",
      muiMaterial::Button.shinyInput("sm_login", login_label, variant = "contained"),
      if (!is.null(cancel_label)) {
        muiMaterial::Button.shinyInput("sm_cancel", cancel_label, variant = "outlined")
      }
    ),
    tags$div(class = "sm-local-error", textOutput("sm_login_error", inline = TRUE))
  )
}

#' @rdname local-screens
#' @export
local_twofa_cells <- function() {
  # Plain inputs styled via styles-local.css; twofa.js assembles their values
  # into input$sm_2fa_code.
  tags$div(
    class = "sm-2fa-cells",
    lapply(1:6, function(i) {
      tags$input(
        id = paste0("sm_2fa_", i), class = "sm-2fa-cell",
        type = "text", inputmode = "numeric", maxlength = "1", autocomplete = "off"
      )
    })
  )
}

#' @rdname local-screens
#' @param label Countdown text for \code{local_twofa_timer()}; \code{\%s} is
#'   replaced by the live number of seconds.
#' @export
local_twofa_timer <- function(seconds = 30, label = "Caduca en %s s") {
  parts <- strsplit(label, "%s", fixed = TRUE)[[1]]
  if (!grepl("%s", label, fixed = TRUE)) parts <- c(paste0(label, " "), "")
  if (length(parts) < 2) parts <- c(parts, "")
  tags$div(
    class = "sm-2fa-timer",
    style = "margin:4px 0;font-size:12px;color:#666;",
    parts[1],
    tags$span(id = "sm-2fa-timer", `data-window` = seconds, seconds),
    paste(parts[-1], collapse = "%s")
  )
}

#' @rdname local-screens
#' @export
local_twofa_ui <- function(seconds = 30,
                           title = "Verificaci\u00f3n en dos pasos",
                           instructions = paste0(
                             "Introduce el c\u00f3digo de 6 d\u00edgitos que ",
                             "has recibido en tu dispositivo."
                           ),
                           expires_label = "Caduca en %s s",
                           submit_label = "Validar",
                           resend_label = "Reenviar",
                           cancel_label = "Cancelar") {
  local_centered(
    muiMaterial::Typography(title, variant = "h5", gutterBottom = TRUE),
    if (!is.null(instructions)) muiMaterial::Typography(instructions, variant = "body2"),
    local_twofa_cells(),
    if (!is.null(expires_label)) local_twofa_timer(seconds, expires_label),
    tags$div(class = "sm-local-error", textOutput("sm_twofa_error", inline = TRUE)),
    tags$div(
      style = "display:flex;gap:8px;justify-content:center;margin-top:16px;",
      muiMaterial::Button.shinyInput("sm_2fa_submit", submit_label, variant = "contained"),
      if (!is.null(resend_label)) {
        muiMaterial::Button.shinyInput("sm_2fa_resend", resend_label, variant = "text")
      },
      if (!is.null(cancel_label)) {
        muiMaterial::Button.shinyInput("sm_2fa_cancel", cancel_label, variant = "outlined")
      }
    )
  )
}

# Resolve a screen argument: NULL -> default, function -> called (passing
# `seconds` when it takes an argument), anything else -> used as is.
resolve_screen <- function(x, default, seconds = NULL) {
  if (is.null(x)) x <- default
  if (is.function(x)) {
    if (!is.null(seconds) && length(formals(x)) > 0) x(seconds) else x()
  } else {
    x
  }
}

# Ids a screen must carry for secure_server_local() to work.
login_required_ids <- c("sm_email", "sm_password", "sm_login", "sm_login_error")
twofa_required_ids <- c(paste0("sm_2fa_", 1:6), "sm_2fa_submit", "sm_twofa_error")

# Warn (once, when the app UI is built) if a custom screen misses required ids.
# muiMaterial components serialize their inputId into the rendered HTML, so a
# plain text search over the rendered tags finds them as well.
check_screen_ids <- function(screen, ids, arg) {
  html <- tryCatch(as.character(htmltools::renderTags(screen)$html),
                   error = function(e) NULL)
  if (is.null(html)) return(invisible(TRUE))
  missing <- ids[!vapply(ids, function(id) {
    grepl(paste0("[\"'\\\\]", id, "[\"'\\\\]"), html)
  }, logical(1))]
  if (length(missing)) {
    warning(sprintf("`%s` is missing the required id(s): %s. See ?local-screens.",
                    arg, paste(missing, collapse = ", ")), call. = FALSE)
  }
  invisible(length(missing) == 0)
}

# --- configurable messages -------------------------------------------------

#' Messages of the local (server) authentication flow
#'
#' Returns the texts that \code{\link{secure_server_local}()} shows on the
#' login/2FA screens and sends through Pushover. Defaults are in Spanish; pass
#' any subset to override it, either here or directly as
#' \code{secure_server_local(messages = list(...))}.
#'
#' @param ... Named messages to override. Valid names:
#'   \describe{
#'     \item{\code{invalid_credentials}}{Wrong email/password or unauthorized
#'       user.}
#'     \item{\code{login_locked}}{Too many failed logins for this email or
#'       session; \code{\%d} is replaced by the minutes left.}
#'     \item{\code{send_failed}}{The 2FA code could not be delivered.}
#'     \item{\code{resend_failed}}{The 2FA code could not be re-delivered.}
#'     \item{\code{code_invalid}}{No pending/already used code (back to login).}
#'     \item{\code{too_many_attempts}}{Attempt limit reached (back to login).}
#'     \item{\code{code_expired}}{The code is older than \code{twofa_window}.}
#'     \item{\code{wrong_code_one}}{Wrong code, one attempt left.}
#'     \item{\code{wrong_code_many}}{Wrong code, several attempts left;
#'       \code{\%d} is replaced by the number.}
#'     \item{\code{pushover_message}}{Body of the Pushover notification;
#'       \code{\%s} is replaced by the code (must be present).}
#'     \item{\code{timeout_warning}}{Dialog shown \code{timeout_warning}
#'       minutes before the inactivity timeout; \code{\%s} is replaced by the
#'       seconds left (counting down).}
#'     \item{\code{timeout_continue}}{Button of that dialog that keeps the
#'       session open.}
#'   }
#'
#' @return A named list with every message.
#'
#' @examples
#' local_messages(invalid_credentials = "Wrong email or password.",
#'                wrong_code_many = "Wrong code. %d attempts left.")
#'
#' @export
local_messages <- function(...) {
  defaults <- list(
    invalid_credentials = "Credenciales no v\u00e1lidas.",
    login_locked = "Demasiados intentos de acceso. Espera %d minutos y vuelve a intentarlo.",
    send_failed = "No se pudo enviar el c\u00f3digo de verificaci\u00f3n.",
    resend_failed = "No se pudo reenviar el c\u00f3digo.",
    code_invalid = "El c\u00f3digo ya no es v\u00e1lido. Vuelve a iniciar sesi\u00f3n.",
    too_many_attempts = "Demasiados intentos. Vuelve a iniciar sesi\u00f3n.",
    code_expired = "El c\u00f3digo ha caducado. Pulsa Reenviar.",
    wrong_code_one = "C\u00f3digo incorrecto. Te queda 1 intento.",
    wrong_code_many = "C\u00f3digo incorrecto. Te quedan %d intentos.",
    pushover_message = "Tu c\u00f3digo de acceso es: %s",
    timeout_warning = "Tu sesi\u00f3n se cerrar\u00e1 por inactividad en %s segundos.",
    timeout_continue = "Seguir"
  )
  over <- list(...)
  # Allow local_messages(list(...)) as well as local_messages(a = , b = ).
  if (length(over) == 1 && is.null(names(over)) && is.list(over[[1]])) over <- over[[1]]
  if (!length(over)) return(defaults)
  if (is.null(names(over)) || !all(nzchar(names(over)))) {
    stop("All messages must be named.", call. = FALSE)
  }
  unknown <- setdiff(names(over), names(defaults))
  if (length(unknown)) {
    stop("Unknown message(s): ", paste(unknown, collapse = ", "),
         ". Valid names: ", paste(names(defaults), collapse = ", "), call. = FALSE)
  }
  ok <- vapply(over, function(x) is.character(x) && length(x) == 1 && !is.na(x), logical(1))
  if (!all(ok)) {
    stop("Messages must be single strings: ", paste(names(over)[!ok], collapse = ", "),
         call. = FALSE)
  }
  if (!is.null(over$pushover_message) && !grepl("%s", over$pushover_message, fixed = TRUE)) {
    stop("`pushover_message` must contain %s (replaced by the code).", call. = FALSE)
  }
  utils::modifyList(defaults, over)
}

# Fill a placeholder without sprintf() warnings when it is absent.
fill_msg <- function(msg, placeholder, value) {
  sub(placeholder, value, msg, fixed = TRUE)
}

# Send the 2FA code through Pushover. Returns TRUE on success.
send_2fa <- function(db, user_id, code, pushover_app_token,
                     title = "C\u00f3digo de acceso",
                     message = "Tu c\u00f3digo de acceso es: %s") {
  require_pkg("pushoverr")
  row <- with_con(db, function(con) db_get_user_by_id(con, user_id))
  if (is.null(row)) {
    warning("authlas: 2FA code not sent: unknown user.", call. = FALSE)
    return(FALSE)
  }
  if (is.na(row$pushover_user_key_enc)) {
    warning(sprintf("authlas: 2FA code not sent to %s: the user has no Pushover key.", row$email),
            call. = FALSE)
    return(FALSE)
  }
  user_key <- tryCatch(decrypt_secret(row$pushover_user_key_enc), error = function(e) {
    warning(sprintf("authlas: 2FA code not sent to %s: %s", row$email, conditionMessage(e)),
            call. = FALSE)
    NULL
  })
  if (is.null(user_key)) return(FALSE)
  tryCatch({
    pushoverr::pushover(
      message = fill_msg(message, "%s", code),
      title = title, user = user_key, app = pushover_app_token
    )
    # A key in the pre-0.6 format just proved correct: store it in the current one.
    if (is_legacy_secret(row$pushover_user_key_enc)) {
      try(with_con(db, function(con) {
        DBI::dbExecute(con, "UPDATE users SET pushover_user_key_enc = ? WHERE user_id = ?",
                       params = list(encrypt_secret(user_key), user_id))
      }), silent = TRUE)
    }
    TRUE
  }, error = function(e) {
    warning(sprintf("authlas: Pushover could not deliver the 2FA code to %s: %s",
                    row$email, redact(conditionMessage(e), c(pushover_app_token, user_key, code))),
            call. = FALSE)
    FALSE
  })
}

# Replace every occurrence of the given secrets in `text` (for logs).
redact <- function(text, secrets) {
  for (s in secrets) {
    if (is.character(s) && length(s) == 1 && !is.na(s) && nchar(s) >= 4) {
      text <- gsub(s, "<redacted>", text, fixed = TRUE)
    }
  }
  text
}

#' @rdname local-authentication
#'
#' @param ui UI of the application (shown once authenticated).
#' @param theme Deprecated and ignored. The authentication page is now built
#'   with \code{muiMaterial::muiMaterialPage()} (Material UI), which suppresses
#'   Bootstrap; this argument no longer applies.
#' @param language Language used for shinymanager metadata.
#' @param timeout For \code{secure_app_local}, logical; whether to include the
#'   inactivity-timeout script. For \code{secure_server_local}, inactivity
#'   timeout in minutes (0 disables).
#'   Only real user activity on the page (mouse, keyboard, wheel, scrolling,
#'   touches) renews the session; automatic refreshes (\code{invalidateLater},
#'   \code{reactivePoll}, outputs recalculating) do not, so an idle session
#'   expires even if the app keeps updating itself. Activity is reported at most
#'   once every 15 s; the server checks for expiry every 30 s.
#' @param head_auth Tags to add to the authentication page head.
#' @param twofa_window Seconds shown by the cosmetic 2FA countdown (match the
#'   server's \code{twofa_window}).
#' @param login_ui,twofa_ui Custom login and 2FA screens. \code{NULL} (default)
#'   uses \code{\link{local_login_ui}()} / \code{\link{local_twofa_ui}()}. Either
#'   a UI tag, or a function returning one; a \code{twofa_ui} function that
#'   takes an argument receives \code{twofa_window} (seconds). Custom screens
#'   must carry the ids listed in \link{local-screens}; a warning names any
#'   required id that is missing.
#'
#' @param logout_button Whether to show the floating logout button in the
#'   authenticated app. Set it to \code{FALSE} to provide your own control and
#'   call \code{\link{logout}(session)} from the server.
#' @param device_cookie Name of the "remember this device" cookie. The cookie
#'   is already scoped to the app's path; give each app its own name when
#'   several authlas apps share the same host and path (e.g. on different
#'   ports, which cookies do not distinguish).
#' @param page_args Named list of options passed to
#'   \code{muiMaterial::muiMaterialPage()} for the authentication page, e.g.
#'   \code{list(useMaterialIconsFilled = TRUE)} to load the Material Icons font
#'   (needed by \code{muiMaterial::Icon()} ligatures in custom screens).
#'   \code{useFontRoboto} defaults to \code{TRUE}; \code{suppressBootstrap}
#'   cannot be changed.
#'
#' @return \code{secure_app_local()} returns a UI function.
#'
#' @export
secure_app_local <- function(ui,
                             theme = NULL,
                             language = "en",
                             timeout = TRUE,
                             twofa_window = 30,
                             head_auth = NULL,
                             login_ui = NULL,
                             twofa_ui = NULL,
                             page_args = NULL,
                             logout_button = TRUE,
                             device_cookie = "shinymanager_device") {
  if (!is.character(device_cookie) || length(device_cookie) != 1 ||
      !grepl("^[A-Za-z0-9_-]+$", device_cookie)) {
    stop("`device_cookie` must be a cookie name made of letters, digits, '_' or '-'.", call. = FALSE)
  }
  page_args <- check_page_args(page_args)
  lan <- use_language(language)
  ui <- force(ui)
  head_auth <- force(head_auth)
  default_twofa <- function(seconds) local_twofa_ui(seconds)
  if (!is.null(login_ui)) {
    check_screen_ids(resolve_screen(login_ui, local_login_ui), login_required_ids, "login_ui")
  }
  if (!is.null(twofa_ui)) {
    check_screen_ids(resolve_screen(twofa_ui, default_twofa, twofa_window),
                     twofa_required_ids, "twofa_ui")
  }

  function(request) {
    query <- parseQueryString(request$QUERY_STRING)
    token <- gsub('\"', "", query$token)

    if (.tok$is_valid(token)) {
      menu <- if (isTRUE(logout_button)) fab_button(list(
        inputId = ".shinymanager_logout",
        label = lan$get("Logout"),
        icon = icon("right-from-bracket")
      ))
      save_logs(token)
      if (is.function(ui)) ui <- ui(request)
      tagList(
        ui, menu, shinymanager_where("application"),
        shinymanager_language(lan$get_language()),
        singleton(tags$head(tags$script(HTML(external_logout_handler_js())))),
        if (isTRUE(timeout)) sm_timeout_dependency()
      )
    } else {
      auth_page(
        page_args = page_args,
        muiMaterial::CssBaseline(),
        sm_auth_dependency(
          stylesheet = c("styles-auth.css", "styles-local.css"),
          script = c("device-cookie.js", "twofa.js", "login-submit.js"),
          head_auth = head_auth
        ),
        tags$div(
          class = "panel-auth",
          tags$div(style = "display:none;", textOutput("sm_stage")),
          conditionalPanel(condition = "output.sm_stage != 'twofa'",
                           resolve_screen(login_ui, local_login_ui)),
          conditionalPanel(condition = "output.sm_stage == 'twofa'",
                           resolve_screen(twofa_ui, default_twofa, twofa_window))
        ),
        tags$div(id = "sm-device-cookie", `data-name` = device_cookie, style = "display:none;"),
        shinymanager_where("authentication"),
        shinymanager_language(lan$get_language())
      )
    }
  }
}

#' @rdname local-authentication
#'
#' @param pushover_app_token Pushover application (API) token used to deliver
#'   the 2FA code. Per-user keys are stored encrypted in the database.
#' @param pushover_title Title of the Pushover notification. If \code{NULL}, a
#'   default title is used.
#' @param twofa_window Seconds the 2FA code stays valid.
#' @param max_attempts Maximum wrong 2FA attempts before returning to login.
#' @param remember_device If \code{TRUE}, a valid device cookie skips 2FA.
#' @param device_ttl_hours Default lifetime of the device cookie/token, in hours,
#'   used for users that have no per-user \code{device_ttl_hours} of their own
#'   (see \code{\link{add_user}}/\code{\link{set_user_settings}}). Whether 2FA is
#'   required at all is also decided per user (\code{twofa_enabled}); users with
#'   2FA disabled log in straight after a valid password.
#' @param max_login_failures,lockout_minutes Password throttling: after
#'   \code{max_login_failures} failed logins for the same email (counted in
#'   the database, so it survives reloads and new sessions) or in the same
#'   session, further attempts are refused for \code{lockout_minutes} without
#'   checking the password, and \code{login_locked} is shown. Unknown emails
#'   are counted and answered exactly like wrong passwords. Use
#'   \code{max_login_failures = Inf} to disable.
#' @param max_resends Maximum "Resend" clicks per login attempt; one more sends
#'   the user back to the login screen with \code{too_many_attempts}.
#' @param max_sends,send_window_minutes At most \code{max_sends} 2FA codes are
#'   delivered to the same user within \code{send_window_minutes} (counted in
#'   the database, across sessions). Beyond that the user goes back to the login
#'   screen with \code{login_locked} until the window frees up.
#' @param timeout_warning Minutes before the inactivity timeout at which a
#'   dialog warns that the session is about to end, with a button
#'   (\code{timeout_continue}) that keeps it open; any real activity on the page
#'   does the same. At most half of \code{timeout}. 0 disables the warning. Texts: \code{timeout_warning} and
#'   \code{timeout_continue} in \code{\link{local_messages}()}.
#' @param messages Texts shown to the user and sent through Pushover: a named
#'   list overriding any subset of \code{\link{local_messages}()} (e.g.
#'   \code{list(invalid_credentials = "Wrong email or password.")}). Unknown
#'   names are an error.
#' @param check_credentials Function returned by \code{check_credentials_local}.
#' @param session Shiny session.
#'
#' @return \code{secure_server_local()} returns reactive values with user
#'   information.
#'
#' @export
secure_server_local <- function(check_credentials,
                                db,
                                pushover_app_token = Sys.getenv("PUSHOVER_APP"),
                                pushover_title = NULL,
                                twofa_window = 30,
                                max_attempts = 3,
                                remember_device = TRUE,
                                device_ttl_hours = 24,
                                timeout = 15,
                                max_login_failures = 5,
                                lockout_minutes = 15,
                                max_resends = 3,
                                max_sends = 5,
                                send_window_minutes = 15,
                                timeout_warning = 1,
                                messages = NULL,
                                session = shiny::getDefaultReactiveDomain()) {
  if (is.null(pushover_title)) pushover_title <- "C\u00f3digo de acceso"
  msg <- local_messages(as.list(messages))
  input <- session$input
  output <- session$output

  session$setBookmarkExclude(c(session$getBookmarkExclude(),
                               "shinymanager_language", ".shinymanager_timeout",
                               ".shinymanager_logout", "shinymanager_where",
                               "sm_email", "sm_password", "sm_login", "sm_cancel",
                               "sm_2fa_code", "sm_2fa_submit", "sm_2fa_resend",
                               "sm_2fa_cancel", "shinymanager_device"))

  token_start <- isolate(getToken(session = session))
  isolate(resetQueryString(session = session))

  # Language: the one in the URL wins (set after login), otherwise the one the
  # UI announces through the hidden shinymanager_language input (the
  # `language` argument of secure_app_local()).
  lan <- reactiveVal(use_language())
  observe({
    lang <- getLanguage(session = session) %||% input$shinymanager_language
    if (!is.null(lang) && nzchar(lang) && !identical(lang, isolate(lan())$get_language())) {
      new_lan <- tryCatch(use_language(lang), error = function(e) NULL)
      if (!is.null(new_lan)) lan(new_lan)
    }
  })

  user_info_rv <- reactiveValues(result = FALSE, user = NULL, user_info = NULL)
  rv <- reactiveValues(stage = "login", error = NULL, pending = NULL, pending_ttl = NULL,
                       resends = 0L)

  # Populate user info once a valid session token is present (after reload).
  observe({
    token <- getToken(session = session)
    if (is.null(token)) token <- token_start
    if (!is.null(token) && .tok$is_valid_server(token)) {
      set_external_user_info(user_info_rv, .tok$get(token))
    }
  })

  # Drive the static auth screens: stage toggles the conditionalPanels, and the
  # error text feeds the visible screen's textOutput.
  output$sm_stage <- renderText(rv$stage)
  outputOptions(output, "sm_stage", suspendWhenHidden = FALSE)
  output$sm_login_error <- renderText(rv$error %||% "")
  output$sm_twofa_error <- renderText(rv$error %||% "")
  # Keep the error outputs live while hidden, so a custom screen that hides
  # them (e.g. display:none, mirroring the text elsewhere) still receives them.
  outputOptions(output, "sm_login_error", suspendWhenHidden = FALSE)
  outputOptions(output, "sm_twofa_error", suspendWhenHidden = FALSE)

  finish_login <- function(user_info) {
    token <- .tok$generate(user_info$user)
    .tok$add(token, as.list(user_info))
    set_external_user_info(user_info_rv, user_info)
    addAuthToQuery(session, token, lan()$get_language())
    session$reload()
  }

  # Issue and deliver a new code. Returns "ok", "failed", or "limit" (the user
  # already got max_sends codes within send_window_minutes; attr "until" = when
  # the oldest of them leaves the window).
  send_window_sec <- send_window_minutes * 60
  start_2fa <- function(user_id) {
    recent <- with_con(db, function(con) db_recent_sends(con, user_id, send_window_sec))
    if (length(recent) >= max_sends) {
      return(structure("limit", until = recent[length(recent) - max_sends + 1] + send_window_sec))
    }
    code <- generate_2fa_code()
    with_con(db, function(con) db_set_twofa(con, user_id, hash_password(code)))
    ok <- isTRUE(send_2fa(db, user_id, code, pushover_app_token, pushover_title,
                          msg$pushover_message))
    if (ok) with_con(db, function(con) db_record_send(con, user_id))
    if (ok) "ok" else "failed"
  }

  # Back to the login screen, dropping the pending 2FA challenge.
  back_to_login <- function(error) {
    rv$error <- error
    rv$stage <- "login"
    rv$pending <- NULL
    rv$resends <- 0L
  }

  # Password throttling (per email in the database, per session in memory).
  throttle_on <- is.finite(max_login_failures) && max_login_failures > 0
  lockout_sec <- lockout_minutes * 60
  session_failures <- 0L
  session_locked_until <- 0
  locked_message <- function(until) {
    fill_msg(msg$login_locked, "%d", max(1, ceiling((until - now_epoch()) / 60)))
  }

  # Step 1: credentials.
  observeEvent(input$sm_login, {
    email_key <- normalize_email(input$sm_email)
    if (throttle_on) {
      if (session_locked_until > now_epoch()) {
        rv$error <- locked_message(session_locked_until)
        return()
      }
      if (nzchar(email_key)) {
        locked <- with_con(db, function(con) db_login_locked_until(con, email_key))
        if (!is.na(locked)) {
          rv$error <- locked_message(locked)
          return()
        }
      }
    }
    res <- check_credentials(input$sm_email, input$sm_password)
    if (!isTRUE(res$result) || !isTRUE(res$authorized)) {
      rv$error <- msg$invalid_credentials
      if (throttle_on) {
        locks <- numeric(0)
        session_failures <<- session_failures + 1L
        if (session_failures >= max_login_failures) {
          session_locked_until <<- now_epoch() + lockout_sec
          session_failures <<- 0L
          locks <- session_locked_until
        }
        if (nzchar(email_key)) {
          locks <- c(locks, with_con(db, function(con) {
            db_login_failure(con, email_key, max_login_failures, lockout_sec)
          }))
        }
        locks <- locks[!is.na(locks)]
        if (length(locks)) rv$error <- locked_message(max(locks))
      }
      return()
    }
    if (throttle_on) {
      session_failures <<- 0L
      if (nzchar(email_key)) with_con(db, function(con) db_login_success(con, email_key))
    }
    rv$pending <- res$user_info
    uid <- res$user_info$user_id

    # Effective per-user policy, falling back to the server defaults.
    user_twofa <- if (is.null(res$twofa_enabled)) TRUE else isTRUE(res$twofa_enabled)
    eff_ttl <- if (is.null(res$device_ttl_hours) || is.na(res$device_ttl_hours)) {
      device_ttl_hours
    } else {
      res$device_ttl_hours
    }
    rv$pending_ttl <- eff_ttl

    # 2FA disabled for this user: log straight in (no code, no device cookie).
    if (!user_twofa) {
      rv$error <- NULL
      finish_login(res$user_info)
      return()
    }

    dev <- isolate(input$shinymanager_device)
    remembered <- isTRUE(remember_device) && !is.null(dev) && nzchar(dev) &&
      identical(with_con(db, function(con) db_check_device(con, dev)), uid)

    if (remembered) {
      finish_login(res$user_info)
      return()
    }
    sent <- start_2fa(uid)
    if (identical(as.vector(sent), "ok")) {
      rv$error <- NULL
      rv$resends <- 0L
      rv$stage <- "twofa"
    } else if (identical(as.vector(sent), "limit")) {
      back_to_login(locked_message(attr(sent, "until")))
    } else {
      rv$error <- msg$send_failed
    }
  }, ignoreInit = TRUE)

  # Cancel on login: clear the fields.
  observeEvent(input$sm_cancel, {
    muiMaterial::updateTextField.shinyInput(session, "sm_email", value = "")
    muiMaterial::updateTextField.shinyInput(session, "sm_password", value = "")
    rv$error <- NULL
  }, ignoreInit = TRUE)

  # Step 2: 2FA validation.
  observeEvent(input$sm_2fa_submit, {
    uid <- rv$pending$user_id
    if (is.null(uid)) { rv$stage <- "login"; return() }
    tw <- with_con(db, function(con) db_get_twofa(con, uid))
    if (is.null(tw) || isTRUE(tw$consumed)) {
      rv$error <- msg$code_invalid
      rv$stage <- "login"
      return()
    }
    if (tw$attempts >= max_attempts) {
      rv$error <- msg$too_many_attempts
      rv$stage <- "login"
      return()
    }
    if ((now_epoch() - tw$created_at) > twofa_window) {
      rv$error <- msg$code_expired
      return()
    }
    code <- input$sm_2fa_code %||% ""
    if (!verify_password(code, tw$code_hash)) {
      with_con(db, function(con) db_incr_twofa_attempts(con, uid))
      remaining <- max_attempts - (tw$attempts + 1)
      if (remaining <= 0) {
        rv$error <- msg$too_many_attempts
        rv$stage <- "login"
      } else if (remaining == 1) {
        rv$error <- msg$wrong_code_one
      } else {
        rv$error <- fill_msg(msg$wrong_code_many, "%d", remaining)
      }
      return()
    }
    with_con(db, function(con) db_consume_twofa(con, uid))
    if (isTRUE(remember_device)) {
      ttl <- rv$pending_ttl %||% device_ttl_hours
      tok <- with_con(db, function(con) db_add_device(con, uid, ttl))
      session$sendCustomMessage("shinymanager_set_device_cookie",
                                list(value = tok, max_age = ttl * 3600))
    }
    finish_login(rv$pending)
  }, ignoreInit = TRUE)

  observeEvent(input$sm_2fa_resend, {
    uid <- rv$pending$user_id
    if (is.null(uid)) { back_to_login(NULL); return() }
    if (rv$resends >= max_resends) {
      back_to_login(msg$too_many_attempts)
      return()
    }
    sent <- start_2fa(uid)
    if (identical(as.vector(sent), "ok")) {
      rv$resends <- rv$resends + 1L
      rv$error <- NULL
    } else if (identical(as.vector(sent), "limit")) {
      back_to_login(locked_message(attr(sent, "until")))
    } else {
      rv$error <- msg$resend_failed
    }
  }, ignoreInit = TRUE)

  observeEvent(input$sm_2fa_cancel, {
    rv$stage <- "login"
    rv$error <- NULL
    rv$pending <- NULL
  }, ignoreInit = TRUE)

  # Inactivity timeout and revocation (shared with the external variant).
  .tok$set_timeout(timeout)
  watcher <- watch_session(session, token_start, timeout, warning = timeout_warning,
                           texts = list(text = msg$timeout_warning, button = msg$timeout_continue))

  # Logout (floating button, or logout(session) from the app).
  session$userData$authlas_logout <- function() {
    token <- getToken(session = session) %||% token_start
    logout_logs(token)
    watcher$close(token = token)
  }
  observeEvent(input$.shinymanager_logout, session$userData$authlas_logout(),
               ignoreInit = TRUE)

  user_info_rv
}
