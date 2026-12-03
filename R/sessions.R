# Session lifecycle shared by both variants: token of the current session,
# revocation, inactivity timeout.

# Process-wide signal bumped by revoke_sessions(): every open session observes
# it, so revoked sessions are closed at once instead of on the next 30 s check.
revocation_signal <- function() {
  if (is.null(.authlas_state$revocations)) {
    # Created outside any session domain: a reactiveVal made inside a session
    # is destroyed with it, which would break every later session.
    .authlas_state$revocations <- withReactiveDomain(NULL, reactiveVal(0))
  }
  .authlas_state$revocations
}

notify_revocation <- function() {
  sig <- revocation_signal()
  sig(isolate(sig()) + 1)
  invisible(TRUE)
}

#' Revoke the sessions of a user
#'
#' Removes every session token of a user, so all of their open sessions are
#' closed (sent back to the access page) right away, and their tokens can no
#' longer be used. Typical uses: after a password change ("log out the other
#' sessions"), a role change, or when removing a user.
#'
#' @param user_id The user whose sessions are revoked: the \code{user_id} of the
#'   local variant (see \code{\link{get_user}}), or the \code{user} (usually the
#'   email) stored in the session for the external variant.
#' @param except Token(s) to keep, typically \code{current_token()} so the
#'   session making the change stays open.
#'
#' @return The number of sessions revoked.
#'
#' @examples
#' \dontrun{
#' # in the server, after the user changed their password:
#' revoke_sessions(auth$user_id, except = current_token())
#' }
#'
#' @export
revoke_sessions <- function(user_id, except = NULL) {
  if (is.null(user_id) || !length(user_id) || is.na(user_id[1])) return(0L)
  n <- .tok$remove_user(as.character(user_id[1]), except = except)
  if (n > 0) notify_revocation()
  n
}

#' Session token of the current session
#'
#' @param session Shiny session.
#'
#' @return The session token of an authenticated session (the one authlas
#'   minted at login), or \code{NULL} if the session is not authenticated or
#'   its token is no longer valid.
#'
#' @seealso \code{\link{revoke_sessions}}
#'
#' @export
current_token <- function(session = shiny::getDefaultReactiveDomain()) {
  if (is.null(session)) return(NULL)
  token <- session$userData$authlas_token
  if (is.null(token) || !.tok$is_valid_server(token)) return(NULL)
  token
}

#' Log the current session out
#'
#' Does exactly what the floating logout button does: forgets the session
#' token and returns to the access page (or, for the external variant, follows
#' \code{logout_url} / \code{logout_callback}). Use it from your own menu when
#' the floating button is hidden with \code{logout_button = FALSE}.
#'
#' @param session Shiny session (managed by \code{\link{secure_server_local}}
#'   or \code{\link{secure_server_external}}).
#'
#' @return Invisibly, \code{NULL}.
#'
#' @examples
#' \dontrun{
#' observeEvent(input$my_logout, logout(session))
#' }
#'
#' @export
logout <- function(session = shiny::getDefaultReactiveDomain()) {
  fn <- if (!is.null(session)) session$userData$authlas_logout
  if (!is.function(fn)) {
    stop("logout() needs a session managed by secure_server_local() or secure_server_external().",
         call. = FALSE)
  }
  fn()
  invisible(NULL)
}

# Tell the browser to show / hide the "your session is about to end" dialog
# (handled by timeout.js).
send_timeout_message <- function(session, type, msg = list()) {
  session$sendCustomMessage(type, msg)
}

# Watch an authenticated session: inactivity timeout (if `timeout` > 0) and
# revocation (always). `token_start` is the token the session was opened with;
# with `remove_on_end` it is forgotten when the session ends (tab closed without
# logging out): it is single-use, so it could not be reused anyway.
# `warning` minutes before the inactivity timeout (0 = never; at most half the
# timeout, so it never appears right after a renewal) the browser shows
# a dialog with `texts()` (list(text = "... %s seconds ...", button = "...")).
# Returns an environment whose `closing` flag the caller sets when it ends the
# session itself (logout), so the watcher does not reload on top of it.
watch_session <- function(session, token_start, timeout, remove_on_end = TRUE,
                          warning = 0, texts = NULL) {
  state <- new.env(parent = emptyenv())
  state$closing <- FALSE
  state$warned <- FALSE
  input <- session$input
  if (!is.null(token_start) && .tok$is_valid_server(token_start)) {
    session$userData$authlas_token <- token_start
  }
  warn_sec <- if (timeout > 0 && is.numeric(warning) && length(warning) == 1 &&
                  !is.na(warning) && warning > 0) min(warning, timeout / 2) * 60 else 0

  current <- function() getToken(session = session) %||% token_start

  if (isTRUE(remove_on_end) && !is.null(session$userData$authlas_token)) {
    token_end <- session$userData$authlas_token
    session$onSessionEnded(function() .tok$remove(token_end))
  }

  close_session <- function(remove = TRUE, token = current()) {
    state$closing <- TRUE
    if (remove && !is.null(token)) .tok$remove(token)
    clearQueryString(session = session)
    session$reload()
  }

  show_warning <- function(seconds) {
    txt <- if (is.function(texts)) texts() else texts
    send_timeout_message(session, "authlas_timeout_warning", list(
      seconds = max(0, floor(seconds)),
      text = txt$text %||% "Your session will end in %s seconds due to inactivity.",
      button = txt$button %||% "Continue"
    ))
    state$warned <- TRUE
  }
  hide_warning <- function() {
    if (isTRUE(state$warned)) send_timeout_message(session, "authlas_timeout_hide")
    state$warned <- FALSE
  }

  if (timeout > 0) {
    observeEvent(input$.shinymanager_timeout, {
      token <- current()
      if (state$closing || is.null(token)) return()
      if (!.tok$is_valid_timeout(token, update = TRUE)) {
        close_session(token = token)
      } else {
        hide_warning()
      }
    })
  }

  # One check of the session; returns the milliseconds until the next one: at
  # most 30 s, sooner when the warning or the timeout is due before that.
  check <- function() {
    token <- current()
    if (state$closing || is.null(token)) return(30000)
    # Only sessions that were opened with a token are watched; the login page
    # session (no token yet) is left alone.
    if (is.null(session$userData$authlas_token)) return(30000)
    if (!.tok$is_valid_server(token)) {
      close_session(remove = FALSE)
      return(30000)
    }
    if (timeout <= 0) return(30000)
    left <- .tok$time_left(token)
    if (left <= 0 || !.tok$is_valid_timeout(token, update = FALSE)) {
      close_session(token = token)
      return(30000)
    }
    if (warn_sec > 0 && left <= warn_sec) {
      if (!state$warned) show_warning(left)
      return(left * 1000 + 500)
    }
    if (warn_sec > 0) hide_warning()
    min(30000, (left - warn_sec) * 1000 + 500)
  }

  observe({
    revocation_signal()()            # immediate reaction to revoke_sessions()
    delay <- check()
    invalidateLater(max(1000, min(30000, ceiling(delay))), session)
  })

  state$close <- close_session
  state
}
