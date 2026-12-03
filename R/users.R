# Public user-management API for the local (server) variant, so applications
# never need SQL against authlas' tables.

# The users row matching `user` (a user_id or an email, case-insensitive), or
# NULL. A user_id match wins over an email match.
db_find_user <- function(con, user) {
  if (is.null(user) || !length(user) || is.na(user[1]) || !nzchar(trimws(user[1]))) return(NULL)
  user <- as.character(user[1])
  res <- DBI::dbGetQuery(con, "SELECT * FROM users WHERE user_id = ?", params = list(user))
  if (nrow(res) == 0) {
    res <- DBI::dbGetQuery(con, "SELECT * FROM users WHERE lower(email) = ?",
                           params = list(normalize_email(user)))
  }
  if (nrow(res) == 0) NULL else res[1, , drop = FALSE]
}

db_require_user <- function(con, user) {
  row <- db_find_user(con, user)
  if (is.null(row)) stop(sprintf("User not found: %s", as.character(user)[1]), call. = FALSE)
  row
}

#' Manage users of the local credentials database
#'
#' Read and change users without touching authlas' tables directly.
#' \code{user} is either the \code{user_id} or the email (case-insensitive).
#' Server-only; never used in webR.
#'
#' \itemize{
#'   \item \code{get_user()} returns the user's public data (never the password
#'     hash nor the Pushover key), or \code{NULL} if there is no such user.
#'   \item \code{list_users()} returns the same data for every user (without
#'     \code{profile}) as a data frame, ordered by name (or email when there is
#'     no name), optionally only those with a given \code{role}
#'     (case-insensitive).
#'   \item \code{set_password()} replaces the password (hashed with Argon2id),
#'     clears any login lockout of that email and, with \code{revoke = TRUE},
#'     closes the user's open sessions (\code{\link{revoke_sessions}}), except
#'     the tokens in \code{except} (e.g. \code{current_token()}).
#'   \item \code{set_role()} changes the role. Open sessions keep the role they
#'     logged in with; call \code{revoke_sessions()} to force a new login.
#'   \item \code{set_name()} changes the display name (trimmed); \code{NULL},
#'     \code{NA} or \code{""} remove it, so the login uses the email as the
#'     name. Open sessions keep the \code{user_info} they logged in with.
#'   \item \code{set_twofa()} enables two-factor authentication with the given
#'     Pushover user key (stored encrypted), or disables it and deletes the key
#'     (and any pending code) when \code{pushover_user_key = NULL}.
#'   \item \code{get_pushover_key()} returns the user's Pushover user key,
#'     decrypted, or \code{NULL} if they have none: for the app's own
#'     notifications, or to show it masked. \strong{It returns a secret}: use
#'     it only on the server, and never send it whole to the browser (show e.g.
#'     only its last 4 characters). A key stored by authlas < 0.6 is rewritten
#'     in the current format on the way. If the key cannot be decrypted (another
#'     \code{AUTHLAS_KEY}, or altered data) it stops with the error of
#'     \code{\link{decrypt_secret}()}, which never contains the secret.
#'   \item \code{count_devices()} counts the user's remembered devices that are
#'     still valid; \code{forget_devices()} deletes all of them, so the next
#'     login asks for the 2FA code again.
#'   \item \code{delete_user()} deletes the user with their devices, pending
#'     codes and counters, and revokes their sessions.
#' }
#' \code{\link{set_user_settings}()} changes \code{twofa_enabled} and
#' \code{device_ttl_hours}.
#'
#' @param dbdir Path to the duckdb file, or an open DBIConnection.
#' @param user The user's \code{user_id} or email.
#' @param password The new plain-text password.
#' @param revoke Whether \code{set_password()} closes the user's open sessions.
#' @param except Session tokens to keep open when revoking.
#' @param role For \code{set_role()}, the new role. For \code{list_users()},
#'   \code{NULL} (all users) or a role to filter by (case-insensitive).
#' @param name The new display name, or \code{NULL}/\code{NA}/\code{""} to
#'   remove it.
#' @param pushover_user_key The user's Pushover user key, or \code{NULL} to
#'   disable 2FA.
#'
#' @return \code{get_user()}: a list with \code{user_id}, \code{email},
#'   \code{name}, \code{role}, \code{profile} (list), \code{twofa_enabled},
#'   \code{device_ttl_hours}, \code{has_pushover_key} and \code{created_at}, or
#'   \code{NULL}. \code{list_users()}: a data frame with columns \code{user_id},
#'   \code{email}, \code{name} (\code{NA} if unset), \code{role},
#'   \code{twofa_enabled} (logical; \code{TRUE} when unset in the database),
#'   \code{device_ttl_hours} (numeric; \code{NA} = the server default),
#'   \code{has_pushover_key} (logical) and \code{created_at} (epoch seconds);
#'   0 rows, with those columns, when there are no users.
#'   \code{get_pushover_key()}: a string or \code{NULL}.
#'   \code{count_devices()}: an integer. \code{forget_devices()}:
#'   invisibly, the number of devices deleted. \code{delete_user()}:
#'   invisibly, \code{TRUE} if the user existed. The setters: invisibly, the
#'   \code{user_id}; they stop with an error if the user does not exist.
#'
#' @examples
#' \dontrun{
#' db <- "users.duckdb"
#' get_user(db, "user@example.org")
#' list_users(db, role = "admin")
#' set_password(db, "user@example.org", "N3w-secret", except = current_token())
#' set_role(db, "user@example.org", "admin")
#' set_name(db, "user@example.org", "Ana L\u00f3pez")
#' set_twofa(db, "user@example.org", pushover_user_key = "<key>")
#' key <- get_pushover_key(db, "user@example.org")   # server-side only
#' if (!is.null(key)) paste0("\u2022\u2022\u2022\u2022", substring(key, nchar(key) - 3))
#' forget_devices(db, "user@example.org")
#' delete_user(db, "user@example.org")
#' }
#'
#' @name manage-users
NULL

#' @rdname manage-users
#' @export
get_user <- function(dbdir, user) {
  with_con(dbdir, function(con) {
    row <- db_find_user(con, user)
    if (is.null(row)) return(NULL)
    profile <- if (is.na(row$profile)) list() else {
      tryCatch(as.list(jsonlite::fromJSON(row$profile)), error = function(e) list())
    }
    list(
      user_id = row$user_id,
      email = row$email,
      name = if (is.na(row$name)) NULL else row$name,
      role = row$role,
      profile = profile,
      twofa_enabled = if (is.na(row$twofa_enabled)) TRUE else isTRUE(row$twofa_enabled),
      device_ttl_hours = as.numeric(row$device_ttl_hours),
      has_pushover_key = !is.na(row$pushover_user_key_enc),
      created_at = row$created_at
    )
  })
}

#' @rdname manage-users
#' @export
list_users <- function(dbdir, role = NULL) {
  if (!is.null(role) && (!is.character(role) || length(role) != 1 || is.na(role))) {
    stop("`role` must be NULL or a single string.", call. = FALSE)
  }
  sql <- "SELECT user_id, email, name, role, twofa_enabled, device_ttl_hours,
                 pushover_user_key_enc IS NOT NULL AS has_pushover_key, created_at
            FROM users"
  params <- list()
  if (!is.null(role)) {
    sql <- paste(sql, "WHERE lower(role) = lower(?)")
    params <- list(role)
  }
  sql <- paste(sql, "ORDER BY lower(coalesce(name, email)), email")
  rows <- with_con(dbdir, function(con) {
    if (length(params)) DBI::dbGetQuery(con, sql, params = params) else DBI::dbGetQuery(con, sql)
  })
  data.frame(
    user_id = as.character(rows$user_id),
    email = as.character(rows$email),
    name = as.character(rows$name),
    role = as.character(rows$role),
    twofa_enabled = ifelse(is.na(rows$twofa_enabled), TRUE, as.logical(rows$twofa_enabled)),
    device_ttl_hours = as.numeric(rows$device_ttl_hours),
    has_pushover_key = as.logical(rows$has_pushover_key),
    created_at = as.numeric(rows$created_at),
    stringsAsFactors = FALSE
  )
}

#' @rdname manage-users
#' @export
set_password <- function(dbdir, user, password, revoke = TRUE, except = NULL) {
  if (!is.character(password) || length(password) != 1 || is.na(password) || !nzchar(password)) {
    stop("`password` must be a non-empty string.", call. = FALSE)
  }
  row <- with_con(dbdir, function(con) {
    row <- db_require_user(con, user)
    DBI::dbExecute(con, "UPDATE users SET password_hash = ? WHERE user_id = ?",
                   params = list(hash_password(password), row$user_id))
    db_login_success(con, normalize_email(row$email))   # lift any lockout
    row
  })
  if (isTRUE(revoke)) revoke_sessions(row$user_id, except = except)
  invisible(row$user_id)
}

#' @rdname manage-users
#' @export
set_role <- function(dbdir, user, role) {
  if (!is.character(role) || length(role) != 1 || is.na(role)) {
    stop("`role` must be a single string.", call. = FALSE)
  }
  with_con(dbdir, function(con) {
    row <- db_require_user(con, user)
    DBI::dbExecute(con, "UPDATE users SET role = ? WHERE user_id = ?",
                   params = list(role, row$user_id))
    invisible(row$user_id)
  })
}

#' @rdname manage-users
#' @export
set_name <- function(dbdir, user, name) {
  if (!is.null(name) && (length(name) != 1 || !(is.character(name) || is.na(name)))) {
    stop("`name` must be a single string, or NULL/NA/\"\" to remove it.", call. = FALSE)
  }
  value <- if (is.null(name) || is.na(name)) NA_character_ else trimws(name)
  if (!is.na(value) && !nzchar(value)) value <- NA_character_
  with_con(dbdir, function(con) {
    row <- db_require_user(con, user)
    DBI::dbExecute(con, "UPDATE users SET name = ? WHERE user_id = ?",
                   params = list(value, row$user_id))
    invisible(row$user_id)
  })
}

#' @rdname manage-users
#' @export
set_twofa <- function(dbdir, user, pushover_user_key) {
  enc <- if (is.null(pushover_user_key)) NA_character_ else {
    if (!is.character(pushover_user_key) || length(pushover_user_key) != 1 ||
        is.na(pushover_user_key) || !nzchar(pushover_user_key)) {
      stop("`pushover_user_key` must be a non-empty string, or NULL to disable 2FA.", call. = FALSE)
    }
    encrypt_secret(pushover_user_key)
  }
  with_con(dbdir, function(con) {
    row <- db_require_user(con, user)
    DBI::dbExecute(con, "UPDATE users SET pushover_user_key_enc = ?, twofa_enabled = ? WHERE user_id = ?",
                   params = list(enc, !is.na(enc), row$user_id))
    if (is.na(enc)) {
      DBI::dbExecute(con, "DELETE FROM twofa_codes WHERE user_id = ?", params = list(row$user_id))
    }
    invisible(row$user_id)
  })
}

#' @rdname manage-users
#' @export
get_pushover_key <- function(dbdir, user) {
  with_con(dbdir, function(con) {
    row <- db_require_user(con, user)
    stored <- row$pushover_user_key_enc
    if (is.na(stored) || !nzchar(stored)) return(NULL)
    if (!is_legacy_secret(stored)) return(decrypt_secret(stored))
    # Legacy AES-CBC is not authenticated: with another AUTHLAS_KEY it may
    # "decrypt" to garbage. Only accept (and upgrade) a plausible text key.
    key <- tryCatch(decrypt_secret(stored), error = function(e) NULL)
    if (!plausible_secret(key)) {
      stop("Could not decrypt the secret: it was altered or AUTHLAS_KEY is not the key it was encrypted with.",
           call. = FALSE)
    }
    try(DBI::dbExecute(con, "UPDATE users SET pushover_user_key_enc = ? WHERE user_id = ?",
                       params = list(encrypt_secret(key), row$user_id)), silent = TRUE)
    key
  })
}

# A decrypted legacy secret that looks like text (not the bytes produced by a
# wrong key): non-empty, valid UTF-8, no control characters.
plausible_secret <- function(x) {
  is.character(x) && length(x) == 1 && !is.na(x) && nzchar(x) && validUTF8(x) &&
    !grepl("[[:cntrl:]]", x, useBytes = TRUE)
}

#' @rdname manage-users
#' @export
count_devices <- function(dbdir, user) {
  with_con(dbdir, function(con) {
    row <- db_require_user(con, user)
    n <- DBI::dbGetQuery(con, "SELECT count(*) AS n FROM device_tokens WHERE user_id = ? AND expires_at >= ?",
                         params = list(row$user_id, now_epoch()))$n
    as.integer(n)
  })
}

#' @rdname manage-users
#' @export
forget_devices <- function(dbdir, user) {
  with_con(dbdir, function(con) {
    row <- db_require_user(con, user)
    n <- DBI::dbExecute(con, "DELETE FROM device_tokens WHERE user_id = ?", params = list(row$user_id))
    invisible(as.integer(n))
  })
}

#' @rdname manage-users
#' @export
delete_user <- function(dbdir, user) {
  row <- with_con(dbdir, function(con) {
    row <- db_find_user(con, user)
    if (is.null(row)) return(NULL)
    for (tb in c("device_tokens", "twofa_codes", "twofa_sends", "users")) {
      DBI::dbExecute(con, sprintf("DELETE FROM %s WHERE user_id = ?", tb), params = list(row$user_id))
    }
    db_login_success(con, normalize_email(row$email))
    row
  })
  if (is.null(row)) return(invisible(FALSE))
  revoke_sessions(row$user_id)
  invisible(TRUE)
}

#' Check the password of a known user
#'
#' Verifies the current password of a user that is already identified, e.g.
#' before changing the password or disabling 2FA in an account page. Unlike
#' \code{\link{check_credentials_local}()}, it accepts a \code{user_id} and, by
#' default, counts failures with the same counter and lockout as the login
#' screen, so a stolen session cannot try passwords without limit from there.
#' Server-only; never used in webR.
#'
#' With \code{lockout = TRUE} a wrong password adds a failure to the user's
#' email (table \code{login_attempts}, shared with the login) and a right one
#' clears them. After \code{max_failures} failures the email is locked for
#' \code{lockout_minutes}: the login is refused too, and \code{check_password()}
#' returns \code{FALSE} without checking, with attribute
#' \code{"locked_minutes"} (minutes left, an integer >= 1) so the app can show
#' the \code{login_locked} message (see \code{\link{local_messages}()}). Pass
#' the same \code{max_login_failures} / \code{lockout_minutes} as to
#' \code{\link{secure_server_local}()} if you changed them there.
#'
#' An unknown user gives \code{FALSE} after verifying against a dummy hash, so
#' it takes the same time as a wrong password.
#'
#' @param dbdir Path to the duckdb file, or an open DBIConnection.
#' @param user The user's \code{user_id} or email.
#' @param password The password to check.
#' @param lockout Whether failures count towards (and are refused by) the
#'   login lockout. \code{FALSE} only checks, e.g. in admin scripts.
#' @param max_failures,lockout_minutes Lockout policy, as
#'   \code{max_login_failures} / \code{lockout_minutes} of
#'   \code{secure_server_local()}.
#'
#' @return \code{TRUE} if the password is right, \code{FALSE} otherwise; while
#'   locked (including right after the failure that locks), \code{FALSE} with
#'   attribute \code{"locked_minutes"}.
#'
#' @examples
#' \dontrun{
#' ok <- check_password(db, auth$user_id, input$current_password)
#' if (!is.null(attr(ok, "locked_minutes"))) {
#'   msg <- sprintf(local_messages()$login_locked, attr(ok, "locked_minutes"))
#' } else if (isTRUE(ok)) {
#'   set_password(db, auth$user_id, input$new_password, except = current_token())
#' }
#' }
#'
#' @export
check_password <- function(dbdir, user, password, lockout = TRUE,
                           max_failures = 5, lockout_minutes = 15) {
  if (!is.character(password) || length(password) != 1 || is.na(password)) password <- ""
  lockout_sec <- lockout_minutes * 60
  throttle <- isTRUE(lockout) && is.finite(max_failures) && max_failures > 0 && lockout_sec > 0
  locked <- function(until) {
    structure(FALSE, locked_minutes = as.integer(max(1, ceiling((until - now_epoch()) / 60))))
  }
  with_con(dbdir, function(con) {
    row <- db_find_user(con, user)
    # The lockout key is the email, as for the login (unknown emails count too).
    key <- if (!is.null(row)) normalize_email(row$email) else {
      u <- normalize_email(as.character(user)[1])
      if (grepl("@", u, fixed = TRUE)) u else ""
    }
    if (throttle && nzchar(key)) {
      until <- db_login_locked_until(con, key)
      if (!is.na(until)) return(locked(until))
    }
    ok <- if (is.null(row)) {
      verify_password(password, dummy_password_hash())
      FALSE
    } else {
      verify_password(password, row$password_hash)
    }
    if (throttle && nzchar(key)) {
      if (ok) {
        db_login_success(con, key)
      } else {
        until <- db_login_failure(con, key, max_failures, lockout_sec)
        if (!is.na(until)) return(locked(until))
      }
    }
    isTRUE(ok)
  })
}
