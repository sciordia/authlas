# duckdb-backed storage for the local (server) variant.
#
# Only authentication tables live here (users, twofa_codes, device_tokens). Any
# domain data (projects, experiments, samples, ...) is the application's
# responsibility. Per-user profile fields travel as a JSON blob in `users.profile`
# so they can be exposed to the session without coupling the package to a schema.
#
# duckdb/DBI are Suggests (server-only) and loaded on demand. Timestamps are
# stored as epoch seconds (DOUBLE) to keep comparisons trivial and timezone-safe.

# Run `fn(con)` against a duckdb connection. `x` may be a path (opened and closed
# here) or an existing DBIConnection (used as-is).
# Open a connection to the duckdb user store. authlas needs neither DuckDB
# extensions nor stored secrets, so on duckdb >= 2.0 (which added these
# arguments) the driver is created with a per-session home and extensions
# disabled: nothing is written to the shared ~/.duckdb and the storage/extension
# advisories are not printed on every connection. Older duckdb versions get the
# plain driver.
db_connect <- function(dbdir) {
  require_pkg("DBI"); require_pkg("duckdb")
  drv_args <- names(formals(duckdb::duckdb))
  args <- list()
  if ("shared_home" %in% drv_args) args$shared_home <- FALSE
  if ("allow_extensions" %in% drv_args) args$allow_extensions <- FALSE
  DBI::dbConnect(do.call(duckdb::duckdb, args), dbdir = dbdir)
}

with_con <- function(x, fn) {
  require_pkg("DBI"); require_pkg("duckdb")
  if (inherits(x, "DBIConnection")) {
    db_migrate_once(x, db_key(x))
    return(fn(x))
  }
  con <- db_connect(x)
  on.exit(DBI::dbDisconnect(con, shutdown = TRUE), add = TRUE)
  db_migrate_once(con, db_key(x))
  fn(con)
}

# Identity of a database for the once-per-process migration: the normalized
# file path (from a path or a duckdb connection). NULL when there is none (e.g.
# in-memory databases, which are fresh on every connection).
db_key <- function(x) {
  path <- if (inherits(x, "DBIConnection")) {
    tryCatch(x@driver@dbdir, error = function(e) NULL)
  } else {
    x
  }
  if (!is.character(path) || length(path) != 1 || is.na(path) ||
      path %in% c("", ":memory:")) {
    return(NULL)
  }
  normalizePath(path, mustWork = FALSE)
}

# Bring a database created by an older version up to date, once per process
# and database (DDL on every query would be wasteful). Skipped, and not
# remembered, while the users table does not exist yet (create_user_db()).
db_migrate_once <- function(con, key) {
  if (!is.null(key) && key %in% .authlas_state$migrated) return(invisible(FALSE))
  if (!DBI::dbExistsTable(con, "users")) return(invisible(FALSE))
  db_ensure_schema(con)
  if (!is.null(key)) .authlas_state$migrated <- union(.authlas_state$migrated, key)
  invisible(TRUE)
}

now_epoch <- function() as.numeric(Sys.time())

# Add the columns and tables introduced after the first release, so databases
# created by older versions keep working without being recreated. Every
# statement is idempotent (ADD COLUMN IF NOT EXISTS / CREATE TABLE IF NOT
# EXISTS); the `users` table always exists where this is called. Run through
# db_migrate_once(), not on every query.
db_ensure_schema <- function(con) {
  DBI::dbExecute(con, "ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_enabled BOOLEAN")
  DBI::dbExecute(con, "ALTER TABLE users ADD COLUMN IF NOT EXISTS device_ttl_hours DOUBLE")
  db_create_login_attempts(con)
  db_create_twofa_sends(con)
  # Device tokens are stored hashed since 0.6.0 (hashed = TRUE). Older rows hold
  # the token in clear and can no longer match a cookie: drop them (those
  # devices go through 2FA once more).
  if (DBI::dbExistsTable(con, "device_tokens")) {
    DBI::dbExecute(con, "ALTER TABLE device_tokens ADD COLUMN IF NOT EXISTS hashed BOOLEAN")
    DBI::dbExecute(con, "DELETE FROM device_tokens WHERE hashed IS NULL OR NOT hashed")
  }
  invisible(TRUE)
}

# One row per delivered 2FA code, to cap the sends per user in a time window
# (twofa_codes only keeps the latest code).
db_create_twofa_sends <- function(con) {
  DBI::dbExecute(con, "
    CREATE TABLE IF NOT EXISTS twofa_sends (
      user_id TEXT,
      sent_at DOUBLE
    )")
  invisible(TRUE)
}

# Failed password attempts per (normalized) email, so the lockout survives page
# reloads and new sessions. Rows exist for unknown emails too, so the response
# does not reveal which accounts exist.
db_create_login_attempts <- function(con) {
  DBI::dbExecute(con, "
    CREATE TABLE IF NOT EXISTS login_attempts (
      email TEXT PRIMARY KEY,
      failures INTEGER,
      last_failure_at DOUBLE,
      locked_until DOUBLE
    )")
  invisible(TRUE)
}

# Random, cookie-safe device token (64 hex chars).
generate_device_token <- function() {
  require_pkg("openssl")
  paste(sprintf("%02x", as.integer(openssl::rand_bytes(32))), collapse = "")
}

#' @title Create the local credentials database
#'
#' @description Create the duckdb file and the authentication tables used by the
#'   local (server) variant: \code{users}, \code{twofa_codes},
#'   \code{device_tokens}, \code{login_attempts} and \code{twofa_sends}. Server-only; never used in
#'   webR.
#'
#' @param dbdir Path to the duckdb file.
#' @param overwrite If \code{TRUE}, drop existing authentication tables first.
#'
#' @return Invisibly, \code{dbdir}.
#'
#' @export
create_user_db <- function(dbdir, overwrite = FALSE) {
  with_con(dbdir, function(con) {
    if (isTRUE(overwrite)) {
      for (tb in c("users", "twofa_codes", "device_tokens", "login_attempts", "twofa_sends")) {
        DBI::dbExecute(con, sprintf("DROP TABLE IF EXISTS %s", tb))
      }
    }
    DBI::dbExecute(con, "
      CREATE TABLE IF NOT EXISTS users (
        user_id TEXT PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        name TEXT,
        role TEXT,
        password_hash TEXT NOT NULL,
        pushover_user_key_enc TEXT,
        profile TEXT,
        twofa_enabled BOOLEAN,
        device_ttl_hours DOUBLE,
        created_at DOUBLE
      )")
    DBI::dbExecute(con, "
      CREATE TABLE IF NOT EXISTS twofa_codes (
        user_id TEXT PRIMARY KEY,
        code_hash TEXT,
        created_at DOUBLE,
        attempts INTEGER,
        consumed BOOLEAN
      )")
    db_create_login_attempts(con)
    db_create_twofa_sends(con)
    DBI::dbExecute(con, "
      CREATE TABLE IF NOT EXISTS device_tokens (
        device_token TEXT PRIMARY KEY,
        user_id TEXT,
        created_at DOUBLE,
        last_used_at DOUBLE,
        expires_at DOUBLE,
        hashed BOOLEAN
      )")
    # Columns/tables added after the first release, for a pre-existing users
    # table; then remember this database as up to date.
    db_ensure_schema(con)
    key <- db_key(dbdir)
    if (!is.null(key)) .authlas_state$migrated <- union(.authlas_state$migrated, key)
  })
  invisible(dbdir)
}

#' @title Add a user to the local credentials database
#'
#' @description Insert a user, hashing the password with Argon2id and encrypting
#'   the Pushover user key with the master key (\code{AUTHLAS_KEY}).
#'   Server-only; never used in webR.
#'
#' @param dbdir Path to the duckdb file, or an open DBIConnection.
#' @param email User email (login id, unique). Stored trimmed and in lower
#'   case; an email that differs from an existing one only in case is refused.
#' @param password Plain-text password (hashed before storage).
#' @param pushover_user_key The user's Pushover user key (encrypted before
#'   storage). Required to deliver the 2FA code.
#' @param name Optional display name.
#' @param role Optional role string.
#' @param profile Optional named list of extra profile fields, stored as JSON and
#'   exposed to the session after login.
#' @param twofa_enabled Whether this user must complete the Pushover two-factor
#'   step after a valid password. \code{TRUE} (default) keeps the 2FA challenge;
#'   \code{FALSE} logs the user straight into the app once credentials match.
#'   Stored per user in the database.
#' @param device_ttl_hours Per-user lifetime (in hours) of the "remember this
#'   device" token that skips 2FA on later logins. \code{NULL} (default) means
#'   the user has no override and the server's \code{device_ttl_hours} applies.
#' @param user_id Optional explicit user id (defaults to a random token).
#'
#' @return Invisibly, the \code{user_id}.
#'
#' @export
add_user <- function(dbdir, email, password,
                     pushover_user_key = NULL,
                     name = NULL, role = "user",
                     profile = list(),
                     twofa_enabled = TRUE,
                     device_ttl_hours = NULL,
                     user_id = NULL) {
  if (is.null(user_id)) user_id <- generate_device_token()
  # Stored normalized (trimmed, lower case): logins compare lower(email), so
  # "A@x" and "a@x" must not become two accounts.
  email <- normalize_email(email)
  if (!nzchar(email)) stop("`email` must be a non-empty string.", call. = FALSE)
  profile_json <- if (length(profile)) as.character(jsonlite::toJSON(profile, auto_unbox = TRUE)) else NA_character_
  pk_enc <- if (is.null(pushover_user_key)) NA_character_ else encrypt_secret(pushover_user_key)
  with_con(dbdir, function(con) {
    dup <- DBI::dbGetQuery(con, "SELECT count(*) AS n FROM users WHERE lower(email) = ?",
                           params = list(email))$n
    if (dup > 0) stop(sprintf("A user with email '%s' already exists.", email), call. = FALSE)
    DBI::dbExecute(
      con,
      "INSERT INTO users (user_id, email, name, role, password_hash, pushover_user_key_enc, profile, twofa_enabled, device_ttl_hours, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      params = list(user_id, email, name %||% NA_character_, role,
                    hash_password(password), pk_enc, profile_json,
                    isTRUE(twofa_enabled), device_ttl_hours %||% NA_real_, now_epoch())
    )
  })
  invisible(user_id)
}

#' @title Update a user's authentication settings
#'
#' @description Change the per-user two-factor and device-remember settings of an
#'   existing user, in place. Server-only; never used in webR.
#'
#' @param dbdir Path to the duckdb file, or an open DBIConnection.
#' @param user The user's \code{user_id} or email (case-insensitive), as in the
#'   rest of the user-management API (\code{\link{manage-users}}).
#' @param twofa_enabled \code{NULL} leaves the flag unchanged; \code{TRUE}/
#'   \code{FALSE} sets whether the user must complete the 2FA step.
#' @param device_ttl_hours \code{NULL} leaves the value unchanged; a number sets
#'   the per-user device-token lifetime (hours); \code{NA} clears the override so
#'   the server's \code{device_ttl_hours} applies again.
#' @param email Deprecated alias of \code{user}, kept so calls written for
#'   authlas < 0.7 (\code{set_user_settings(db, email = ...)}) keep working.
#'
#' @return Invisibly, the \code{user_id}. Stops with an error if the user does
#'   not exist.
#'
#' @export
set_user_settings <- function(dbdir, user,
                              twofa_enabled = NULL,
                              device_ttl_hours = NULL,
                              email = NULL) {
  if (missing(user)) {
    if (is.null(email)) stop("`user` is required.", call. = FALSE)
    deprecate_once("set_user_settings_email",
                   "set_user_settings(email = ) is deprecated; use `user` (user_id or email).")
    user <- email
  } else if (!is.null(email)) {
    stop("Pass the user in `user` only (`email` is a deprecated alias).", call. = FALSE)
  }
  with_con(dbdir, function(con) {
    row <- db_require_user(con, user)
    if (!is.null(twofa_enabled)) {
      DBI::dbExecute(con, "UPDATE users SET twofa_enabled = ? WHERE user_id = ?",
                     params = list(isTRUE(twofa_enabled), row$user_id))
    }
    if (!is.null(device_ttl_hours)) {
      DBI::dbExecute(con, "UPDATE users SET device_ttl_hours = ? WHERE user_id = ?",
                     params = list(if (is.na(device_ttl_hours)) NA_real_ else as.numeric(device_ttl_hours),
                                   row$user_id))
    }
    invisible(row$user_id)
  })
}

# --- internal query helpers (operate on an open connection) ----------------

db_get_user <- function(con, email) {
  res <- DBI::dbGetQuery(con, "SELECT * FROM users WHERE lower(email) = lower(?)", params = list(email))
  if (nrow(res) == 0) NULL else res[1, , drop = FALSE]
}

db_get_user_by_id <- function(con, user_id) {
  res <- DBI::dbGetQuery(con, "SELECT * FROM users WHERE user_id = ?", params = list(user_id))
  if (nrow(res) == 0) NULL else res[1, , drop = FALSE]
}

db_set_twofa <- function(con, user_id, code_hash) {
  DBI::dbExecute(con, "DELETE FROM twofa_codes WHERE user_id = ?", params = list(user_id))
  DBI::dbExecute(
    con,
    "INSERT INTO twofa_codes (user_id, code_hash, created_at, attempts, consumed) VALUES (?, ?, ?, 0, FALSE)",
    params = list(user_id, code_hash, now_epoch())
  )
  invisible(TRUE)
}

db_get_twofa <- function(con, user_id) {
  res <- DBI::dbGetQuery(con, "SELECT * FROM twofa_codes WHERE user_id = ?", params = list(user_id))
  if (nrow(res) == 0) NULL else res[1, , drop = FALSE]
}

db_incr_twofa_attempts <- function(con, user_id) {
  DBI::dbExecute(con, "UPDATE twofa_codes SET attempts = attempts + 1 WHERE user_id = ?", params = list(user_id))
  invisible(TRUE)
}

db_consume_twofa <- function(con, user_id) {
  DBI::dbExecute(con, "UPDATE twofa_codes SET consumed = TRUE WHERE user_id = ?", params = list(user_id))
  invisible(TRUE)
}

# Delete every expired device token (they would otherwise stay until the same
# token was presented again).
db_purge_devices <- function(con) {
  DBI::dbExecute(con, "DELETE FROM device_tokens WHERE expires_at < ?", params = list(now_epoch()))
}

# The database keeps only the SHA-256 of each device token (the cookie holds
# the token itself), so a leaked database does not hand out valid cookies.
hash_device_token <- function(token) {
  require_pkg("openssl")
  as.character(openssl::sha256(as.character(token)))
}

# Create a device token for `user_id`; returns the token for the cookie.
db_add_device <- function(con, user_id, ttl_hours = 24) {
  db_purge_devices(con)
  token <- generate_device_token()
  ts <- now_epoch()
  DBI::dbExecute(
    con,
    "INSERT INTO device_tokens (device_token, user_id, created_at, last_used_at, expires_at, hashed)
     VALUES (?, ?, ?, ?, ?, TRUE)",
    params = list(hash_device_token(token), user_id, ts, ts, ts + ttl_hours * 3600)
  )
  token
}

# Return the user_id if the device token is valid and not expired (refreshing
# last_used_at), otherwise NULL.
db_check_device <- function(con, device_token) {
  if (is.null(device_token) || !nzchar(device_token)) return(NULL)
  db_purge_devices(con)
  device_token <- hash_device_token(device_token)
  res <- DBI::dbGetQuery(con, "SELECT * FROM device_tokens WHERE device_token = ?", params = list(device_token))
  if (nrow(res) == 0) return(NULL)
  if (res$expires_at[1] < now_epoch()) {
    DBI::dbExecute(con, "DELETE FROM device_tokens WHERE device_token = ?", params = list(device_token))
    return(NULL)
  }
  DBI::dbExecute(con, "UPDATE device_tokens SET last_used_at = ? WHERE device_token = ?",
                 params = list(now_epoch(), device_token))
  res$user_id[1]
}

# --- 2FA send limits ---------------------------------------------------------

# Send times (epoch seconds) of the codes delivered to `user_id` within the last
# `window_sec`, oldest first. Older rows are purged.
db_recent_sends <- function(con, user_id, window_sec) {
  since <- now_epoch() - window_sec
  DBI::dbExecute(con, "DELETE FROM twofa_sends WHERE sent_at < ?", params = list(since))
  DBI::dbGetQuery(con, "SELECT sent_at FROM twofa_sends WHERE user_id = ? ORDER BY sent_at",
                  params = list(user_id))$sent_at
}

db_record_send <- function(con, user_id) {
  DBI::dbExecute(con, "INSERT INTO twofa_sends (user_id, sent_at) VALUES (?, ?)",
                 params = list(user_id, now_epoch()))
  invisible(TRUE)
}

# --- login throttling -------------------------------------------------------

# Epoch seconds until which `email` is locked out, or NA if it is not locked.
db_login_locked_until <- function(con, email) {
  res <- DBI::dbGetQuery(con, "SELECT locked_until FROM login_attempts WHERE email = ?",
                         params = list(email))
  if (nrow(res) == 0 || is.na(res$locked_until[1]) || res$locked_until[1] <= now_epoch()) {
    return(NA_real_)
  }
  res$locked_until[1]
}

# Record a failed attempt for `email`; after `max_failures` failures within
# `lockout_sec` the email is locked for `lockout_sec`. Returns the lock end
# (epoch seconds) or NA. Stale rows are purged on the way.
db_login_failure <- function(con, email, max_failures, lockout_sec) {
  now <- now_epoch()
  DBI::dbExecute(con, "DELETE FROM login_attempts WHERE last_failure_at < ? AND
                         (locked_until IS NULL OR locked_until < ?)",
                 params = list(now - lockout_sec, now))
  res <- DBI::dbGetQuery(con, "SELECT failures FROM login_attempts WHERE email = ?",
                         params = list(email))
  failures <- if (nrow(res) == 0 || is.na(res$failures[1])) 1L else res$failures[1] + 1L
  locked_until <- NA_real_
  if (failures >= max_failures) {
    locked_until <- now + lockout_sec
    failures <- 0L
  }
  DBI::dbExecute(con, "INSERT OR REPLACE INTO login_attempts (email, failures, last_failure_at, locked_until)
                         VALUES (?, ?, ?, ?)",
                 params = list(email, as.integer(failures), now, locked_until))
  locked_until
}

db_login_success <- function(con, email) {
  DBI::dbExecute(con, "DELETE FROM login_attempts WHERE email = ?", params = list(email))
  invisible(TRUE)
}

db_remove_device <- function(con, device_token) {
  if (is.null(device_token) || !nzchar(device_token)) return(invisible(FALSE))
  DBI::dbExecute(con, "DELETE FROM device_tokens WHERE device_token = ?",
                 params = list(hash_device_token(device_token)))
  invisible(TRUE)
}

# NULL-coalescing helper.
`%||%` <- function(a, b) if (is.null(a)) b else a
