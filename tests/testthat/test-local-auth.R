context("test-local-auth")

skip_if_no_db <- function() {
  skip_if_not_installed("duckdb")
  skip_if_not_installed("DBI")
  skip_if_not_installed("sodium")
  skip_if_not_installed("openssl")
}

seed_db <- function() {
  dbf <- tempfile(fileext = ".duckdb")
  create_user_db(dbf)
  add_user(dbf, email = "sergio@example.org", password = "S3cr3t!",
           pushover_user_key = "K", name = "Sergio", role = "admin",
           profile = list(lab = "Genomica", proyectos = 3))
  dbf
}

test_that("check_credentials_local validates credentials and exposes the profile", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  chk <- check_credentials_local(seed_db())

  ok <- chk("sergio@example.org", "S3cr3t!")
  expect_true(ok$result)
  expect_true(ok$authorized)
  expect_identical(ok$user_info$email, "sergio@example.org")
  expect_identical(ok$user_info$role, "admin")
  expect_identical(ok$user_info$lab, "Genomica")
  # the Pushover key must never be exposed to the client
  expect_false(any(grepl("pushover", names(ok$user_info), ignore.case = TRUE)))

  expect_false(chk("sergio@example.org", "wrong")$result)
  expect_false(chk("nobody@example.org", "x")$result)
})

test_that("check_credentials_local can restrict by role", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  chk <- check_credentials_local(seed_db(), allowed_roles = "user")
  expect_false(chk("sergio@example.org", "S3cr3t!")$result)
})

test_that("check_credentials_local exposes per-user 2FA policy", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- tempfile(fileext = ".duckdb")
  create_user_db(dbf)
  add_user(dbf, email = "twofa@example.org", password = "S3cr3t!", pushover_user_key = "K")
  add_user(dbf, email = "direct@example.org", password = "S3cr3t!",
           twofa_enabled = FALSE, device_ttl_hours = 72)
  chk <- check_credentials_local(dbf)

  on_default <- chk("twofa@example.org", "S3cr3t!")
  expect_true(on_default$twofa_enabled)
  expect_true(is.na(on_default$device_ttl_hours))

  no_2fa <- chk("direct@example.org", "S3cr3t!")
  expect_false(no_2fa$twofa_enabled)
  expect_equal(no_2fa$device_ttl_hours, 72)
})

test_that("set_user_settings updates and clears per-user policy", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- seed_db()
  chk <- check_credentials_local(dbf)

  set_user_settings(dbf, "sergio@example.org", twofa_enabled = FALSE, device_ttl_hours = 48)
  res <- chk("sergio@example.org", "S3cr3t!")
  expect_false(res$twofa_enabled)
  expect_equal(res$device_ttl_hours, 48)

  # NULL leaves untouched; NA clears the TTL override back to the default
  set_user_settings(dbf, "sergio@example.org", device_ttl_hours = NA)
  res <- chk("sergio@example.org", "S3cr3t!")
  expect_false(res$twofa_enabled)        # unchanged
  expect_true(is.na(res$device_ttl_hours))
})

test_that("databases from older versions are auto-migrated", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- tempfile(fileext = ".duckdb")
  con <- db_connect(dbf)
  # legacy schema: no twofa_enabled / device_ttl_hours columns
  DBI::dbExecute(con, "CREATE TABLE users (
      user_id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT, role TEXT,
      password_hash TEXT NOT NULL, pushover_user_key_enc TEXT, profile TEXT, created_at DOUBLE)")
  DBI::dbDisconnect(con, shutdown = TRUE)

  add_user(dbf, email = "legacy@example.org", password = "S3cr3t!")
  con <- db_connect(dbf)
  cols <- DBI::dbGetQuery(con, "PRAGMA table_info('users')")$name
  DBI::dbDisconnect(con, shutdown = TRUE)
  expect_true(all(c("twofa_enabled", "device_ttl_hours") %in% cols))
  expect_true(check_credentials_local(dbf)("legacy@example.org", "S3cr3t!")$twofa_enabled)
})

test_that("device tokens are validated and expire", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- seed_db()
  con <- db_connect(dbf)
  on.exit(DBI::dbDisconnect(con, shutdown = TRUE), add = TRUE)
  uid <- db_get_user(con, "sergio@example.org")$user_id

  tok <- db_add_device(con, uid, ttl_hours = 24)
  expect_identical(db_check_device(con, tok), uid)

  db_remove_device(con, tok)
  expect_null(db_check_device(con, tok))

  expired <- db_add_device(con, uid, ttl_hours = -1)
  expect_null(db_check_device(con, expired))
})

test_that("db_connect() keeps duckdb >= 2.0 away from the shared ~/.duckdb", {
  skip_if_no_db()
  dbf <- tempfile(fileext = ".duckdb")
  # no storage/extension advisory messages on connect
  expect_silent(con <- db_connect(dbf))
  on.exit(DBI::dbDisconnect(con, shutdown = TRUE), add = TRUE)
  expect_true(DBI::dbIsValid(con))
  expect_identical(DBI::dbGetQuery(con, "SELECT 42 AS x")$x, 42L)
})

test_that("expired device tokens are purged when a device is added or checked", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- seed_db()
  con <- db_connect(dbf)
  on.exit(DBI::dbDisconnect(con, shutdown = TRUE), add = TRUE)
  uid <- db_get_user(con, "sergio@example.org")$user_id
  n_dev <- function() DBI::dbGetQuery(con, "SELECT count(*) n FROM device_tokens")$n

  old1 <- db_add_device(con, uid, 24); old2 <- db_add_device(con, uid, 24)
  DBI::dbExecute(con, "UPDATE device_tokens SET expires_at = 1")      # both expired
  live <- db_add_device(con, uid, 24)                                  # add purges
  expect_equal(n_dev(), 1)

  DBI::dbExecute(con, "UPDATE device_tokens SET expires_at = 1")
  db_check_device(con, "some-other-token")                             # login check purges
  expect_equal(n_dev(), 0)
})

test_that("add_user() normalizes emails and refuses case-only duplicates", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- tempfile(fileext = ".duckdb")
  create_user_db(dbf)
  add_user(dbf, email = "  Ana.Lopez@Example.ORG ", password = "S3cr3t!")
  expect_identical(get_user(dbf, "ana.lopez@example.org")$email, "ana.lopez@example.org")
  expect_error(add_user(dbf, email = "ANA.LOPEZ@example.org", password = "x"), "already exists")
  expect_error(add_user(dbf, email = "  ", password = "x"), "non-empty")
  expect_true(check_credentials_local(dbf)("Ana.Lopez@example.org", "S3cr3t!")$result)
})

test_that("send_2fa() reports why Pushover failed, without secrets", {
  skip_if_no_db()
  skip_if_not_installed("pushoverr")
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- seed_db()                                   # pushover key "K"
  add_user(dbf, email = "nokey@example.org", password = "x")
  uid <- get_user(dbf, "sergio@example.org")$user_id
  set_twofa(dbf, uid, "USERKEY-12345")
  local_mocked_bindings(pushover = function(...) {
    stop("HTTP 400: application token APPTOKEN-999 is invalid for user USERKEY-12345")
  }, .package = "pushoverr")

  expect_warning(ok <- send_2fa(dbf, uid, "123456", "APPTOKEN-999"),
                 "could not deliver the 2FA code to sergio@example.org: HTTP 400")
  expect_false(ok)
  w <- tryCatch(send_2fa(dbf, uid, "123456", "APPTOKEN-999"), warning = conditionMessage)
  expect_false(grepl("APPTOKEN-999|USERKEY-12345", w))
  expect_match(w, "<redacted>", fixed = TRUE)

  expect_warning(send_2fa(dbf, get_user(dbf, "nokey@example.org")$user_id, "1", "t"),
                 "has no Pushover key")
  expect_warning(send_2fa(dbf, "no-such-id", "1", "t"), "unknown user")
})

test_that("send_2fa() upgrades a legacy key after a successful send", {
  skip_if_no_db()
  skip_if_not_installed("pushoverr")
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- seed_db()
  uid <- get_user(dbf, "sergio@example.org")$user_id
  key <- openssl::sha256(charToRaw("test-master-key-123")); iv <- openssl::rand_bytes(16)
  legacy <- paste(openssl::base64_encode(iv),
                  openssl::base64_encode(openssl::aes_cbc_encrypt(charToRaw("uLegacy-1"), key = key, iv = iv)),
                  sep = ":")
  stored <- function() with_con(dbf, function(con) DBI::dbGetQuery(con,
    "SELECT pushover_user_key_enc AS k FROM users WHERE user_id = ?", params = list(uid))$k)
  with_con(dbf, function(con) DBI::dbExecute(con,
    "UPDATE users SET pushover_user_key_enc = ? WHERE user_id = ?", params = list(legacy, uid)))

  sent_to <- NULL
  local_mocked_bindings(pushover = function(..., user) { sent_to <<- user; invisible(NULL) },
                        .package = "pushoverr")
  expect_true(send_2fa(dbf, uid, "123456", "APP"))
  expect_identical(sent_to, "uLegacy-1")
  expect_false(is_legacy_secret(stored()))
  expect_identical(decrypt_secret(stored()), "uLegacy-1")

  # a key that cannot be decrypted (other master key) -> warning, no send
  withr::local_envvar(AUTHLAS_KEY = "another-key")
  sent_to <- NULL
  expect_warning(ok <- send_2fa(dbf, uid, "123456", "APP"), "code not sent to sergio@example.org")
  expect_false(ok); expect_null(sent_to)
})
