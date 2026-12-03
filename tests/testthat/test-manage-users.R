skip_if_no_db <- function() {
  skip_if_not_installed("duckdb")
  skip_if_not_installed("DBI")
  skip_if_not_installed("sodium")
  skip_if_not_installed("openssl")
}

users_db <- function() {
  dbf <- tempfile(fileext = ".duckdb")
  create_user_db(dbf)
  add_user(dbf, email = "ana@example.org", password = "S3cr3t!", pushover_user_key = "KEY-ANA",
           name = "Ana", role = "user", profile = list(lab = "Genomics"))
  add_user(dbf, email = "bob@example.org", password = "S3cr3t!", twofa_enabled = FALSE)
  dbf
}

test_that("get_user() returns public data by email or user_id, never secrets", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- users_db()
  u <- get_user(dbf, "ANA@example.org ")
  expect_identical(u$email, "ana@example.org")
  expect_identical(u$name, "Ana")
  expect_identical(u$profile$lab, "Genomics")
  expect_true(u$twofa_enabled)
  expect_true(u$has_pushover_key)
  expect_false(any(grepl("hash|pushover_user_key", names(u))))
  expect_identical(get_user(dbf, u$user_id)$email, "ana@example.org")
  expect_null(get_user(dbf, "nobody@example.org"))
  expect_false(get_user(dbf, "bob@example.org")$has_pushover_key)
})

test_that("set_password() changes the password, lifts lockouts and revokes sessions", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- users_db()
  uid <- get_user(dbf, "ana@example.org")$user_id
  keep <- .tok$generate(); other <- .tok$generate()
  .tok$add(keep, list(user = "ana@example.org", user_id = uid))
  .tok$add(other, list(user = "ana@example.org", user_id = uid))
  with_con(dbf, function(con) db_login_failure(con, "ana@example.org", 1, 900))   # locked

  expect_identical(set_password(dbf, "ana@example.org", "N3w-secret", except = keep), uid)
  chk <- check_credentials_local(dbf)
  expect_false(chk("ana@example.org", "S3cr3t!")$result)
  expect_true(chk("ana@example.org", "N3w-secret")$result)
  expect_true(is.na(with_con(dbf, function(con) db_login_locked_until(con, "ana@example.org"))))
  expect_true(.tok$is_valid_server(keep))
  expect_false(.tok$is_valid_server(other))

  set_password(dbf, uid, "Third-one", revoke = FALSE)
  expect_true(.tok$is_valid_server(keep))
  .tok$remove(keep)
  expect_error(set_password(dbf, "ana@example.org", ""), "non-empty")
  expect_error(set_password(dbf, "nobody@example.org", "x"), "User not found")
})

test_that("set_role() and set_twofa() update the user", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- users_db()
  set_role(dbf, "bob@example.org", "admin")
  expect_identical(get_user(dbf, "bob@example.org")$role, "admin")
  expect_error(set_role(dbf, "bob@example.org", NA), "single string")

  set_twofa(dbf, "bob@example.org", "KEY-BOB")
  bob <- get_user(dbf, "bob@example.org")
  expect_true(bob$twofa_enabled && bob$has_pushover_key)
  key <- with_con(dbf, function(con) db_get_user(con, "bob@example.org"))$pushover_user_key_enc
  expect_false(identical(key, "KEY-BOB"))                    # stored encrypted
  expect_identical(decrypt_secret(key), "KEY-BOB")

  with_con(dbf, function(con) db_set_twofa(con, bob$user_id, "hash"))
  set_twofa(dbf, "bob@example.org", NULL)
  bob <- get_user(dbf, "bob@example.org")
  expect_false(bob$twofa_enabled || bob$has_pushover_key)
  expect_null(with_con(dbf, function(con) db_get_twofa(con, bob$user_id)))
  expect_error(set_twofa(dbf, "bob@example.org", ""), "non-empty")
})

test_that("count_devices() counts live devices and forget_devices() deletes them", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- users_db()
  uid <- get_user(dbf, "ana@example.org")$user_id
  with_con(dbf, function(con) { db_add_device(con, uid, 24); db_add_device(con, uid, 24) })
  expect_identical(count_devices(dbf, "ana@example.org"), 2L)
  with_con(dbf, function(con) {
    DBI::dbExecute(con, "UPDATE device_tokens SET expires_at = 1 WHERE device_token IN
                           (SELECT device_token FROM device_tokens LIMIT 1)")
  })
  expect_identical(count_devices(dbf, uid), 1L)
  expect_identical(forget_devices(dbf, "ana@example.org"), 2L)
  expect_identical(count_devices(dbf, "ana@example.org"), 0L)
})

test_that("delete_user() removes the user, their data and their sessions", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- users_db()
  uid <- get_user(dbf, "ana@example.org")$user_id
  with_con(dbf, function(con) {
    db_add_device(con, uid, 24); db_set_twofa(con, uid, "h"); db_record_send(con, uid)
    db_login_failure(con, "ana@example.org", 5, 900)
  })
  token <- .tok$generate()
  .tok$add(token, list(user = "ana@example.org", user_id = uid))

  expect_true(delete_user(dbf, "ana@example.org"))
  expect_null(get_user(dbf, uid))
  expect_false(.tok$is_valid_server(token))
  con <- db_connect(dbf)
  on.exit(DBI::dbDisconnect(con, shutdown = TRUE), add = TRUE)
  for (tb in c("device_tokens", "twofa_codes", "twofa_sends")) {
    expect_equal(DBI::dbGetQuery(con, sprintf("SELECT count(*) n FROM %s WHERE user_id = ?", tb),
                                 params = list(uid))$n, 0, info = tb)
  }
  expect_equal(DBI::dbGetQuery(con, "SELECT count(*) n FROM login_attempts")$n, 0)
  expect_identical(get_user(dbf, "bob@example.org")$email, "bob@example.org")   # others untouched
  expect_false(delete_user(dbf, "ana@example.org"))
})

test_that("set_user_settings() takes a user_id or an email and returns the user_id", {
  skip_if_not_installed("duckdb"); skip_if_not_installed("sodium")
  db <- tempfile(fileext = ".duckdb"); on.exit(unlink(db), add = TRUE)
  create_user_db(db)
  uid <- add_user(db, "Ana@Example.org", "pw")
  expect_identical(set_user_settings(db, uid, twofa_enabled = FALSE), uid)
  expect_false(get_user(db, uid)$twofa_enabled)
  expect_invisible(set_user_settings(db, "ANA@example.org", device_ttl_hours = 12))
  expect_equal(get_user(db, uid)$device_ttl_hours, 12)
  set_user_settings(db, uid, device_ttl_hours = NA)
  expect_true(is.na(get_user(db, uid)$device_ttl_hours))
  expect_error(set_user_settings(db, "nobody@example.org", twofa_enabled = TRUE), "User not found")
  expect_error(set_user_settings(db, uid, email = "x"), "`user` only")
})

test_that("set_user_settings(email = ) still works, with one deprecation warning", {
  skip_if_not_installed("duckdb"); skip_if_not_installed("sodium")
  db <- tempfile(fileext = ".duckdb"); on.exit(unlink(db), add = TRUE)
  create_user_db(db)
  uid <- add_user(db, "bea@example.org", "pw")
  old <- .authlas_state$deprecations
  on.exit(.authlas_state$deprecations <- old, add = TRUE)
  .authlas_state$deprecations <- NULL
  expect_warning(res <- set_user_settings(db, email = "bea@example.org", twofa_enabled = FALSE),
                 "deprecated")
  expect_identical(res, uid)
  expect_false(get_user(db, uid)$twofa_enabled)
  expect_no_warning(set_user_settings(db, email = "bea@example.org", twofa_enabled = TRUE))
  expect_true(get_user(db, uid)$twofa_enabled)
})

test_that("list_users() lists public data, ordered by name, never secrets", {
  skip_if_not_installed("duckdb"); skip_if_not_installed("sodium"); skip_if_not_installed("openssl")
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  db <- tempfile(fileext = ".duckdb"); on.exit(unlink(db), add = TRUE)
  create_user_db(db)
  cols <- c("user_id", "email", "name", "role", "twofa_enabled", "device_ttl_hours",
            "has_pushover_key", "created_at")
  empty <- list_users(db)
  expect_s3_class(empty, "data.frame")
  expect_identical(nrow(empty), 0L)
  expect_identical(names(empty), cols)
  expect_identical(vapply(empty, class, ""),
                   c(user_id = "character", email = "character", name = "character",
                     role = "character", twofa_enabled = "logical", device_ttl_hours = "numeric",
                     has_pushover_key = "logical", created_at = "numeric"))

  u1 <- add_user(db, "zoe@example.org", "pw", name = "alba", role = "Admin", pushover_user_key = "k1")
  u2 <- add_user(db, "bruno@example.org", "pw", role = "user", twofa_enabled = FALSE, device_ttl_hours = 8)
  u3 <- add_user(db, "carla@example.org", "pw", name = "Carla", role = "admin")
  with_con(db, function(con) DBI::dbExecute(con, "UPDATE users SET twofa_enabled = NULL WHERE user_id = ?",
                                            params = list(u3)))
  all <- list_users(db)
  expect_identical(names(all), cols)
  expect_identical(all$email, c("zoe@example.org", "bruno@example.org", "carla@example.org"))  # alba, bruno, Carla
  expect_identical(all$name, c("alba", NA, "Carla"))
  expect_identical(all$twofa_enabled, c(TRUE, FALSE, TRUE))       # NULL in the database = TRUE
  expect_identical(all$device_ttl_hours, c(NA, 8, NA))
  expect_identical(all$has_pushover_key, c(TRUE, FALSE, FALSE))
  expect_true(all(all$created_at > 0))
  expect_identical(get_user(db, u2)$twofa_enabled, all$twofa_enabled[2])

  admins <- list_users(db, role = "ADMIN")
  expect_identical(admins$user_id, c(u1, u3))
  expect_identical(nrow(list_users(db, role = "nobody")), 0L)
  expect_error(list_users(db, role = c("a", "b")), "single string")
})

test_that("set_name() changes or removes the display name", {
  skip_if_not_installed("duckdb"); skip_if_not_installed("sodium")
  db <- tempfile(fileext = ".duckdb"); on.exit(unlink(db), add = TRUE)
  create_user_db(db)
  uid <- add_user(db, "ana@example.org", "S3cr3t!", name = "Ana", twofa_enabled = FALSE)
  expect_invisible(res <- set_name(db, "ANA@example.org", "  Ana López  "))
  expect_identical(res, uid)
  expect_identical(get_user(db, uid)$name, "Ana López")
  expect_identical(check_credentials_local(db)("ana@example.org", "S3cr3t!")$user_info$name,
                   "Ana López")
  for (empty in list(NULL, NA, "", "   ")) {
    set_name(db, uid, "x")
    set_name(db, uid, empty)
    expect_null(get_user(db, uid)$name)
  }
  # without a name the login uses the email, as before
  expect_identical(check_credentials_local(db)("ana@example.org", "S3cr3t!")$user_info$name,
                   "ana@example.org")
  expect_error(set_name(db, "nobody@example.org", "X"), "User not found")
  expect_error(set_name(db, uid, c("a", "b")), "single string")
  expect_error(set_name(db, uid, 3), "single string")
})

test_that("get_pushover_key() decrypts the key, NULL without one", {
  skip_if_not_installed("duckdb"); skip_if_not_installed("sodium"); skip_if_not_installed("openssl")
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  db <- tempfile(fileext = ".duckdb"); on.exit(unlink(db), add = TRUE)
  create_user_db(db)
  uid <- add_user(db, "ana@example.org", "pw", pushover_user_key = "uQiRzpo4DXghDmr9QzzfQu27cmVRsG")
  add_user(db, "bea@example.org", "pw", twofa_enabled = FALSE)
  expect_identical(get_pushover_key(db, "ANA@example.org"), "uQiRzpo4DXghDmr9QzzfQu27cmVRsG")
  expect_identical(get_pushover_key(db, uid), "uQiRzpo4DXghDmr9QzzfQu27cmVRsG")
  expect_null(get_pushover_key(db, "bea@example.org"))
  expect_error(get_pushover_key(db, "nobody@example.org"), "User not found")

  # another master key: decrypt_secret()'s error, without the secret
  withr::local_envvar(AUTHLAS_KEY = "another-key")
  err <- tryCatch(get_pushover_key(db, uid), error = conditionMessage)
  expect_match(err, "AUTHLAS_KEY")
  expect_false(grepl("uQiRzpo4", err, fixed = TRUE))
})

test_that("get_pushover_key() upgrades a legacy key, and refuses garbage", {
  skip_if_not_installed("duckdb"); skip_if_not_installed("sodium"); skip_if_not_installed("openssl")
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  db <- tempfile(fileext = ".duckdb"); on.exit(unlink(db), add = TRUE)
  create_user_db(db)
  uid <- add_user(db, "ana@example.org", "pw", pushover_user_key = "x")
  key <- openssl::sha256(charToRaw("test-master-key-123")); iv <- openssl::rand_bytes(16)
  legacy <- paste(openssl::base64_encode(iv),
                  openssl::base64_encode(openssl::aes_cbc_encrypt(charToRaw("uLegacyKey123"), key = key, iv = iv)),
                  sep = ":")
  stored <- function() with_con(db, function(con) DBI::dbGetQuery(con,
    "SELECT pushover_user_key_enc AS k FROM users WHERE user_id = ?", params = list(uid))$k)
  with_con(db, function(con) DBI::dbExecute(con,
    "UPDATE users SET pushover_user_key_enc = ? WHERE user_id = ?", params = list(legacy, uid)))

  # with a wrong key the legacy value is refused and left untouched
  withr::with_envvar(c(AUTHLAS_KEY = "another-key"),
                     expect_error(get_pushover_key(db, uid), "Could not decrypt"))
  expect_identical(stored(), legacy)

  expect_identical(get_pushover_key(db, uid), "uLegacyKey123")
  expect_false(is_legacy_secret(stored()))
  expect_identical(decrypt_secret(stored()), "uLegacyKey123")
})
