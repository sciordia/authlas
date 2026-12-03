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
