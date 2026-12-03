skip_if_no_pw_db <- function() {
  skip_if_not_installed("duckdb"); skip_if_not_installed("sodium"); skip_if_not_installed("DBI")
}

pw_db <- function(env = parent.frame()) {
  db <- tempfile(fileext = ".duckdb")
  withr::defer(unlink(db), envir = env)
  create_user_db(db)
  db
}

test_that("check_password() verifies by user_id or email", {
  skip_if_no_pw_db()
  db <- pw_db()
  uid <- add_user(db, "ana@example.org", "S3cr3t!")
  expect_true(check_password(db, uid, "S3cr3t!"))
  expect_true(check_password(db, "ANA@example.org", "S3cr3t!"))
  expect_false(check_password(db, uid, "wrong"))
  expect_null(attr(check_password(db, uid, "wrong"), "locked_minutes"))
  expect_false(check_password(db, uid, NA))
  expect_false(check_password(db, uid, NULL))
  expect_false(check_password(db, "nobody@example.org", "S3cr3t!"))
  expect_false(check_password(db, "no-such-id", "S3cr3t!"))
})

test_that("an unknown user is verified against the dummy hash", {
  skip_if_no_pw_db()
  db <- pw_db()
  add_user(db, "ana@example.org", "S3cr3t!")
  calls <- 0L
  real <- verify_password
  local_mocked_bindings(verify_password = function(password, hash) {
    calls <<- calls + 1L
    real(password, hash)
  })
  check_password(db, "nobody@example.org", "x")
  expect_identical(calls, 1L)
})

test_that("failures share the login counter and lock the email", {
  skip_if_no_pw_db()
  db <- pw_db()
  uid <- add_user(db, "ana@example.org", "S3cr3t!", twofa_enabled = FALSE)
  for (i in 1:2) expect_false(check_password(db, uid, "wrong", max_failures = 3))
  res <- check_password(db, uid, "wrong", max_failures = 3)          # 3rd: locks
  expect_false(res)
  expect_identical(attr(res, "locked_minutes"), 15L)
  # while locked: FALSE without checking, even with the right password
  local_mocked_bindings(verify_password = function(...) stop("must not verify"))
  res <- check_password(db, "ana@example.org", "S3cr3t!")
  expect_false(res)
  expect_true(attr(res, "locked_minutes") >= 1L)
  # the same row that the login uses
  locked <- with_con(db, function(con) db_login_locked_until(con, "ana@example.org"))
  expect_false(is.na(locked))
  # lockout = FALSE only checks
  local_mocked_bindings(verify_password = function(password, hash) sodium::password_verify(hash, password))
  expect_true(check_password(db, uid, "S3cr3t!", lockout = FALSE))
})

test_that("a right password clears the failures", {
  skip_if_no_pw_db()
  db <- pw_db()
  uid <- add_user(db, "ana@example.org", "S3cr3t!")
  for (i in 1:2) check_password(db, uid, "wrong", max_failures = 3)
  expect_true(check_password(db, uid, "S3cr3t!", max_failures = 3))
  for (i in 1:2) expect_null(attr(check_password(db, uid, "wrong", max_failures = 3), "locked_minutes"))
  expect_false(is.null(attr(check_password(db, uid, "wrong", max_failures = 3), "locked_minutes")))
})

test_that("failures in check_password() lock the login screen too", {
  skip_if_no_pw_db()
  db <- pw_db()
  uid <- add_user(db, "ana@example.org", "S3cr3t!", twofa_enabled = FALSE)
  for (i in 1:5) check_password(db, uid, "wrong")
  testServer(function(input, output, session) {
    session$userData$auth <- secure_server_local(check_credentials_local(db), db = db, timeout = 0)
  }, {
    session$setInputs(sm_email = "ana@example.org", sm_password = "S3cr3t!")
    session$setInputs(sm_login = 1)
    expect_match(output$sm_login_error, "Demasiados intentos")
  })
})

test_that("lockout = FALSE neither counts nor clears", {
  skip_if_no_pw_db()
  db <- pw_db()
  uid <- add_user(db, "ana@example.org", "S3cr3t!")
  for (i in 1:10) expect_false(check_password(db, uid, "wrong", lockout = FALSE, max_failures = 3))
  n <- with_con(db, function(con) DBI::dbGetQuery(con, "SELECT count(*) AS n FROM login_attempts")$n)
  expect_equal(n, 0)
})
