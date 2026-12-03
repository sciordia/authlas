skip_if_no_db <- function() {
  skip_if_not_installed("duckdb")
  skip_if_not_installed("DBI")
  skip_if_not_installed("sodium")
  skip_if_not_installed("openssl")
}

throttle_db <- function() {
  dbf <- tempfile(fileext = ".duckdb")
  create_user_db(dbf)
  add_user(dbf, email = "direct@example.org", password = "S3cr3t!", twofa_enabled = FALSE)
  dbf
}

throttle_server <- function(dbf, ...) {
  function(input, output, session) {
    session$userData$auth <- secure_server_local(
      check_credentials = check_credentials_local(dbf),
      db = dbf, pushover_app_token = "t", timeout = 0, ...
    )
  }
}

test_that("unknown emails are verified against a dummy hash and get the same answer", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- throttle_db()
  calls <- 0L
  local_mocked_bindings(verify_password = function(password, hash) {
    calls <<- calls + 1L
    FALSE
  })
  chk <- check_credentials_local(dbf)
  unknown <- chk("nobody@example.org", "x")
  expect_identical(calls, 1L)                       # same Argon2id work as a real user
  wrong <- chk("direct@example.org", "x")
  expect_identical(calls, 2L)
  expect_identical(unknown, wrong)
  expect_false(chk(NULL, NULL)$result)              # tolerant of missing input
})

test_that("too many failures for one email lock it, across sessions", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- throttle_db()

  testServer(throttle_server(dbf, max_login_failures = 3, lockout_minutes = 15), {
    session$setInputs(shinymanager_device = "", sm_email = "Direct@Example.org ",
                      sm_password = "bad")
    session$setInputs(sm_login = 1)
    expect_identical(output$sm_login_error, local_messages()$invalid_credentials)
    session$setInputs(sm_login = 2)
    session$setInputs(sm_login = 3)                  # 3rd failure locks
    expect_match(output$sm_login_error, "Espera 15 minutos")
  })

  # a fresh session (e.g. a reload) is still locked, even with the right password,
  # and the password is not even checked
  checked <- FALSE
  chk <- function(user, password) { checked <<- TRUE; check_credentials_local(dbf)(user, password) }
  srv <- function(input, output, session) {
    session$userData$auth <- secure_server_local(chk, db = dbf, timeout = 0,
                                                 max_login_failures = 3)
  }
  testServer(srv, {
    session$setInputs(shinymanager_device = "", sm_email = "direct@example.org",
                      sm_password = "S3cr3t!")
    session$setInputs(sm_login = 1)
    expect_false(session$userData$auth$result)
    expect_match(output$sm_login_error, "Demasiados intentos de acceso")
  })
  expect_false(checked)

  # once the lock expires the right password works and clears the counter
  con <- db_connect(dbf)
  DBI::dbExecute(con, "UPDATE login_attempts SET locked_until = 1")
  DBI::dbDisconnect(con, shutdown = TRUE)
  testServer(throttle_server(dbf, max_login_failures = 3), {
    session$setInputs(shinymanager_device = "", sm_email = "direct@example.org",
                      sm_password = "S3cr3t!")
    session$setInputs(sm_login = 1)
    expect_true(session$userData$auth$result)
  })
  con <- db_connect(dbf)
  expect_equal(DBI::dbGetQuery(con, "SELECT count(*) n FROM login_attempts")$n, 0)
  DBI::dbDisconnect(con, shutdown = TRUE)
})

test_that("a session spraying different emails gets locked too", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- throttle_db()
  testServer(throttle_server(dbf, max_login_failures = 3), {
    session$setInputs(shinymanager_device = "", sm_password = "bad")
    for (i in 1:3) {
      session$setInputs(sm_email = sprintf("user%d@example.org", i), sm_login = i)
    }
    expect_match(output$sm_login_error, "Demasiados intentos de acceso")
    # the right credentials are refused while the session is locked
    session$setInputs(sm_email = "direct@example.org", sm_password = "S3cr3t!", sm_login = 4)
    expect_false(session$userData$auth$result)
  })
})

test_that("throttling can be disabled", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- throttle_db()
  testServer(throttle_server(dbf, max_login_failures = Inf), {
    session$setInputs(shinymanager_device = "", sm_email = "direct@example.org",
                      sm_password = "bad")
    for (i in 1:6) session$setInputs(sm_login = i)
    session$setInputs(sm_password = "S3cr3t!", sm_login = 7)
    expect_true(session$userData$auth$result)
  })
})

test_that("old databases gain the login_attempts table automatically", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- throttle_db()
  con <- db_connect(dbf)
  DBI::dbExecute(con, "DROP TABLE login_attempts")   # as created by authlas <= 0.5
  DBI::dbDisconnect(con, shutdown = TRUE)
  .authlas_state$migrated <- setdiff(.authlas_state$migrated, db_key(dbf))   # new process
  testServer(throttle_server(dbf), {
    session$setInputs(shinymanager_device = "", sm_email = "direct@example.org",
                      sm_password = "bad")
    session$setInputs(sm_login = 1)
    expect_identical(output$sm_login_error, local_messages()$invalid_credentials)
  })
})
