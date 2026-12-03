skip_if_no_db <- function() {
  skip_if_not_installed("duckdb")
  skip_if_not_installed("DBI")
  skip_if_not_installed("sodium")
  skip_if_not_installed("openssl")
}

limits_db <- function() {
  dbf <- tempfile(fileext = ".duckdb")
  create_user_db(dbf)
  add_user(dbf, email = "sergio@example.org", password = "S3cr3t!", pushover_user_key = "K")
  dbf
}

limits_server <- function(dbf, ...) {
  function(input, output, session) {
    session$userData$auth <- secure_server_local(
      check_credentials = check_credentials_local(dbf),
      db = dbf, pushover_app_token = "t", timeout = 0, ...
    )
  }
}

login <- function(session, n = 1) {
  session$setInputs(sm_email = "sergio@example.org", sm_password = "S3cr3t!")
  session$setInputs(sm_login = n)
}

test_that("resends are capped per login attempt", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  sends <- 0L
  local_mocked_bindings(send_2fa = function(...) { sends <<- sends + 1L; TRUE })
  dbf <- limits_db()

  testServer(limits_server(dbf, max_resends = 2, max_sends = 10), {
    session$setInputs(shinymanager_device = "")
    login(session)
    expect_equal(output$sm_stage, "twofa")
    session$setInputs(sm_2fa_resend = 1)
    session$setInputs(sm_2fa_resend = 2)
    expect_equal(output$sm_stage, "twofa")
    expect_identical(sends, 3L)
    session$setInputs(sm_2fa_resend = 3)               # one too many
    expect_identical(sends, 3L)                         # nothing sent
    expect_equal(output$sm_stage, "login")
    expect_identical(output$sm_login_error, local_messages()$too_many_attempts)

    # a new login starts a new resend budget
    login(session, 2)
    expect_equal(output$sm_stage, "twofa")
    session$setInputs(sm_2fa_resend = 4)
    expect_equal(output$sm_stage, "twofa")
  })
})

test_that("codes per user are capped within a time window, across sessions", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  sends <- 0L
  local_mocked_bindings(send_2fa = function(...) { sends <<- sends + 1L; TRUE })
  dbf <- limits_db()

  testServer(limits_server(dbf, max_sends = 2, send_window_minutes = 15), {
    session$setInputs(shinymanager_device = "")
    login(session)                                      # send 1
    session$setInputs(sm_2fa_resend = 1)                # send 2
    session$setInputs(sm_2fa_resend = 2)                # limit reached
    expect_identical(sends, 2L)
    expect_equal(output$sm_stage, "login")
    expect_match(output$sm_login_error, "Espera 15 minutos")
  })

  testServer(limits_server(dbf, max_sends = 2, send_window_minutes = 15), {
    session$setInputs(shinymanager_device = "")
    login(session)                                      # still limited in a new session
    expect_identical(sends, 2L)
    expect_equal(output$sm_stage, "login")
    expect_match(output$sm_login_error, "Demasiados intentos de acceso")
  })

  # once the window has passed, codes flow again
  con <- db_connect(dbf)
  DBI::dbExecute(con, "UPDATE twofa_sends SET sent_at = sent_at - 3600")
  DBI::dbDisconnect(con, shutdown = TRUE)
  testServer(limits_server(dbf, max_sends = 2, send_window_minutes = 15), {
    session$setInputs(shinymanager_device = "")
    login(session)
    expect_equal(output$sm_stage, "twofa")
  })
  expect_identical(sends, 3L)
})

test_that("failed deliveries do not count towards the window", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  local_mocked_bindings(send_2fa = function(...) FALSE)
  dbf <- limits_db()
  testServer(limits_server(dbf, max_sends = 1), {
    session$setInputs(shinymanager_device = "")
    login(session)
    expect_identical(output$sm_login_error, local_messages()$send_failed)
  })
  con <- db_connect(dbf)
  expect_equal(DBI::dbGetQuery(con, "SELECT count(*) n FROM twofa_sends")$n, 0)
  DBI::dbDisconnect(con, shutdown = TRUE)
})
