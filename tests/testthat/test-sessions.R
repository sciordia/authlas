# An "authenticated" session: the page was opened with `token` in the URL.
open_session_server <- function(variant = c("local", "external"), timeout = 0) {
  variant <- match.arg(variant)
  function(input, output, session) {
    session$userData$auth <- if (variant == "local") {
      secure_server_local(check_credentials = function(...) list(result = FALSE),
                          db = ":memory:", timeout = timeout)
    } else {
      secure_server_external(timeout = timeout)
    }
  }
}

mock_url_token <- function(token, env = parent.frame()) {
  closed <- new.env()
  closed$n <- 0L
  local_mocked_bindings(
    getToken = function(session = NULL) token,
    resetQueryString = function(session = NULL) invisible(NULL),
    clearQueryString = function(session = NULL) closed$n <- closed$n + 1L,
    with_con = function(x, fn) invisible(NULL),
    .env = env
  )
  closed
}

test_that("revoke_sessions() removes a user's tokens except the given ones", {
  t1 <- .tok$generate(); t2 <- .tok$generate(); t3 <- .tok$generate()
  .tok$add(t1, list(user = "a@x.org", user_id = "uid-a"))
  .tok$add(t2, list(user = "a@x.org", user_id = "uid-a"))
  .tok$add(t3, list(user = "b@x.org", user_id = "uid-b"))
  expect_identical(revoke_sessions("uid-a", except = t2), 1L)
  expect_false(.tok$is_valid_server(t1))
  expect_true(.tok$is_valid_server(t2))
  expect_true(.tok$is_valid_server(t3))
  # external variant: match by `user`
  expect_identical(revoke_sessions("b@x.org"), 1L)
  expect_false(.tok$is_valid_server(t3))
  expect_identical(revoke_sessions("nobody"), 0L)
  expect_identical(revoke_sessions(NULL), 0L)
  .tok$remove(t2)
})

for (variant in c("local", "external")) {
  test_that(paste0("revocation closes an open ", variant, " session at once"), {
    token <- .tok$generate()
    .tok$add(token, list(user = "a@x.org", user_id = "uid-rev"))
    closed <- mock_url_token(token)
    testServer(open_session_server(variant), {
      expect_identical(current_token(session), token)
      session$flushReact()
      expect_identical(closed$n, 0L)
      expect_identical(revoke_sessions("uid-rev"), 1L)
      session$flushReact()                       # no 30 s wait needed
      expect_identical(closed$n, 1L)
      expect_null(current_token(session))
    })
  })
}

test_that("a token removed by other means closes the session on the 30 s check", {
  token <- .tok$generate()
  .tok$add(token, list(user = "a@x.org", user_id = "uid-30"))
  closed <- mock_url_token(token)
  testServer(open_session_server("local"), {
    session$flushReact()
    .tok$remove(token)                           # no notification
    session$elapse(29000)
    expect_identical(closed$n, 0L)
    session$elapse(2000)
    expect_identical(closed$n, 1L)
  })
})

test_that("current_token() is NULL outside an authenticated session", {
  expect_null(current_token(NULL))
  closed <- mock_url_token(NULL)
  testServer(open_session_server("local"), {
    expect_null(current_token(session))
  })
})

test_that("the revocation signal outlives the session that created it", {
  .authlas_state$revocations <- NULL
  closed <- mock_url_token(NULL)
  testServer(open_session_server("local"), session$flushReact())   # first user ends
  testServer(open_session_server("local"), {
    expect_silent(session$flushReact())
    expect_silent(notify_revocation())
  })
})

test_that("the session token is freed when the session ends", {
  token <- .tok$generate()
  .tok$add(token, list(user = "a@x.org", user_id = "uid-end"))
  closed <- mock_url_token(token)
  testServer(open_session_server("local"), {
    expect_identical(current_token(session), token)
  })
  expect_false(.tok$is_valid_server(token))
  expect_null(.tok$get(token))
})

test_that("external keep_token sessions keep their token when they end", {
  token <- .tok$generate()
  .tok$add(token, list(user = "a@x.org"))
  closed <- mock_url_token(token)
  testServer(function(input, output, session) secure_server_external(timeout = 0, keep_token = TRUE), {
    session$flushReact()
  })
  expect_true(.tok$is_valid_server(token))
  .tok$remove(token)
})

for (variant in c("local", "external")) {
  test_that(paste0("logout(session) logs a ", variant, " session out like the button"), {
    token <- .tok$generate()
    .tok$add(token, list(user = "a@x.org", user_id = "uid-logout"))
    closed <- mock_url_token(token)
    testServer(open_session_server(variant), {
      session$flushReact()
      logout(session)
      expect_false(.tok$is_valid_server(token))
      expect_identical(closed$n, 1L)
      session$flushReact()                     # the watcher does not close it again
      expect_identical(closed$n, 1L)
    })
  })
}

test_that("logout() refuses sessions authlas does not manage", {
  expect_error(logout(NULL), "secure_server_local")
  testServer(function(input, output, session) NULL, {
    expect_error(logout(session), "secure_server_local")
  })
})

test_that("logout_button = FALSE drops the floating button", {
  skip_if_not_installed("muiMaterial")
  app_html <- function(app_fun) {
    token <- .tok$generate(); .tok$add(token, list(user = "a@x.org"))
    on.exit(.tok$remove(token))
    as.character(htmltools::renderTags(app_fun(list(QUERY_STRING = paste0("?token=", token))))$html)
  }
  for (f in list(secure_app_local, secure_app_external)) {
    expect_match(app_html(f(ui = htmltools::div("app"))), "shinymanager_logout", fixed = TRUE)
    html <- app_html(f(ui = htmltools::div("app"), logout_button = FALSE))
    expect_match(html, "app", fixed = TRUE)
    expect_false(grepl("shinymanager_logout", html, fixed = TRUE))
  }
})

# --- Warning before the inactivity timeout -----------------------------------

warning_server <- function(variant = c("local", "external"), timeout = 2, timeout_warning = 1, ...) {
  variant <- match.arg(variant)
  function(input, output, session) {
    if (variant == "local") {
      secure_server_local(check_credentials = function(...) list(result = FALSE), db = ":memory:",
                          timeout = timeout, timeout_warning = timeout_warning, ...)
    } else {
      secure_server_external(timeout = timeout, timeout_warning = timeout_warning, ...)
    }
  }
}

record_timeout_messages <- function(env = parent.frame()) {
  sent <- new.env(); sent$msgs <- list()
  local_mocked_bindings(send_timeout_message = function(session, type, msg = list()) {
    sent$msgs[[length(sent$msgs) + 1]] <- c(list(type = type), msg)
  }, .env = env)
  sent
}

test_that("the warning appears before the timeout and activity hides it", {
  token <- .tok$generate(); .tok$add(token, list(user = "a@x.org", user_id = "uid-w1"))
  on.exit(.tok$remove(token), add = TRUE)
  closed <- mock_url_token(token)
  sent <- record_timeout_messages()
  testServer(warning_server("local"), {
    session$flushReact()
    expect_length(sent$msgs, 0)                           # 2 min left: nothing yet
    .tok$set_activity(token, Sys.time() - 70)             # ~50 s left
    session$elapse(30000)
    expect_length(sent$msgs, 1)
    w <- sent$msgs[[1]]
    expect_identical(w$type, "authlas_timeout_warning")
    expect_true(w$seconds > 40 && w$seconds <= 50)
    expect_identical(w$text, local_messages()$timeout_warning)
    expect_identical(w$button, "Seguir")
    session$elapse(5000)                                  # not repeated
    expect_length(sent$msgs, 1)

    session$setInputs(.shinymanager_timeout = 1)          # "Seguir" / activity
    expect_identical(sent$msgs[[2]]$type, "authlas_timeout_hide")
    expect_true(.tok$time_left(token) > 110)
    expect_identical(closed$n, 0L)
  })
})

test_that("without activity the session closes when the countdown ends", {
  token <- .tok$generate(); .tok$add(token, list(user = "a@x.org", user_id = "uid-w2"))
  closed <- mock_url_token(token)
  sent <- record_timeout_messages()
  testServer(warning_server("local"), {
    session$flushReact()
    .tok$set_activity(token, Sys.time() - 100)            # ~20 s left
    session$elapse(30000)
    expect_identical(sent$msgs[[1]]$type, "authlas_timeout_warning")
    expect_identical(closed$n, 0L)
    .tok$set_activity(token, Sys.time() - 121)            # expired
    session$elapse(21000)                                 # the check is scheduled at the deadline
    expect_identical(closed$n, 1L)
    expect_false(.tok$is_valid_server(token))
  })
})

test_that("timeout_warning = 0 disables the warning", {
  token <- .tok$generate(); .tok$add(token, list(user = "a@x.org", user_id = "uid-w3"))
  on.exit(.tok$remove(token), add = TRUE)
  closed <- mock_url_token(token)
  sent <- record_timeout_messages()
  testServer(warning_server("local", timeout_warning = 0), {
    session$flushReact()
    .tok$set_activity(token, Sys.time() - 100)
    session$elapse(30000)
    expect_length(sent$msgs, 0)
    expect_identical(closed$n, 0L)
  })
})

test_that("the external variant warns in its language and honours messages", {
  token <- .tok$generate(); .tok$add(token, list(user = "a@x.org"))
  on.exit(.tok$remove(token), add = TRUE)
  closed <- mock_url_token(token)
  sent <- record_timeout_messages()
  testServer(warning_server("external"), {
    session$flushReact()
    .tok$set_activity(token, Sys.time() - 70)
    session$elapse(30000)
    expect_identical(sent$msgs[[1]]$text, "Your session will end in %s seconds due to inactivity.")
    expect_identical(sent$msgs[[1]]$button, "Continue")
  })
  token2 <- .tok$generate(); .tok$add(token2, list(user = "a@x.org", user_id = "uid-w4"))
  on.exit(.tok$remove(token2), add = TRUE)
  mock_url_token(token2)
  sent2 <- record_timeout_messages()
  testServer(warning_server("local", messages = list(timeout_warning = "Bye in %s s",
                                                      timeout_continue = "Stay")), {
    session$flushReact()
    .tok$set_activity(token2, Sys.time() - 70)
    session$elapse(30000)
    expect_identical(sent2$msgs[[1]]$text, "Bye in %s s")
    expect_identical(sent2$msgs[[1]]$button, "Stay")
  })
})

test_that("every language has the warning labels", {
  for (lang in c("en", "fr", "pt-BR", "es", "de", "pl", "ja", "el", "id", "zh-CN", "no")) {
    lab <- use_language(lang)$get_all()
    expect_match(lab[[TIMEOUT_WARNING_LABEL]], "%s", fixed = TRUE, info = lang)
    expect_true(nzchar(lab[["Continue"]]), info = lang)
  }
  use_language("en")
})

test_that("the warning is at most half the timeout", {
  token <- .tok$generate(); .tok$add(token, list(user = "a@x.org", user_id = "uid-w5"))
  on.exit(.tok$remove(token), add = TRUE)
  closed <- mock_url_token(token)
  sent <- record_timeout_messages()
  testServer(warning_server("local", timeout = 1, timeout_warning = 1), {
    session$flushReact()
    expect_length(sent$msgs, 0)                    # 60 s left: no warning yet
    .tok$set_activity(token, Sys.time() - 35)      # 25 s left (< 30 s)
    session$elapse(30000)
    expect_identical(sent$msgs[[1]]$type, "authlas_timeout_warning")
  })
})
