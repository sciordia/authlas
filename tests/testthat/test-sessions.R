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
