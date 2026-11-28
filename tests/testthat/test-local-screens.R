skip_if_no_mui <- function() skip_if_not_installed("muiMaterial")

page_html <- function(app_ui) {
  as.character(htmltools::renderTags(app_ui(list(QUERY_STRING = "")))$html)
}

test_that("local_messages() returns defaults and validates overrides", {
  m <- local_messages()
  expect_true(all(c("invalid_credentials", "wrong_code_many", "pushover_message") %in% names(m)))
  expect_match(m$too_many_attempts, "Demasiados intentos")

  m2 <- local_messages(invalid_credentials = "Bad login")
  expect_identical(m2$invalid_credentials, "Bad login")
  expect_identical(m2$send_failed, m$send_failed)
  expect_identical(local_messages(list(invalid_credentials = "x"))$invalid_credentials, "x")

  expect_error(local_messages(invalid_credential = "typo"), "Unknown message")
  expect_error(local_messages("unnamed"), "named")
  expect_error(local_messages(code_expired = 1), "single strings")
  expect_error(local_messages(pushover_message = "no code"), "%s")
})

test_that("fill_msg() substitutes placeholders and tolerates their absence", {
  expect_identical(fill_msg("Quedan %d", "%d", 2), "Quedan 2")
  expect_identical(fill_msg("Sin hueco", "%d", 2), "Sin hueco")
})

test_that("default screens keep every required id", {
  skip_if_no_mui()
  html <- page_html(secure_app_local(ui = htmltools::div("app")))
  for (id in c(login_required_ids, twofa_required_ids, "sm-2fa-timer")) {
    expect_match(html, id, fixed = TRUE, info = id)
  }
  deps <- htmltools::findDependencies(secure_app_local(ui = htmltools::div("app"))(list(QUERY_STRING = "")))
  auth <- Filter(function(d) identical(d$name, "authlas-auth"), deps)[[1]]
  expect_true(all(c("device-cookie.js", "twofa.js", "login-submit.js") %in% unlist(auth$script)))
})

test_that("default screen texts are configurable", {
  skip_if_no_mui()
  html <- as.character(htmltools::renderTags(
    local_login_ui(title = "Sign in", password_label = "Password", cancel_label = NULL)
  )$html)
  expect_match(html, "Sign in", fixed = TRUE)
  expect_match(html, "Password", fixed = TRUE)
  expect_false(grepl("sm_cancel", html, fixed = TRUE))

  timer <- as.character(local_twofa_timer(45, "Expires in %s seconds"))
  expect_match(timer, "Expires in", fixed = TRUE)
  expect_match(timer, 'data-window="45"', fixed = TRUE)
  expect_match(timer, "seconds", fixed = TRUE)
})

test_that("secure_app_local() renders custom login/2FA screens", {
  skip_if_no_mui()
  login <- local_centered(
    htmltools::h1("Mi acceso propio"),
    muiMaterial::TextField.shinyInput("sm_email", label = "Correo"),
    muiMaterial::TextField.shinyInput("sm_password", label = "Clave", type = "password"),
    muiMaterial::Button.shinyInput("sm_login", "Entrar"),
    shiny::textOutput("sm_login_error")
  )
  seen <- NULL
  twofa <- function(seconds) {
    seen <<- seconds
    local_centered(
      htmltools::h1("Mi 2FA propio"),
      local_twofa_cells(),
      local_twofa_timer(seconds),
      shiny::textOutput("sm_twofa_error"),
      muiMaterial::Button.shinyInput("sm_2fa_submit", "OK")
    )
  }
  app <- expect_silent(secure_app_local(ui = htmltools::div("app"), twofa_window = 60,
                                        login_ui = login, twofa_ui = twofa))
  html <- page_html(app)
  expect_match(html, "Mi acceso propio", fixed = TRUE)
  expect_match(html, "Mi 2FA propio", fixed = TRUE)
  expect_false(grepl("Verificaci", html, fixed = TRUE))   # default 2FA not rendered
  expect_identical(seen, 60)

  # a function with no arguments is accepted too
  html2 <- page_html(secure_app_local(ui = htmltools::div("app"), login_ui = function() login))
  expect_match(html2, "Mi acceso propio", fixed = TRUE)
})

test_that("a custom screen missing required ids triggers a warning", {
  skip_if_no_mui()
  bad <- local_centered(muiMaterial::TextField.shinyInput("sm_email", label = "Correo"))
  expect_warning(secure_app_local(ui = htmltools::div("app"), login_ui = bad),
                 "sm_password, sm_login, sm_login_error")
  expect_warning(secure_app_local(ui = htmltools::div("app"),
                                  twofa_ui = htmltools::div("nada")),
                 "sm_2fa_1")
})

test_that("device-cookie.js handlers take exactly one argument (Shiny requirement)", {
  js <- readLines(system.file("assets", "device-cookie.js", package = "authlas"))
  handlers <- grep("addCustomMessageHandler", js, value = TRUE)
  expect_length(handlers, 2)
  expect_true(all(grepl("function \\(msg\\)", handlers)))
})
