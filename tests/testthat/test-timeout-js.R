test_that("timeout.js only reports real DOM activity, throttled, on the same input", {
  js <- paste(readLines(system.file("assets", "timeout.js", package = "authlas")), collapse = "\n")
  # same input name as before (server side unchanged)
  expect_match(js, "'.shinymanager_timeout'", fixed = TRUE)
  # Shiny's internal events must not count as activity (comments may name them)
  code <- gsub("//[^\n]*", "", js)
  expect_false(grepl("shiny:inputchanged|shiny:recalculating", code))
  for (ev in c("mousedown", "mousemove", "keydown", "wheel", "scroll", "touchstart")) {
    expect_match(js, paste0("'", ev, "'"), fixed = TRUE, info = ev)
  }
  expect_match(js, "capture: true, passive: true", fixed = TRUE)
  expect_match(js, "INTERVAL_MS = 15000", fixed = TRUE)
  # no Object.assign polyfill any more
  expect_false(grepl("Object.assign", js, fixed = TRUE))
})

test_that("authlas scripts are served from versioned URLs", {
  skip_if_not_installed("muiMaterial")
  version <- as.character(utils::packageVersion("authlas"))
  for (f in list(secure_app_local, secure_app_external)) {
    token <- .tok$generate(); .tok$add(token, list(user = "a@x.org"))   # single use
    on.exit(.tok$remove(token), add = TRUE)
    deps <- htmltools::findDependencies(f(ui = htmltools::div("app"))(list(QUERY_STRING = paste0("?token=", token))))
    tdep <- Filter(function(d) d$name == "authlas-timeout", deps)
    expect_length(tdep, 1)
    expect_identical(tdep[[1]]$version, version)
    expect_null(tdep[[1]]$src$href)                       # no unversioned href
    expect_true(file.exists(file.path(tdep[[1]]$src$file, "timeout.js")))
  }
  auth <- htmltools::findDependencies(secure_app_local(ui = "x")(list(QUERY_STRING = "")))
  auth <- Filter(function(d) d$name == "authlas-auth", auth)[[1]]
  expect_null(auth$src$href)
  expect_true(all(file.exists(file.path(auth$src$file, unlist(auth$script)))))
})

test_that("timeout.js handles the warning dialog messages", {
  js <- paste(readLines(system.file("assets", "timeout.js", package = "authlas")), collapse = "\n")
  expect_match(js, "addCustomMessageHandler('authlas_timeout_warning'", fixed = TRUE)
  expect_match(js, "addCustomMessageHandler('authlas_timeout_hide'", fixed = TRUE)
  expect_match(js, "role', 'alertdialog'", fixed = TRUE)
})

test_that("the warning dialog uses classes, not inline styles", {
  js <- paste(readLines(system.file("assets", "timeout.js", package = "authlas")), collapse = "\n")
  code <- gsub("//[^\n]*", "", js)
  expect_false(grepl("cssText|\\.style\\b|setAttribute\\('style'", code))
  for (cls in c("authlas-timeout", "authlas-timeout__dialog", "authlas-timeout__text",
                "authlas-timeout__actions", "authlas-timeout__button")) {
    expect_match(code, paste0("'", cls, "'"), fixed = TRUE, info = cls)
  }
  expect_match(code, "DIALOG_ID = 'authlas-timeout-warning'", fixed = TRUE)   # id kept on the layer
  for (a in c("'aria-modal', 'true'", "'aria-labelledby', TEXT_ID", "'aria-describedby', TEXT_ID")) {
    expect_match(code, a, fixed = TRUE, info = a)
  }
  # protocol unchanged
  expect_match(code, "addCustomMessageHandler('authlas_timeout_warning'", fixed = TRUE)
  expect_match(code, "addCustomMessageHandler('authlas_timeout_hide'", fixed = TRUE)
  expect_match(code, "setInputValue('.shinymanager_timeout'", fixed = TRUE)
})

test_that("timeout.css: zero-specificity selectors and the documented variables", {
  css <- paste(readLines(system.file("assets", "timeout.css", package = "authlas")), collapse = "\n")
  rules <- gsub("(?s)/\\*.*?\\*/", "", css, perl = TRUE)           # drop comments
  selectors <- trimws(regmatches(rules, gregexpr("[^{}]+(?=\\{)", rules, perl = TRUE))[[1]])
  expect_true(length(selectors) >= 5)
  expect_true(all(grepl("^:where\\([^)]*\\)$", selectors)), info = paste(selectors, collapse = " | "))
  defaults <- c(
    "--authlas-timeout-backdrop" = "rgba(0, 0, 0, .45)",
    "--authlas-timeout-bg" = "#fff",
    "--authlas-timeout-fg" = "rgba(0, 0, 0, .87)",
    "--authlas-timeout-accent" = "#1976d2",
    "--authlas-timeout-accent-fg" = "#fff",
    "--authlas-timeout-radius" = "4px",
    "--authlas-timeout-button-radius" = "4px",
    "--authlas-timeout-font" = "Roboto, Helvetica, Arial, sans-serif",
    "--authlas-timeout-button-transform" = "uppercase"
  )
  for (v in names(defaults)) {
    expect_match(rules, paste0("var(", v, ", ", defaults[[v]], ")"), fixed = TRUE, info = v)
  }
  expect_match(rules, "var(--authlas-timeout-shadow,", fixed = TRUE)
})

test_that("timeout.css is served with timeout.js", {
  dep <- sm_timeout_dependency()
  expect_identical(dep$stylesheet, "timeout.css")
  expect_identical(dep$script, "timeout.js")
  expect_true(file.exists(file.path(dep$src$file, "timeout.css")))
})
