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
