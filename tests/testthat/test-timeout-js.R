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
