skip_if_no_db <- function() {
  skip_if_not_installed("duckdb")
  skip_if_not_installed("DBI")
  skip_if_not_installed("sodium")
  skip_if_not_installed("openssl")
}

test_that("device tokens are stored hashed and still recognized", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- tempfile(fileext = ".duckdb")
  create_user_db(dbf)
  uid <- add_user(dbf, email = "a@example.org", password = "x")
  con <- db_connect(dbf)
  on.exit(DBI::dbDisconnect(con, shutdown = TRUE), add = TRUE)

  token <- db_add_device(con, uid, 24)
  stored <- DBI::dbGetQuery(con, "SELECT device_token, hashed FROM device_tokens")
  expect_false(identical(stored$device_token, token))           # never in clear
  expect_identical(stored$device_token, hash_device_token(token))
  expect_true(stored$hashed)
  expect_identical(db_check_device(con, token), uid)
  expect_null(db_check_device(con, stored$device_token))       # the hash is not a cookie
  db_remove_device(con, token)
  expect_equal(DBI::dbGetQuery(con, "SELECT count(*) n FROM device_tokens")$n, 0)
})

test_that("clear-text device tokens of older versions are dropped on migration", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- tempfile(fileext = ".duckdb")
  create_user_db(dbf)
  uid <- add_user(dbf, email = "a@example.org", password = "x")
  con <- db_connect(dbf)
  # an authlas 0.5 table: no `hashed` column, token in clear
  DBI::dbExecute(con, "DROP TABLE device_tokens")
  DBI::dbExecute(con, "CREATE TABLE device_tokens (device_token TEXT PRIMARY KEY, user_id TEXT,
                         created_at DOUBLE, last_used_at DOUBLE, expires_at DOUBLE)")
  DBI::dbExecute(con, "INSERT INTO device_tokens VALUES ('legacy', ?, 0, 0, 9e9)", params = list(uid))
  DBI::dbDisconnect(con, shutdown = TRUE)
  .authlas_state$migrated <- setdiff(.authlas_state$migrated, db_key(dbf))   # new process

  expect_identical(count_devices(dbf, uid), 0L)
  expect_null(with_con(dbf, function(con) db_check_device(con, "legacy")))
  tok <- with_con(dbf, function(con) db_add_device(con, uid, 24))
  expect_identical(with_con(dbf, function(con) db_check_device(con, tok)), uid)
})

test_that("the device cookie is path-scoped, Secure on https, with a configurable name", {
  js <- paste(readLines(system.file("assets", "device-cookie.js", package = "authlas")), collapse = "\n")
  expect_match(js, "location.pathname", fixed = TRUE)
  expect_match(js, "lastIndexOf(\"/\")", fixed = TRUE)
  expect_match(js, "protocol === \"https:\" ? \";Secure\"", fixed = TRUE)
  expect_match(js, "sm-device-cookie", fixed = TRUE)
  expect_false(grepl("path=/;", js, fixed = TRUE))
  expect_length(regmatches(js, gregexpr("function \\(msg\\)", js))[[1]], 2)

  skip_if_not_installed("muiMaterial")
  page <- function(...) as.character(htmltools::renderTags(
    secure_app_local(ui = htmltools::div("app"), ...)(list(QUERY_STRING = ""))
  )$html)
  expect_match(page(), 'data-name="shinymanager_device"', fixed = TRUE)
  expect_match(page(device_cookie = "wardiam_device"), 'data-name="wardiam_device"', fixed = TRUE)
  expect_error(secure_app_local(ui = "x", device_cookie = "bad name;"), "cookie name")
})
