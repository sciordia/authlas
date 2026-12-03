skip_if_no_db <- function() {
  skip_if_not_installed("duckdb")
  skip_if_not_installed("DBI")
  skip_if_not_installed("sodium")
  skip_if_not_installed("openssl")
}

test_that("the schema migration runs once per process and database", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- tempfile(fileext = ".duckdb")
  create_user_db(dbf)
  add_user(dbf, email = "a@example.org", password = "S3cr3t!")

  # simulate a database created by authlas 0.5 and a fresh process
  con <- db_connect(dbf)
  DBI::dbExecute(con, "DROP TABLE login_attempts")
  DBI::dbExecute(con, "DROP TABLE twofa_sends")
  DBI::dbDisconnect(con, shutdown = TRUE)
  .authlas_state$migrated <- setdiff(.authlas_state$migrated, db_key(dbf))

  orig <- db_ensure_schema
  runs <- 0L
  local_mocked_bindings(db_ensure_schema = function(con) { runs <<- runs + 1L; orig(con) })

  chk <- check_credentials_local(dbf)
  for (i in 1:3) expect_true(chk("a@example.org", "S3cr3t!")$result)
  with_con(dbf, function(con) db_get_user(con, "a@example.org"))
  expect_identical(runs, 1L)

  con <- db_connect(dbf)
  on.exit(DBI::dbDisconnect(con, shutdown = TRUE), add = TRUE)
  expect_true(all(c("login_attempts", "twofa_sends") %in% DBI::dbListTables(con)))
  # an open connection to the same file counts as the same database
  with_con(con, function(con) NULL)
  expect_identical(runs, 1L)
})

test_that("pre-0.3 databases (without the policy columns) still work", {
  skip_if_no_db()
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  dbf <- tempfile(fileext = ".duckdb")
  con <- db_connect(dbf)
  DBI::dbExecute(con, "CREATE TABLE users (user_id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL,
                         name TEXT, role TEXT, password_hash TEXT NOT NULL,
                         pushover_user_key_enc TEXT, profile TEXT, created_at DOUBLE)")
  DBI::dbExecute(con, "INSERT INTO users VALUES ('u1', 'old@example.org', NULL, 'user', ?, NULL, NULL, 0)",
                 params = list(hash_password("S3cr3t!")))
  DBI::dbDisconnect(con, shutdown = TRUE)

  res <- check_credentials_local(dbf)("old@example.org", "S3cr3t!")
  expect_true(res$result)
  expect_true(res$twofa_enabled)                 # NA -> secure default
  # create_user_db() on an existing file adds the missing tables too
  create_user_db(dbf)
  con <- db_connect(dbf)
  on.exit(DBI::dbDisconnect(con, shutdown = TRUE), add = TRUE)
  expect_true(all(c("twofa_codes", "device_tokens", "login_attempts", "twofa_sends") %in%
                    DBI::dbListTables(con)))
})

test_that("in-memory databases are never remembered", {
  expect_null(db_key(":memory:"))
  expect_null(db_key(""))
  expect_type(db_key(tempfile()), "character")
})
