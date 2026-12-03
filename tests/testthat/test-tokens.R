context("test-tokens")

.tok <- authlas:::.tokens$new()

token_one = "token_one"
list_info_one <- list(user = "benoit", role = "full")

token_two = "token_two"
list_info_two <- list(user = "victor", role = "full")

test_that("create token", {
  expect_silent(.tok$add(token_one, list_info_one))
  expect_equal(.tok$get(token_one), list_info_one)
  
  expect_silent(.tok$add(token_two, list_info_two))
  expect_equal(.tok$get(token_two), list_info_two)
})

test_that("valid token", {
  # is valid TRUE one time only
  expect_true(.tok$is_valid(token_one))
  expect_true(.tok$is_valid(token_two))
  expect_false(.tok$is_valid("bad_token"))
  
  expect_false(.tok$is_valid(token_one))
  expect_false(.tok$is_valid(token_two))
  
  expect_true(.tok$is_valid_server(token_one))
  expect_true(.tok$is_valid_server(token_two))
  expect_false(.tok$is_valid_server("bad_token"))
})

test_that("get token user", {
  expect_equal(.tok$get_user(token_one), "benoit")
  expect_equal(.tok$get_user(token_two), "victor")
  expect_null(.tok$get_user("bad_token"))
})

test_that("token timeout", {
  expect_silent(.tok$set_timeout(10))
  expect_equal(.tok$get_timeout(), 10)
  
  expect_silent(.tok$set_timeout(0))
  expect_equal(.tok$get_timeout(), 0)
})

test_that("token timeout valid", {
  expect_true(.tok$is_valid_timeout(token_one))
  expect_true(.tok$is_valid_timeout(token_two))
})

test_that("token random string", {
  token <- .tok$generate("benoit")
  expect_is(token, "character")
  expect_equal(nchar(token), 64)
})

test_that("token remove", {
  expect_true(.tok$is_valid_server(token_two))
  expect_silent(.tok$remove(token_two))
  expect_false(.tok$is_valid_server(token_two))
})

test_that("session tokens are cryptographic and ignore set.seed()", {
  skip_if_not_installed("openssl")
  set.seed(1); a <- .tok$generate("u")
  set.seed(1); b <- .tok$generate("u")
  expect_false(identical(a, b))
  expect_match(a, "^[0-9a-f]{64}$")
  # generating a token does not move the caller's RNG stream
  set.seed(42); x1 <- runif(1)
  set.seed(42); invisible(.tok$generate("u")); x2 <- runif(1)
  expect_identical(x1, x2)
})

test_that("the fallback generator (no openssl) does not depend on or disturb the seed", {
  local_mocked_bindings(requireNamespace = function(...) FALSE, .package = "base")
  set.seed(1); a <- random_token()
  set.seed(1); b <- random_token()
  expect_match(a, "^[0-9a-f]{64}$")
  expect_false(identical(a, b))
  set.seed(42); x1 <- runif(1)
  set.seed(42); invisible(random_token()); x2 <- runif(1)
  expect_identical(x1, x2)
})

tok_private <- function() .tok$.__enclos_env__$private

test_that("remove() forgets a token everywhere and is_valid() records only valid tokens", {
  token <- .tok$generate()
  .tok$add(token, list(user = "a@x.org"))
  n_count <- length(tok_private()$tokens_count)
  expect_true(.tok$is_valid(token))
  expect_false(.tok$is_valid(token))                     # single use
  expect_length(tok_private()$tokens_count, n_count + 1)  # recorded once
  for (i in 1:5) .tok$is_valid(paste0("bogus", i))
  .tok$is_valid(character(0)); .tok$is_valid(NA_character_)
  expect_length(tok_private()$tokens_count, n_count + 1)  # garbage not recorded

  .tok$remove(token)
  expect_false(token %in% tok_private()$tokens)
  expect_false(token %in% tok_private()$tokens_count)
  expect_null(tok_private()$tokens_user[[token]])
  expect_null(.tok$get(token))
  expect_silent(.tok$remove(c(NA, "never-added")))
})
