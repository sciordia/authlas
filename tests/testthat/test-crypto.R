context("test-crypto")

test_that("password hashing verifies correctly", {
  skip_if_not_installed("sodium")
  h <- hash_password("S3cr3t!")
  expect_true(nzchar(h))
  expect_true(verify_password("S3cr3t!", h))
  expect_false(verify_password("wrong", h))
  expect_false(verify_password("x", NA_character_))
})

test_that("secret encryption round-trips with the master key", {
  skip_if_not_installed("openssl")
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  enc <- encrypt_secret("uPushKey-abc")
  expect_true(grepl(":", enc, fixed = TRUE))
  expect_identical(decrypt_secret(enc), "uPushKey-abc")
  expect_true(is.na(encrypt_secret(NA_character_)))
})

test_that("encrypt_secret requires the master key", {
  skip_if_not_installed("openssl")
  withr::local_envvar(AUTHLAS_KEY = "", SHINYMANAGER_KEY = "")  # also clear the legacy fallback
  expect_error(encrypt_secret("x"), "AUTHLAS_KEY")
})

test_that("2FA codes are six digits", {
  skip_if_not_installed("openssl")
  codes <- replicate(20, generate_2fa_code())
  expect_true(all(nchar(codes) == 6))
  expect_true(all(grepl("^[0-9]{6}$", codes)))
})

# Value in the format written by authlas < 0.6 (AES-CBC, "iv:ciphertext").
legacy_encrypt <- function(x) {
  key <- openssl::sha256(charToRaw(Sys.getenv("AUTHLAS_KEY")))
  iv <- openssl::rand_bytes(16)
  ct <- openssl::aes_cbc_encrypt(charToRaw(x), key = key, iv = iv)
  paste(openssl::base64_encode(iv), openssl::base64_encode(ct), sep = ":")
}

test_that("secrets use authenticated encryption (v2)", {
  skip_if_not_installed("openssl"); skip_if_not_installed("sodium")
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  enc <- encrypt_secret("uPushKey-ñ")
  expect_match(enc, "^v2:[^:]+:[^:]+$")
  expect_false(identical(enc, encrypt_secret("uPushKey-ñ")))   # random nonce
  expect_identical(decrypt_secret(enc), "uPushKey-ñ")

  # altered ciphertext -> error, not garbage
  parts <- strsplit(enc, ":", fixed = TRUE)[[1]]
  ct <- openssl::base64_decode(parts[3]); ct[1] <- xor(ct[1], as.raw(1))
  bad <- paste(parts[1], parts[2], openssl::base64_encode(ct), sep = ":")
  expect_error(decrypt_secret(bad), "altered")

  # another master key -> error
  withr::local_envvar(AUTHLAS_KEY = "another-key")
  expect_error(decrypt_secret(enc), "AUTHLAS_KEY")
})

test_that("the legacy AES-CBC format is still read", {
  skip_if_not_installed("openssl"); skip_if_not_installed("sodium")
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  old <- legacy_encrypt("uOldKey-42")
  expect_true(is_legacy_secret(old))
  expect_false(is_legacy_secret(encrypt_secret("x")))
  expect_identical(decrypt_secret(old), "uOldKey-42")
  expect_error(decrypt_secret("a:b:c:d"), "Malformed")
})

test_that("reencrypt_secrets() rewrites legacy keys in the current format", {
  skip_if_not_installed("duckdb"); skip_if_not_installed("sodium"); skip_if_not_installed("openssl")
  withr::local_envvar(AUTHLAS_KEY = "test-master-key-123")
  db <- tempfile(fileext = ".duckdb"); on.exit(unlink(db), add = TRUE)
  create_user_db(db)
  add_user(db, "a@x.org", "pw", pushover_user_key = "uKeyA")
  add_user(db, "b@x.org", "pw", pushover_user_key = "uKeyB")
  add_user(db, "c@x.org", "pw", twofa_enabled = FALSE)
  with_con(db, function(con) DBI::dbExecute(con,
    "UPDATE users SET pushover_user_key_enc = ? WHERE email = 'a@x.org'",
    params = list(legacy_encrypt("uKeyA"))))
  expect_identical(reencrypt_secrets(db), 1L)
  keys <- with_con(db, function(con) DBI::dbGetQuery(con,
    "SELECT email, pushover_user_key_enc AS k FROM users WHERE k IS NOT NULL ORDER BY email"))
  expect_false(any(is_legacy_secret(keys$k)))
  expect_identical(vapply(keys$k, decrypt_secret, ""), c("uKeyA", "uKeyB"), ignore_attr = TRUE)
  expect_identical(reencrypt_secrets(db), 0L)
})
