# Server-only cryptography helpers for the local (non-webR) variant.
#
# These functions are never reached in the webR variant, so their dependencies
# (sodium, openssl) are declared in Suggests and loaded on demand. Two distinct
# primitives live here:
#   * Passwords  -> one-way hash (Argon2id, via sodium). Cannot be recovered,
#     only verified.
#   * Pushover user keys -> reversible authenticated encryption (libsodium
#     secretbox, XSalsa20-Poly1305), because the key must be decrypted to send
#     the 2FA notification. Values written by authlas < 0.6 (unauthenticated
#     AES-CBC) are still read.

# Stop with a helpful message when an optional dependency is missing.
require_pkg <- function(pkg) {
  if (!requireNamespace(pkg, quietly = TRUE)) {
    stop(sprintf(
      "Package '%s' is required for the local (server) variant. Install it with install.packages('%s').",
      pkg, pkg
    ), call. = FALSE)
  }
  invisible(TRUE)
}

#' @title Password hashing (server variant)
#'
#' @description One-way password hashing and verification with Argon2id (via the
#'   \code{sodium} package), used by the local credentials variant. Never called
#'   in webR.
#'
#' @param password A plain-text password.
#' @param hash An Argon2id hash previously produced by \code{hash_password()}.
#'
#' @return \code{hash_password()} returns an Argon2id hash string.
#'   \code{verify_password()} returns a logical.
#'
#' @export
hash_password <- function(password) {
  require_pkg("sodium")
  sodium::password_store(password)
}

#' @rdname hash_password
#' @export
verify_password <- function(password, hash) {
  require_pkg("sodium")
  if (is.null(hash) || is.na(hash) || !nzchar(hash)) return(FALSE)
  isTRUE(sodium::password_verify(hash, password))
}

# Resolve a 32-byte key from the AUTHLAS_KEY environment variable. For
# backward compatibility, fall back to the legacy SHINYMANAGER_KEY if it is set.
# `purpose = "cbc"` is the key of the legacy AES-CBC format (sha256 of the
# secret, unchanged); "secretbox" derives a separate key for the current format.
sm_master_key <- function(purpose = c("cbc", "secretbox")) {
  purpose <- match.arg(purpose)
  require_pkg("openssl")
  secret <- Sys.getenv("AUTHLAS_KEY", "")
  if (!nzchar(secret)) secret <- Sys.getenv("SHINYMANAGER_KEY", "")
  if (!nzchar(secret)) {
    stop("Set the AUTHLAS_KEY environment variable to encrypt/decrypt Pushover keys.", call. = FALSE)
  }
  if (purpose == "cbc") return(openssl::sha256(charToRaw(secret)))
  as.raw(openssl::sha256(charToRaw(paste0("authlas-secretbox-v2:", secret))))
}

# Prefix of the current (authenticated) format.
SECRET_V2 <- "v2"

#' @title Reversible encryption of a user secret (server variant)
#'
#' @description Authenticated symmetric encryption used to store each user's
#'   Pushover user key, which must later be decrypted to send the 2FA
#'   notification. It uses libsodium's secretbox (XSalsa20-Poly1305, via the
#'   \code{sodium} package): a value that was altered, or encrypted with another
#'   master key, fails to decrypt instead of producing garbage. The master key
#'   is read from the \code{AUTHLAS_KEY} environment variable (the legacy
#'   \code{SHINYMANAGER_KEY} is still honored as a fallback). Never called in
#'   webR.
#'
#'   \code{decrypt_secret()} also reads the unauthenticated AES-CBC format
#'   written by authlas < 0.6; \code{reencrypt_secrets()} rewrites every stored
#'   Pushover key of a database in the current format.
#'
#' @param x A plain-text secret to encrypt.
#' @param stored A string previously produced by \code{encrypt_secret()}.
#' @param dbdir Path to the duckdb file, or an open DBIConnection.
#'
#' @return \code{encrypt_secret()} returns a \code{"v2:nonce:ciphertext"}
#'   (base64) string. \code{decrypt_secret()} returns the original plain text,
#'   and stops with an error if the value was tampered with or the master key is
#'   wrong. \code{reencrypt_secrets()} returns, invisibly, the number of keys
#'   rewritten.
#'
#' @export
encrypt_secret <- function(x) {
  require_pkg("sodium"); require_pkg("openssl")
  if (is.null(x) || is.na(x) || !nzchar(x)) return(NA_character_)
  nonce <- sodium::random(24)
  ct <- sodium::data_encrypt(charToRaw(enc2utf8(as.character(x))),
                             key = sm_master_key("secretbox"), nonce = nonce)
  paste(SECRET_V2, openssl::base64_encode(nonce),
        openssl::base64_encode(as.raw(ct)), sep = ":")
}

#' @rdname encrypt_secret
#' @export
decrypt_secret <- function(stored) {
  require_pkg("openssl")
  if (is.null(stored) || is.na(stored) || !nzchar(stored)) return(NA_character_)
  parts <- strsplit(stored, ":", fixed = TRUE)[[1]]
  if (length(parts) == 3 && identical(parts[1], SECRET_V2)) {
    require_pkg("sodium")
    nonce <- openssl::base64_decode(parts[2])
    ct <- openssl::base64_decode(parts[3])
    pt <- tryCatch(sodium::data_decrypt(ct, key = sm_master_key("secretbox"), nonce = nonce),
                   error = function(e) NULL)
    if (is.null(pt)) {
      stop("Could not decrypt the secret: it was altered or AUTHLAS_KEY is not the key it was encrypted with.",
           call. = FALSE)
    }
    out <- rawToChar(pt)
    Encoding(out) <- "UTF-8"
    return(out)
  }
  if (length(parts) != 2) stop("Malformed encrypted secret.", call. = FALSE)
  # Legacy format (authlas < 0.6): "iv:ciphertext", AES-CBC without authentication.
  iv <- openssl::base64_decode(parts[1])
  ct <- openssl::base64_decode(parts[2])
  rawToChar(openssl::aes_cbc_decrypt(ct, key = sm_master_key("cbc"), iv = iv))
}

# TRUE for values in the legacy (AES-CBC) format.
is_legacy_secret <- function(stored) {
  !is.na(stored) & nzchar(stored) & !startsWith(stored, paste0(SECRET_V2, ":"))
}

#' @rdname encrypt_secret
#' @export
reencrypt_secrets <- function(dbdir) {
  with_con(dbdir, function(con) {
    rows <- DBI::dbGetQuery(con, "SELECT user_id, pushover_user_key_enc FROM users
                                   WHERE pushover_user_key_enc IS NOT NULL")
    rows <- rows[is_legacy_secret(rows$pushover_user_key_enc), , drop = FALSE]
    for (i in seq_len(nrow(rows))) {
      DBI::dbExecute(con, "UPDATE users SET pushover_user_key_enc = ? WHERE user_id = ?",
                     params = list(encrypt_secret(decrypt_secret(rows$pushover_user_key_enc[i])),
                                   rows$user_id[i]))
    }
    invisible(nrow(rows))
  })
}

# Generate a random numeric code of `digits` digits (as a zero-padded string).
generate_2fa_code <- function(digits = 6L) {
  require_pkg("openssl")
  max_val <- 10^digits
  # 4 cryptographic random bytes -> [0, 2^32); modulo bias over 1e6 is negligible.
  bytes <- as.numeric(openssl::rand_bytes(4))
  val <- sum(bytes * c(1, 256, 65536, 16777216))
  n <- val %% max_val
  formatC(n, width = digits, flag = "0", format = "d")
}
