# Package-level mutable state (process-wide caches and registries).
.authlas_state <- new.env(parent = emptyenv())

# Normalized login key for an email: trimmed and lower-cased.
normalize_email <- function(x) {
  if (is.null(x) || !length(x) || is.na(x[1])) return("")
  tolower(trimws(as.character(x[1])))
}

save_logs <- function(token) {
  invisible(token)
}

logout_logs <- function(token) {
  invisible(token)
}
