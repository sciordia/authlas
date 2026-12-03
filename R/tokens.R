# Random session token: 64 hex characters (256 bits).
#
# The token in the URL grants full access, so it must come from a cryptographic
# generator: openssl::rand_bytes() when openssl is installed (always on the
# server variant). openssl is only a Suggests, so the webR variant may lack it;
# there the whole app runs in the browser and the token protects nothing on a
# server, but it still must not depend on the app's set.seed(): the fallback
# draws from R's generator with a private, time/pid-based seed and restores the
# caller's RNG state afterwards.
random_token <- function(n_bytes = 32L) {
  if (requireNamespace("openssl", quietly = TRUE)) {
    return(paste(sprintf("%02x", as.integer(openssl::rand_bytes(n_bytes))), collapse = ""))
  }
  genv <- globalenv()
  had_seed <- exists(".Random.seed", envir = genv, inherits = FALSE)
  if (had_seed) old_seed <- get(".Random.seed", envir = genv, inherits = FALSE)
  on.exit({
    if (had_seed) assign(".Random.seed", old_seed, envir = genv)
    else if (exists(".Random.seed", envir = genv, inherits = FALSE)) rm(".Random.seed", envir = genv)
  }, add = TRUE)
  t <- as.numeric(Sys.time())
  set.seed(bitwXor(as.integer((t * 1e6) %% .Machine$integer.max),
                   as.integer((Sys.getpid() * 7919 + t %% 1e4) %% .Machine$integer.max)))
  paste(sprintf("%02x", sample.int(256L, n_bytes, replace = TRUE) - 1L), collapse = "")
}


#' @importFrom R6 R6Class
.tokens <- R6::R6Class(
  classname = "shinymanager_tokens",
  public = list(
    initialize = function() {
      invisible(self)
    },
    generate = function(user = NULL) {
      random_token()
    },
    add = function(token, ...) {
      args <- list(...)
      if(length(args) > 0){
        args[[1]]$shinymanager_datetime <- Sys.time()
      } else {
        args <- list(list(shinymanager_datetime = Sys.time()))
      }
      private$tokens <- union(private$tokens, token)
      if (length(args) > 0) {
        private$tokens_user <- append(
          x = private$tokens_user,
          values = setNames(
            object = args,
            nm = token
          )
        )
      }
      invisible(self)
    },
    is_valid_timeout = function(token, update = TRUE) {
      datetime <- private$tokens_user[[token]]$shinymanager_datetime
      if(!is.null(datetime) && private$timeout  > 0){
        valid <- difftime(Sys.time(), datetime, units = "mins") <= private$timeout
      } else {
        valid <- TRUE
      }
      if(valid && update) private$tokens_user[[token]]$shinymanager_datetime <- Sys.time()
      valid
    },
    get_user = function(token) {
      private$tokens_user[[token]]$user
    },
    # Single use: TRUE the first time a valid token is presented (initial page
    # load), FALSE afterwards. Only valid tokens are recorded, once each, so
    # bogus or repeated tokens cannot grow the record.
    is_valid = function(token) {
      if (length(token) != 1 || is.na(token) || !isTRUE(token %in% private$tokens)) {
        return(FALSE)
      }
      used <- token %in% private$tokens_count
      if (!used) private$tokens_count <- c(private$tokens_count, token)
      !used
    },
    is_valid_server = function(token) {
      isTRUE(token %in% private$tokens)
    },
    get = function(token) {
      info <- private$tokens_user[[token]]
      if("shinymanager_datetime" %in% names(info)) info$shinymanager_datetime <- NULL
      info
    },
    # Forget the token(s) completely: valid list, use record and stored data.
    remove = function(token) {
      token <- as.character(token)
      token <- token[!is.na(token)]
      if (!length(token)) return(invisible())
      private$tokens <- setdiff(private$tokens, token)
      private$tokens_count <- setdiff(private$tokens_count, token)
      private$tokens_user[intersect(token, names(private$tokens_user))] <- NULL
      invisible()
    },
    # Remove every token whose stored user info has user_id (or user) equal to
    # `user`, except the tokens in `except`. Returns how many were removed.
    remove_user = function(user, except = NULL) {
      hits <- names(Filter(function(info) {
        identical(as.character(info$user_id), user) || identical(as.character(info$user), user)
      }, private$tokens_user))
      hits <- setdiff(intersect(hits, private$tokens), except)
      for (token in hits) self$remove(token)
      length(hits)
    },
    reset_count = function(token) {
      private$tokens_count <- setdiff(private$tokens_count, token)
    },
    # Seconds left before `token` times out for inactivity (Inf without timeout).
    time_left = function(token) {
      datetime <- private$tokens_user[[token]]$shinymanager_datetime
      if (is.null(datetime) || private$timeout <= 0) return(Inf)
      private$timeout * 60 - as.numeric(difftime(Sys.time(), datetime, units = "secs"))
    },
    # Set the last-activity time of `token` (renewal; also used by tests).
    set_activity = function(token, time = Sys.time()) {
      if (!is.null(private$tokens_user[[token]])) {
        private$tokens_user[[token]]$shinymanager_datetime <- time
      }
      invisible(self)
    },
    set_timeout = function(timeout) {
      private$timeout <- timeout
      invisible()
    },
    get_timeout = function() {
      private$timeout
    }
  ),
  private = list(
    tokens = character(0),
    tokens_count = character(0),
    tokens_user = list(),
    timeout = 0,
    length = function() base::length(private$tokens)
  )
)
.tok <- .tokens$new()
