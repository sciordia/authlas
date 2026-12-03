# Auth-page assets as an htmlDependency, so the CSS/JS (and optional head_auth
# tags) are injected into the document <head> even when the page is built with
# muiMaterial::muiMaterialPage() (which constructs its own <html>/<head>).
#
# The files are served from the package directory (src = file), so Shiny puts
# the package version in their URL ("authlas-auth-<version>/twofa.js"): after
# an upgrade browsers fetch the new scripts instead of reusing cached ones from
# the unversioned "authlas/" resource path.
assets_dir <- function() system.file("assets", package = "authlas")

sm_auth_dependency <- function(stylesheet = NULL, script = NULL, head_auth = NULL) {
  htmltools::htmlDependency(
    name = "authlas-auth",
    version = as.character(utils::packageVersion("authlas")),
    src = c(file = assets_dir()),
    stylesheet = stylesheet,
    script = script,
    head = if (!is.null(head_auth)) as.character(htmltools::tagList(head_auth)) else NULL
  )
}

# The inactivity script of the authenticated app and the style of its warning
# dialog (versioned URLs, see above).
sm_timeout_dependency <- function() {
  htmltools::htmlDependency(
    name = "authlas-timeout",
    version = as.character(utils::packageVersion("authlas")),
    src = c(file = assets_dir()),
    script = "timeout.js",
    stylesheet = "timeout.css",   # look of the warning dialog (CSS variables)
    all_files = FALSE
  )
}

# Options of muiMaterial::muiMaterialPage() that the auth page lets apps set
# (fonts/icon fonts, body style, React debug). suppressBootstrap is fixed to
# TRUE: mixing Bootstrap with Material UI breaks MUI's rem sizing.
check_page_args <- function(page_args) {
  if (is.null(page_args)) return(list())
  if (!is.list(page_args) || (length(page_args) && (is.null(names(page_args)) ||
                                                    !all(nzchar(names(page_args)))))) {
    stop("`page_args` must be a named list.", call. = FALSE)
  }
  allowed <- setdiff(names(formals(muiMaterial::muiMaterialPage)),
                     c("...", "suppressBootstrap"))
  bad <- setdiff(names(page_args), allowed)
  if (length(bad)) {
    stop("Unsupported `page_args`: ", paste(bad, collapse = ", "),
         ". Valid names: ", paste(allowed, collapse = ", "), call. = FALSE)
  }
  page_args
}

# The auth page: muiMaterialPage() with Roboto by default plus page_args.
auth_page <- function(..., page_args = list()) {
  args <- utils::modifyList(list(useFontRoboto = TRUE), page_args)
  do.call(muiMaterial::muiMaterialPage, c(list(...), args))
}

# Send input value to know where we are (auth or app).
shinymanager_where <- function(where) {
  tags$div(
    style = "display: none;",
    selectInput(inputId = "shinymanager_where", label = NULL,
                choices = where, selected = where, multiple = FALSE)
  )
}

shinymanager_language <- function(lan) {
  tags$div(
    style = "display: none;",
    selectInput(inputId = "shinymanager_language", label = NULL,
                choices = lan, selected = lan, multiple = FALSE)
  )
}

#' @importFrom shiny updateQueryString getDefaultReactiveDomain
clearQueryString <- function(session = getDefaultReactiveDomain()) {
  updateQueryString(session$clientData$url_pathname, mode = "replace", session = session)
}

#' @importFrom shiny getQueryString getDefaultReactiveDomain
getToken <- function(session = getDefaultReactiveDomain()) {
  query <- getQueryString(session = session)
  if (!is.null(query$token)) {
    gsub('\"', "", query$token)
  } else {
    NULL
  }
}

#' @importFrom shiny getQueryString getDefaultReactiveDomain
getLanguage <- function(session = getDefaultReactiveDomain()) {
  query <- getQueryString(session = session)
  if (!is.null(query$language)) {
    gsub('\"', "", query$language)
  } else {
    NULL
  }
}

#' @importFrom shiny updateQueryString getQueryString getDefaultReactiveDomain
resetQueryString <- function(session = getDefaultReactiveDomain()) {
  query <- getQueryString(session = session)
  query$token <- NULL
  query$language <- NULL
  if (length(query) == 0) {
    clearQueryString(session = session)
  } else {
    query <- paste(names(query), query, sep = "=", collapse = "&")
    query <- gsub("_inputs_=", "_inputs_", query, fixed = TRUE)
    updateQueryString(queryString = paste0("?", query), mode = "replace", session = session)
  }
}

#' @importFrom shiny updateQueryString getQueryString getDefaultReactiveDomain
addAuthToQuery <- function(session = getDefaultReactiveDomain(), token, language) {
  query <- getQueryString(session = session)
  query$token <- paste0('"', token, '"')
  query$language <- paste0('"', language, '"')
  query <- paste(names(query), query, sep = "=", collapse = "&")
  query <- gsub("_inputs_=", "_inputs_", query, fixed = TRUE)
  updateQueryString(queryString = paste0("?", query), mode = "replace", session = session)
}
