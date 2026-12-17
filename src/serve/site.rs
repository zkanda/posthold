//! The HTTP side of `posthold serve`, after TLS: an axum router per route.

use crate::{
    config::Fqdn,
    web::{Route, Routes},
};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, Uri, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use std::{path::PathBuf, sync::Arc};
use tower::ServiceExt;
use tower_http::services::ServeDir;

/// The router for connections whose server name has `route`.
pub fn https(route: &Route, www: &str) -> Router {
    match route {
        Route::Site(domain) => {
            let site = Arc::new(Site { domain: domain.clone(), dir: PathBuf::from(www).join(domain.as_str()) });
            Router::new().fallback(serve_site).with_state(site)
        }
        Route::RedirectToApex(domain) => {
            let domain = domain.clone();
            Router::new().fallback(move |uri: Uri| async move { Redirect::permanent(&format!("https://{domain}{}", path_and_query(&uri))) })
        }
        // Stalwart's names are passed through before TLS, and the panel has its own router.
        Route::Stalwart | Route::Panel(_) => Router::new().fallback(|| async { StatusCode::MISDIRECTED_REQUEST }),
    }
}

/// Port 80: every name this server answers moves to https; others get 404.
pub fn http(routes: Arc<Routes>) -> Router {
    Router::new().fallback(move |req: Request| {
        let routes = routes.clone();
        async move {
            let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or_default();
            let name = host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(n, _)| n);
            if routes.knows(name) {
                Redirect::permanent(&format!("https://{}{}", name.to_ascii_lowercase(), path_and_query(req.uri()))).into_response()
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        }
    })
}

struct Site {
    domain: Fqdn,
    dir: PathBuf,
}

async fn serve_site(State(site): State<Arc<Site>>, req: Request) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "GET, HEAD")]).into_response();
    }
    if hidden(req.uri().path()) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut res = if req.uri().path() == "/" && !site.dir.join("index.html").is_file() {
        default_page(&site.domain).into_response()
    } else {
        match ServeDir::new(&site.dir).append_index_html_on_directories(true).oneshot(req).await {
            Ok(mut r) => {
                // ServeDir names a file's type from its extension, never its
                // charset; a site's text files are UTF-8, as Caddy assumes.
                let text = r.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).filter(|t| t.starts_with("text/"));
                if let Some(utf8) = text.and_then(|t| HeaderValue::from_str(&format!("{t}; charset=utf-8")).ok()) {
                    r.headers_mut().insert(header::CONTENT_TYPE, utf8);
                }
                r.map(Body::new)
            }
            Err(never) => match never {},
        }
    };
    res.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    res
}

/// Dotfiles and dot-directories (`.git`, `.env`) are never served, also when percent-encoded.
fn hidden(path: &str) -> bool {
    path.split('/').any(|seg| seg.starts_with('.') || seg.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("%2e")))
}

fn path_and_query(uri: &Uri) -> &str {
    uri.path_and_query().map_or("/", |p| p.as_str())
}

/// Shown at `/` until the admin uploads an `index.html`.
fn default_page(domain: &Fqdn) -> Html<String> {
    Html(format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">\
         <title>{domain}</title></head>\n<body style=\"font-family:system-ui,sans-serif;max-width:36rem;margin:4rem auto;padding:0 1rem\">\
         <h1>{domain}</h1><p>This site has no pages yet.</p></body></html>\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::{hidden, http, https};
    use crate::{
        config::Fqdn,
        web::{Route, Routes},
    };
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use std::sync::Arc;
    use tower::ServiceExt;

    fn name(s: &str) -> Fqdn {
        Fqdn::try_from(s.to_string()).unwrap()
    }

    async fn get(app: axum::Router, uri: &str, host: &str) -> (StatusCode, String, String) {
        let req = Request::get(uri).header(header::HOST, host).body(Body::empty()).unwrap();
        let res = app.oneshot(req).await.unwrap();
        let location = res.headers().get(header::LOCATION).map(|l| l.to_str().unwrap().to_string()).unwrap_or_default();
        let status = res.status();
        let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (status, location, String::from_utf8_lossy(&body).into_owned())
    }

    #[test]
    fn hidden_paths() {
        assert!(hidden("/.git/config") && hidden("/a/.env") && hidden("/%2Egit/HEAD") && hidden("/x/%2e%2e/etc"));
        assert!(!hidden("/") && !hidden("/index.html") && !hidden("/a.b/c.txt"));
    }

    #[tokio::test]
    async fn serves_files_and_the_default_page() {
        let www = std::env::temp_dir().join(format!("posthold-www-{}", std::process::id()));
        let dir = www.join("example.org");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("index.html"), "home").unwrap();
        std::fs::write(dir.join("sub/page.txt"), "page").unwrap();
        std::fs::write(dir.join(".secret"), "no").unwrap();
        let app = https(&Route::Site(name("example.org")), www.to_str().unwrap());
        assert_eq!(get(app.clone(), "/", "example.org").await.2, "home");
        assert_eq!(get(app.clone(), "/sub/page.txt", "example.org").await.2, "page");
        let kind = |uri: &str| {
            let app = app.clone();
            let req = Request::get(uri).body(Body::empty()).unwrap();
            async move { app.oneshot(req).await.unwrap().headers()[header::CONTENT_TYPE].to_str().unwrap().to_string() }
        };
        assert_eq!(kind("/sub/page.txt").await, "text/plain; charset=utf-8");
        assert_eq!(kind("/").await, "text/html; charset=utf-8");
        assert_eq!(get(app.clone(), "/.secret", "example.org").await.0, StatusCode::NOT_FOUND);
        assert_eq!(get(app.clone(), "/../../etc/passwd", "example.org").await.0, StatusCode::NOT_FOUND);
        let post = Request::post("/").body(Body::empty()).unwrap();
        assert_eq!(app.oneshot(post).await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);

        // No directory, or one without index.html: the placeholder at /, 404 elsewhere.
        std::fs::create_dir_all(www.join("example.com")).unwrap();
        for domain in ["example.net", "example.com"] {
            let none = https(&Route::Site(name(domain)), www.to_str().unwrap());
            let (status, _, body) = get(none.clone(), "/", domain).await;
            assert!(status == StatusCode::OK && body.contains(&format!("<h1>{domain}</h1>")), "{domain}");
            assert_eq!(get(none, "/x.html", domain).await.0, StatusCode::NOT_FOUND);
        }
        std::fs::remove_dir_all(&www).unwrap();
    }

    #[tokio::test]
    async fn redirects() {
        let www = https(&Route::RedirectToApex(name("example.org")), "/nonexistent");
        assert_eq!(get(www, "/a?b=1", "www.example.org").await.1, "https://example.org/a?b=1");

        let mut cfg: crate::config::Config = toml::from_str(include_str!("../../posthold.example.toml")).unwrap();
        cfg.hostname = name("mail.example.org");
        cfg.domains = vec![name("example.org")];
        let routes: Arc<Routes> = Arc::new(crate::web::routes(&cfg));
        let (status, location, _) = get(http(routes.clone()), "/x", "WWW.example.org:80").await;
        assert_eq!((status, location.as_str()), (StatusCode::PERMANENT_REDIRECT, "https://www.example.org/x"));
        assert_eq!(get(http(routes.clone()), "/", "mail.example.org").await.1, "https://mail.example.org/");
        assert_eq!(get(http(routes), "/", "evil.example").await.0, StatusCode::NOT_FOUND);
    }
}
