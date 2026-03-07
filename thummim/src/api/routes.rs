//! Route Definitions for Dashboard API

use crate::api::handlers;
use rust_embed::RustEmbed;
use warp::http::header::{self, HeaderValue};
use warp::{Filter, Rejection, Reply};

/// Embedded static files
#[derive(RustEmbed)]
#[folder = "src/api/"]
struct Assets;

/// Start the dashboard server
pub async fn start_dashboard_server(port: u16) -> anyhow::Result<()> {
    tracing::info!("Starting dashboard server on port {}", port);

    // CORS headers for local development
    let cors = warp::cors()
        .allow_any_origin()
        .allow_methods(vec!["GET", "POST", "PUT", "DELETE", "OPTIONS"])
        .allow_headers(vec!["Content-Type", "Authorization"]);

    // Static file serving for dashboard
    let index = warp::path::end()
        .and_then(serve_index);

    // API routes
    let api_status = warp::path!("api" / "status")
        .and(warp::get())
        .and_then(handlers::get_status);

    let api_logs = warp::path!("api" / "logs")
        .and(warp::get())
        .and_then(handlers::get_logs);

    let api_container_start = warp::path!("api" / "container" / "start")
        .and(warp::post())
        .and_then(handlers::container_start);

    let api_container_stop = warp::path!("api" / "container" / "stop")
        .and(warp::post())
        .and_then(handlers::container_stop);

    let api_container_freeze = warp::path!("api" / "container" / "freeze")
        .and(warp::post())
        .and_then(handlers::container_freeze);

    let api_container_unfreeze = warp::path!("api" / "container" / "unfreeze")
        .and(warp::post())
        .and_then(handlers::container_unfreeze);

    let api_config_network = warp::path!("api" / "config" / "network")
        .and(warp::get())
        .and_then(handlers::get_network_config);

    let api_config_network_add = warp::path!("api" / "config" / "network" / "add")
        .and(warp::post())
        .and(warp::body::json())
        .and_then(handlers::add_network_entry);

    let api_config_network_remove = warp::path!("api" / "config" / "network" / "remove")
        .and(warp::post())
        .and(warp::body::json())
        .and_then(handlers::remove_network_entry);

    // Health check
    let health = warp::path!("health")
        .map(|| "OK\n");

    // Combine all routes
    let routes = index
        .or(api_status)
        .or(api_logs)
        .or(api_container_start)
        .or(api_container_stop)
        .or(api_container_freeze)
        .or(api_container_unfreeze)
        .or(api_config_network)
        .or(api_config_network_add)
        .or(api_config_network_remove)
        .or(health)
        .with(cors)
        .with(warp::trace::request());

    // Bind to localhost only for security
    let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();

    tracing::info!("Dashboard available at http://localhost:{}/", port);

    warp::serve(routes).run(addr).await;

    Ok(())
}

/// Serve the index.html file
async fn serve_index() -> Result<impl Reply, Rejection> {
    match Assets::get("dashboard.html") {
        Some(content) => {
            let mime = mime_guess::from_path("dashboard.html").first_or_octet_stream();
            Ok(warp::reply::with_header(
                content.data.into_owned(),
                header::CONTENT_TYPE,
                HeaderValue::from_str(mime.as_ref()).unwrap_or_else(|_| HeaderValue::from_static("text/html")),
            ))
        }
        None => Err(warp::reject::not_found()),
    }
}
