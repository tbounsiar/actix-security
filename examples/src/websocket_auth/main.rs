//! WebSocket Authentication Example
//!
//! This example demonstrates WebSocket security with Actix Security:
//! - JWT authentication during WebSocket handshake
//! - Origin validation (CSWSH prevention)
//! - User context in WebSocket connection
//!
//! # Run
//! ```bash
//! cargo run -p actix-security-examples --bin websocket_auth
//! ```
//!
//! # Test
//! ```bash
//! # Get a JWT token first
//! TOKEN=$(curl -s -X POST http://localhost:8080/login \
//!   -H "Content-Type: application/json" \
//!   -d '{"username":"admin","password":"admin"}' | jq -r '.token')
//!
//! # Connect to WebSocket with token (using websocat)
//! websocat "ws://localhost:8080/ws" \
//!   -H "Authorization: Bearer $TOKEN" \
//!   -H "Origin: http://localhost:8080"
//! ```

use actix_security::http::security::{
    middleware::SecurityTransform,
    websocket::{OriginValidator, WebSocketSecurityConfig, WebSocketUser},
    Argon2PasswordEncoder, AuthenticationManager, JwtAuthenticator, JwtConfig, JwtTokenService,
    MemoryAuthenticator, OptionalUser, PasswordCheckError, PasswordEncoder, User,
};
use actix_web::{
    cookie::Key, dev::Server, get, post, web, App, HttpRequest, HttpResponse, HttpServer, Responder,
};
use actix_ws::Message;
use base64::prelude::*;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::env;
use std::net::TcpListener;
use std::sync::LazyLock;

/// Login credentials
#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

/// Token response
#[derive(Serialize)]
struct TokenResponse {
    token: String,
    token_type: String,
}

/// One configuration for the login, which signs the tokens, and for the
/// middleware, which checks them.
static JWT_CONFIG: LazyLock<JwtConfig> = LazyLock::new(|| {
    JwtConfig::new(&signing_secret())
        .issuer("actix-security-example")
        .audience("websocket-users")
        .expiration_secs(3600)
});

/// The secret that signs the tokens: whoever has it can log in as anyone,
/// so it stays out of the source. `JwtConfig::new` refuses less than 32
/// bytes.
fn signing_secret() -> String {
    match env::var("JWT_SECRET") {
        Ok(secret) => secret,
        // Demo only: with a random secret, the tokens stop working at each
        // restart and other instances refuse them. In production, refuse to
        // start instead.
        Err(env::VarError::NotPresent) => {
            println!("JWT_SECRET is not set: signing with a random secret for this run");
            BASE64_STANDARD.encode(Key::generate().master())
        }
        Err(error) => panic!("JWT_SECRET cannot be read: {error}"),
    }
}

/// Reads the user of each request from its bearer token.
fn jwt_authenticator() -> JwtAuthenticator {
    JwtAuthenticator::new(JWT_CONFIG.clone())
}

/// The users and the check of their passwords. Demo accounts: a real
/// application loads its users from a store.
fn users() -> MemoryAuthenticator {
    let encoder = Argon2PasswordEncoder::new();

    AuthenticationManager::in_memory_authentication()
        .password_encoder(encoder.clone())
        .with_user(
            User::with_encoded_password("admin", encoder.encode("admin"))
                .roles(&["ADMIN".into(), "USER".into()])
                .authorities(&["ws:connect".into(), "ws:admin".into()]),
        )
        .with_user(
            User::with_encoded_password("user", encoder.encode("user"))
                .roles(&["USER".into()])
                .authorities(&["ws:connect".into()]),
        )
        // An account without the ws:connect authority
        .with_user(
            User::with_encoded_password("guest", encoder.encode("guest")).roles(&["GUEST".into()]),
        )
}

/// Login endpoint - returns JWT token for WebSocket authentication
#[post("/login")]
async fn login(
    users: web::Data<MemoryAuthenticator>,
    tokens: web::Data<JwtTokenService>,
    credentials: web::Json<LoginRequest>,
) -> impl Responder {
    // Runs the check off the worker thread, and spends the same time on a
    // name that has no account.
    let user = match users
        .authenticate(&credentials.username, &credentials.password)
        .await
    {
        Ok(Some(user)) => user,
        // Too many checks at once: this password was not looked at.
        Err(PasswordCheckError::Overloaded) => {
            return HttpResponse::ServiceUnavailable()
                .insert_header(("Retry-After", "1"))
                .finish()
        }
        outcome => {
            if let Err(error) = outcome {
                log::error!("the password check of a login did not finish: {error}");
            }
            return HttpResponse::Unauthorized().json(serde_json::json!({
                "error": "Invalid credentials"
            }));
        }
    };

    // Generate JWT token
    match tokens.generate_token(&user) {
        Ok(token) => HttpResponse::Ok().json(TokenResponse {
            token,
            token_type: "Bearer".to_string(),
        }),
        Err(error) => {
            log::error!("no token issued for {}: {error}", user.get_username());
            HttpResponse::InternalServerError().finish()
        }
    }
}

/// Upgrades the request, then sends each text message back under the name of
/// the user. Call it once the origin and the user are checked: the
/// connection keeps the user of its handshake until it closes, even when the
/// token expires in the meantime.
fn echo(
    req: &HttpRequest,
    stream: web::Payload,
    user: Option<User>,
) -> Result<HttpResponse, actix_web::Error> {
    let (response, mut session, mut messages) = actix_ws::handle(req, stream)?;

    actix_web::rt::spawn(async move {
        let name = user.as_ref().map_or("anonymous", User::get_username);
        if session.text(format!("Welcome, {name}!")).await.is_err() {
            return;
        }

        while let Some(Ok(message)) = messages.next().await {
            let sent = match message {
                // A message that needs a role checks it: the handshake only
                // checked who may connect.
                Message::Text(text) if text.trim() == "admin-command" => {
                    if user.as_ref().is_some_and(|user| user.has_role("ADMIN")) {
                        session.text("Admin command executed!").await
                    } else {
                        session.text("Error: Admin role required").await
                    }
                }
                Message::Text(text) => session.text(format!("[{name}] {text}")).await,
                Message::Ping(bytes) => session.pong(&bytes).await,
                Message::Close(_) => break,
                _ => Ok(()),
            };
            if sent.is_err() {
                break;
            }
        }
        log::info!("WebSocket closed for user: {name}");
    });

    Ok(response)
}

/// WebSocket endpoint that checks the handshake step by step: origin (CSWSH
/// prevention), then user (`401`), then authority (`403`).
#[get("/ws")]
async fn ws_handler(
    req: HttpRequest,
    stream: web::Payload,
    origins: web::Data<OriginValidator>,
) -> Result<HttpResponse, actix_web::Error> {
    let user =
        WebSocketUser::extract_with_origin(&req, &origins)?.require_authority("ws:connect")?;

    echo(&req, stream, Some(user.into_inner()))
}

/// WebSocket endpoint with the same checks, described once in a
/// `WebSocketSecurityConfig`.
#[get("/ws/config")]
async fn ws_config_handler(
    req: HttpRequest,
    stream: web::Payload,
    config: web::Data<WebSocketSecurityConfig>,
) -> Result<HttpResponse, actix_web::Error> {
    let user = config.validate_upgrade(&req)?.into_user();

    echo(&req, stream, user)
}

/// Public WebSocket endpoint (no auth required, origin check only)
#[get("/ws/public")]
async fn ws_public_handler(
    req: HttpRequest,
    stream: web::Payload,
    origins: web::Data<OriginValidator>,
    user: OptionalUser,
) -> Result<HttpResponse, actix_web::Error> {
    origins.validate(&req)?;

    echo(&req, stream, user.into_inner())
}

/// Index page
#[get("/")]
async fn index() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": "WebSocket Authentication Example",
        "endpoints": {
            "POST /login": "Get JWT token",
            "GET /ws": "Secure WebSocket (auth + origin)",
            "GET /ws/config": "WebSocketSecurityConfig example",
            "GET /ws/public": "Public WebSocket (origin check only)",
            "GET /test": "Browser test page"
        },
        "usage": {
            "1": "Get token: POST /login with {username, password}",
            "2": "Connect: WebSocket to /ws with Authorization: Bearer <token>"
        }
    }))
}

/// Simple test page with JavaScript WebSocket client
#[get("/test")]
async fn test_page() -> impl Responder {
    HttpResponse::Ok().content_type("text/html").body(
        r#"<!DOCTYPE html>
<html>
<head>
    <title>WebSocket Auth Test</title>
    <style>
        body { font-family: sans-serif; padding: 20px; max-width: 800px; margin: 0 auto; }
        pre { white-space: pre-wrap; overflow-wrap: anywhere; background: #f0f0f0; padding: 10px; }
        #log { background: #f0f0f0; padding: 10px; height: 300px; overflow-y: scroll; font-family: monospace; }
        input, button { margin: 5px; padding: 8px; }
        button { cursor: pointer; background: #007bff; color: white; border: none; border-radius: 4px; }
        button:hover { background: #0056b3; }
        .section { margin: 20px 0; padding: 15px; border: 1px solid #ddd; border-radius: 4px; }
        h2 { margin-top: 0; }
    </style>
</head>
<body>
    <h1>WebSocket Authentication Test</h1>

    <div class="section">
        <h2>1. Connect as anonymous</h2>
        <p>A page cannot set the <code>Authorization</code> header of a WebSocket: it only reaches the public endpoint.</p>
        <button onclick="connectPublic()">Connect to /ws/public</button>
        <button onclick="disconnect()">Disconnect</button>
    </div>

    <div class="section">
        <h2>2. Send Message</h2>
        <input id="message" placeholder="message" style="width: 300px;">
        <button onclick="send()">Send</button>
        <button onclick="sendAdminCmd()">Send Admin Command</button>
        <p>The admin command is refused here: the connection has no user.</p>
    </div>

    <div class="section">
        <h2>Log</h2>
        <div id="log"></div>
    </div>

    <div class="section">
        <h2>3. Connect with a token</h2>
        <input id="username" placeholder="username" value="admin">
        <input id="password" type="password" placeholder="password" value="admin">
        <button onclick="login()">Login</button>
        <p>Then run this command, and send <code>admin-command</code>:</p>
        <pre id="command">Log in to get the command</pre>
        <p>It needs websocat: <code>cargo install websocat</code></p>
    </div>

    <script>
        let ws = null;

        function log(msg) {
            const el = document.getElementById('log');
            const time = new Date().toLocaleTimeString();
            // Text, not markup: a message may come from another user
            el.append(`[${time}] ${msg}`, document.createElement('br'));
            el.scrollTop = el.scrollHeight;
        }

        async function login() {
            const username = document.getElementById('username').value;
            const password = document.getElementById('password').value;

            try {
                const res = await fetch('/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, password })
                });
                const data = await res.json();

                if (data.token) {
                    document.getElementById('command').textContent =
                        'websocat "ws://localhost:8080/ws" \\\n' +
                        `  -H "Authorization: Bearer ${data.token}" \\\n` +
                        '  -H "Origin: http://localhost:8080"';
                    log('Login successful!');
                } else {
                    log('Login failed: ' + JSON.stringify(data));
                }
            } catch (e) {
                log('Login error: ' + e);
            }
        }

        function connectPublic() {
            if (ws) ws.close();
            log('Connecting to /ws/public...');
            ws = new WebSocket('ws://localhost:8080/ws/public');
            setupWs();
        }

        function setupWs() {
            ws.onopen = () => log('Connected!');
            ws.onmessage = (e) => log('Received: ' + e.data);
            ws.onclose = () => log('Disconnected');
            ws.onerror = (e) => log('Error occurred');
        }

        function disconnect() {
            if (ws) {
                ws.close();
                log('Disconnecting...');
            }
        }

        function send() {
            if (!ws || ws.readyState !== WebSocket.OPEN) {
                log('Not connected!');
                return;
            }
            const msg = document.getElementById('message').value;
            ws.send(msg);
            log('Sent: ' + msg);
        }

        function sendAdminCmd() {
            if (!ws || ws.readyState !== WebSocket.OPEN) {
                log('Not connected!');
                return;
            }
            ws.send('admin-command');
            log('Sent: admin-command');
        }
    </script>
</body>
</html>"#,
    )
}

/// Builds the server on a listener, so that the tests can pick a free port.
pub fn run(listener: TcpListener) -> std::io::Result<Server> {
    let users = web::Data::new(users());
    let tokens = web::Data::new(JwtTokenService::new(JWT_CONFIG.clone()));

    // The origins of the pages that may open a connection. Local development
    // values: list the `https://` origins of the application in production.
    let allowed_origins = ["http://localhost:8080", "http://127.0.0.1:8080"];

    let origins = web::Data::new(OriginValidator::new(&allowed_origins));

    let ws_config = web::Data::new(
        WebSocketSecurityConfig::new()
            .allowed_origins(allowed_origins.map(String::from).to_vec())
            .require_authentication(true)
            .required_authorities(vec!["ws:connect".into()]),
    );

    let server = HttpServer::new(move || {
        App::new()
            .app_data(users.clone())
            .app_data(tokens.clone())
            .app_data(origins.clone())
            .app_data(ws_config.clone())
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(jwt_authenticator)
                    // No URL rules: each WebSocket handler checks the user
                    // itself, the others are public.
                    .method_security_only(),
            )
            .service(index)
            .service(test_page)
            .service(login)
            .service(ws_handler)
            .service(ws_config_handler)
            .service(ws_public_handler)
    })
    .listen(listener)?
    .run();
    Ok(server)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    let server = run(TcpListener::bind("127.0.0.1:8080")?)?;

    println!("=== WebSocket Authentication Example ===");
    println!("Server running at http://localhost:8080");
    println!();
    println!("Test users: admin:admin, user:user, guest:guest");
    println!();
    println!("Endpoints:");
    println!("  POST /login       - Get JWT token");
    println!("  GET  /ws          - Secure WebSocket (auth + origin)");
    println!("  GET  /ws/config   - WebSocketSecurityConfig example");
    println!("  GET  /ws/public   - Public WebSocket (origin only)");
    println!("  GET  /test        - Browser test page");
    println!();
    println!("Test with websocat:");
    println!("  TOKEN=$(curl -s -X POST http://localhost:8080/login \\");
    println!("    -H 'Content-Type: application/json' \\");
    println!("    -d '{{\"username\":\"admin\",\"password\":\"admin\"}}' | jq -r '.token')");
    println!();
    println!(
        "  websocat 'ws://localhost:8080/ws' -H \"Authorization: Bearer $TOKEN\" -H \"Origin: http://localhost:8080\""
    );
    println!();

    server.await
}
