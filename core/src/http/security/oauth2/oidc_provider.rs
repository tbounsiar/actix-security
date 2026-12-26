//! The OIDC provider as discovery described it, discovered again when its
//! signing keys change. Same limits as `resource_server::JwkSetDecoder`.

use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use openidconnect::core::{CoreIdToken, CoreIdTokenClaims};
use openidconnect::{ClaimsVerificationError, Nonce};

use super::http::HttpClient;
use super::{DiscoveredCoreClient, OAuth2Client, OAuth2Config, OAuth2Error};

/// When discovery runs again, and how long its last result may be used.
#[derive(Clone, Copy, Debug)]
pub(super) struct RefreshLimits {
    /// Age from which a login refreshes the keys, so that a key the provider
    /// withdrew stops being accepted.
    pub(super) ttl: Duration,
    /// Age from which the keys verify nothing, when no refresh succeeded.
    pub(super) max_stale: Duration,
    /// Minimum time between two discoveries, failed ones included.
    pub(super) cooldown: Duration,
}

impl Default for RefreshLimits {
    fn default() -> Self {
        Self {
            ttl: Duration::from_secs(5 * 60),
            max_stale: Duration::from_secs(60 * 60),
            cooldown: Duration::from_secs(30),
        }
    }
}

struct Discovered {
    client: Arc<DiscoveredCoreClient>,
    fetched_at: Instant,
    last_attempt: Instant,
    last_attempt_failed: bool,
    generation: u64,
}

pub(super) struct OidcProvider {
    issuer: String,
    limits: RefreshLimits,
    discovered: RwLock<Discovered>,
    // Serialises discoveries: concurrent logins that need one share it.
    refresh: tokio::sync::Mutex<()>,
}

enum Check<'t> {
    Valid(&'t CoreIdTokenClaims),
    /// No key verifies the signature, other keys may.
    NoKey,
    /// The claims are wrong, whatever the key.
    Invalid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Refresh {
    /// Wait for a discovery in flight.
    Wait,
    /// Leave it to the discovery in flight, if any.
    IfIdle,
}

/// Undoes the cooldown start of a discovery that never finished because its
/// login was dropped. Otherwise a client could keep the keys from being
/// refreshed by opening and closing connections.
struct AttemptGuard<'a> {
    provider: &'a OidcProvider,
    previous: Instant,
    started: Instant,
    armed: bool,
}

impl Drop for AttemptGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut discovered = self.provider.write();
            if discovered.last_attempt == self.started {
                discovered.last_attempt = self.previous;
            }
        }
    }
}

impl OidcProvider {
    /// Runs the first discovery.
    pub(super) async fn discover(
        config: &OAuth2Config,
        issuer: String,
        http_client: &HttpClient,
    ) -> Result<Self, OAuth2Error> {
        let client = OAuth2Client::create_oidc_client(config, &issuer, http_client).await?;
        let now = Instant::now();
        Ok(Self {
            issuer,
            limits: RefreshLimits::default(),
            discovered: RwLock::new(Discovered {
                client: Arc::new(client),
                fetched_at: now,
                last_attempt: now,
                last_attempt_failed: false,
                generation: 0,
            }),
            refresh: tokio::sync::Mutex::new(()),
        })
    }

    pub(super) fn client(&self) -> Arc<DiscoveredCoreClient> {
        Arc::clone(&self.read().client)
    }

    /// Verifies an ID token and returns its claims.
    ///
    /// When no known key fits its signature, the provider may have changed
    /// its keys: they are refreshed and the same token is verified again.
    pub(super) async fn verify<'t>(
        &self,
        config: &OAuth2Config,
        http_client: &HttpClient,
        id_token: &'t CoreIdToken,
        nonce: &Nonce,
    ) -> Result<&'t CoreIdTokenClaims, OAuth2Error> {
        let (first, generation) = self.check(id_token, nonce);
        let mode = match first {
            Check::Invalid => return Err(invalid_id_token()),
            Check::Valid(claims) if !self.refresh_is_due() => return Ok(claims),
            Check::Valid(_) => Refresh::IfIdle,
            // Even within the cooldown: a discovery may be in flight.
            Check::NoKey => Refresh::Wait,
        };
        self.refresh(config, http_client, generation, mode).await;
        // After a failed refresh the former keys still serve, up to
        // `max_stale`. After a successful one, a key that is gone does not.
        match self.check(id_token, nonce).0 {
            Check::Valid(claims) => Ok(claims),
            Check::NoKey if self.read().last_attempt_failed => Err(OAuth2Error::Discovery(
                "the signing keys of the provider could not be refreshed".to_string(),
            )),
            Check::NoKey | Check::Invalid => Err(invalid_id_token()),
        }
    }

    /// Verifies with the current keys, and returns their generation.
    fn check<'t>(&self, id_token: &'t CoreIdToken, nonce: &Nonce) -> (Check<'t>, u64) {
        let (client, fetched_at, generation) = {
            let discovered = self.read();
            (
                Arc::clone(&discovered.client),
                discovered.fetched_at,
                discovered.generation,
            )
        };
        if fetched_at.elapsed() >= self.limits.max_stale {
            return (Check::NoKey, generation);
        }
        let check = match id_token.claims(&client.id_token_verifier(), nonce) {
            Ok(claims) => Check::Valid(claims),
            // Not only an unknown `kid`: without one, or when the provider
            // reuses it, a new key shows as a signature that does not match.
            Err(ClaimsVerificationError::SignatureVerification(_)) => Check::NoKey,
            Err(_) => Check::Invalid,
        };
        (check, generation)
    }

    fn refresh_is_due(&self) -> bool {
        let discovered = self.read();
        discovered.fetched_at.elapsed() >= self.limits.ttl
            && discovered.last_attempt.elapsed() >= self.limits.cooldown
    }

    /// Runs discovery again, with all its checks, unless another login did
    /// since `seen_generation` was read or the cooldown forbids it.
    async fn refresh(
        &self,
        config: &OAuth2Config,
        http_client: &HttpClient,
        seen_generation: u64,
        mode: Refresh,
    ) {
        let _lock = match mode {
            Refresh::Wait => self.refresh.lock().await,
            Refresh::IfIdle => match self.refresh.try_lock() {
                Ok(lock) => lock,
                Err(_) => return,
            },
        };
        let mut attempt = {
            let mut discovered = self.write();
            if discovered.generation != seen_generation
                || discovered.last_attempt.elapsed() < self.limits.cooldown
            {
                return;
            }
            let started = Instant::now();
            AttemptGuard {
                provider: self,
                previous: std::mem::replace(&mut discovered.last_attempt, started),
                started,
                armed: true,
            }
        };

        let result = OAuth2Client::create_oidc_client(config, &self.issuer, http_client).await;
        attempt.armed = false;
        let mut discovered = self.write();
        discovered.last_attempt_failed = result.is_err();
        if let Ok(client) = result {
            discovered.client = Arc::new(client);
            discovered.fetched_at = Instant::now();
            discovered.generation += 1;
        } else {
            #[cfg(feature = "audit")]
            tracing::warn!(
                target: "actix_security::audit",
                event_type = "JWKS_REFRESH_FAILED",
                issuer = ?self.issuer,
                "OIDC discovery failed; the former signing keys stay in use for a limited time"
            );
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, Discovered> {
        // A poisoned lock only means a panic while holding it; the content is
        // still a consistent snapshot.
        self.discovered
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Discovered> {
        self.discovered
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

fn invalid_id_token() -> OAuth2Error {
    OAuth2Error::TokenValidation("ID token verification failed".to_string())
}

#[cfg(test)]
mod tests {
    use super::super::{Flow, OidcUser, HTTP_TIMEOUT, MAX_RESPONSE_BYTES};
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use futures_util::future::join_all;
    use openidconnect::core::{CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey};
    use openidconnect::{JsonWebKeyId, PrivateSigningKey};
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use serde_json::{json, Value};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::{Mutex, OnceLock};
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Two signing keys, with the ids `first` and `second`.
    fn keys() -> &'static [CoreRsaPrivateSigningKey; 2] {
        static KEYS: OnceLock<[CoreRsaPrivateSigningKey; 2]> = OnceLock::new();
        KEYS.get_or_init(|| {
            ["first", "second"].map(|kid| {
                let key = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
                let pem = key.to_pkcs1_pem(Default::default()).unwrap();
                let kid = JsonWebKeyId::new(kid.to_string());
                CoreRsaPrivateSigningKey::from_pem(&pem, Some(kid)).unwrap()
            })
        })
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Fault {
        None,
        Down,
        Stalled,
        OtherIssuer,
        InsecureEndpoint,
        OversizedKeys,
    }

    struct State {
        /// Index of the key that signs, and of the ones in the JWK Set.
        signer: usize,
        published: Vec<usize>,
        with_kid: bool,
        fault: Fault,
        discoveries: usize,
        token_requests: usize,
    }

    struct Provider {
        addr: SocketAddr,
        state: Arc<Mutex<State>>,
    }

    impl Provider {
        fn start() -> Self {
            // Slow to generate: not while a client waits for them.
            keys();
            let state = Arc::new(Mutex::new(State {
                signer: 0,
                published: vec![0],
                with_kid: true,
                fault: Fault::None,
                discoveries: 0,
                token_requests: 0,
            }));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let shared = Arc::clone(&state);
            std::thread::spawn(move || {
                while let Ok((stream, _)) = listener.accept() {
                    let state = Arc::clone(&shared);
                    std::thread::spawn(move || answer(stream, addr, &state));
                }
            });
            Self { addr, state }
        }

        fn state(&self) -> std::sync::MutexGuard<'_, State> {
            self.state.lock().unwrap()
        }

        /// The second key replaces the first one.
        fn rotate(&self) {
            let mut state = self.state();
            state.signer = 1;
            state.published = vec![1];
        }

        async fn client(&self, limits: RefreshLimits) -> OAuth2Client {
            let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
                .registration_id("corporate")
                .issuer_uri(format!("http://{}", self.addr))
                .dangerous_allow_http();
            let mut client = OAuth2Client::new(config).await.unwrap();
            set_limits(&mut client, limits);
            client
        }
    }

    fn set_limits(client: &mut OAuth2Client, limits: RefreshLimits) {
        let Flow::Oidc(provider) = &mut client.flow else {
            panic!("not an OIDC client");
        };
        Arc::get_mut(provider).unwrap().limits = limits;
    }

    fn answer(mut stream: TcpStream, addr: SocketAddr, state: &Mutex<State>) {
        let request = read_request(&mut stream);
        let path = request.split(' ').nth(1).unwrap_or_default();
        let issuer = format!("http://{addr}");
        let fault = {
            let mut state = state.lock().unwrap();
            match path {
                "/token" => state.token_requests += 1,
                "/certs" => {}
                _ => state.discoveries += 1,
            }
            state.fault
        };
        if fault == Fault::Stalled && path != "/token" {
            std::thread::sleep(Duration::from_secs(4));
        }
        // GitHub answers 403 as well.
        let user_agent = concat!("actix-security/", env!("CARGO_PKG_VERSION"));
        let identified = request.lines().any(|line| {
            line.split_once(": ").is_some_and(|(name, value)| {
                name.eq_ignore_ascii_case("user-agent") && value == user_agent
            })
        });
        let status = match fault {
            _ if !identified => "403 Forbidden",
            Fault::Down if path != "/token" => "503 Service Unavailable",
            _ => "200 OK",
        };
        let mut body = match path {
            "/certs" => {
                let published = state.lock().unwrap().published.clone();
                let keys: Vec<_> = published
                    .iter()
                    .map(|&index| keys()[index].as_verification_key())
                    .collect();
                json!({ "keys": keys }).to_string()
            }
            "/token" => {
                // The test sends the nonce as the authorization code.
                let nonce = request
                    .split(['&', '\n'])
                    .find_map(|field| field.strip_prefix("code="))
                    .unwrap();
                let (signer, with_kid) = {
                    let state = state.lock().unwrap();
                    (state.signer, state.with_kid)
                };
                json!({
                    "access_token": "t", "token_type": "bearer",
                    "id_token": id_token(&issuer, nonce, signer, with_kid),
                })
                .to_string()
            }
            _ => json!({
                "issuer": match fault {
                    Fault::OtherIssuer => "http://127.0.0.1:1",
                    _ => issuer.as_str(),
                },
                "authorization_endpoint": format!("{issuer}/auth"),
                "token_endpoint": match fault {
                    Fault::InsecureEndpoint => format!("ftp://{addr}/token"),
                    _ => format!("{issuer}/token"),
                },
                "jwks_uri": format!("{issuer}/certs"),
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
            })
            .to_string(),
        };
        if fault == Fault::OversizedKeys && path == "/certs" {
            body.push_str(&" ".repeat(MAX_RESPONSE_BYTES));
        }
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
    }

    fn read_request(stream: &mut TcpStream) -> String {
        let mut request = String::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            request.push_str(&String::from_utf8_lossy(&buf[..n]));
            let Some((head, body)) = request.split_once("\r\n\r\n") else {
                if n == 0 {
                    return request;
                }
                continue;
            };
            let length = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .map_or(0, |(_, value)| value.trim().parse().unwrap());
            if n == 0 || body.len() >= length {
                return request;
            }
        }
    }

    fn id_token(issuer: &str, nonce: &str, signer: usize, with_kid: bool) -> String {
        let key = &keys()[signer];
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut header = json!({"alg": "RS256"});
        if with_kid {
            header["kid"] = ["first", "second"][signer].into();
        }
        let claims = json!({
            "iss": issuer, "sub": "12345", "aud": "client-id",
            "iat": now, "exp": now + 300, "nonce": nonce,
        });
        let encode = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let input = format!("{}.{}", encode(&header), encode(&claims));
        let signature = key
            .sign(
                &CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
                input.as_bytes(),
            )
            .unwrap();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    async fn login(client: &OAuth2Client) -> Result<OidcUser, OAuth2Error> {
        let (_, _, verifier, nonce) = client.authorization_url();
        let nonce = nonce.unwrap();
        client
            .exchange_code(nonce.secret(), verifier, Some(&nonce))
            .await
            .map(|(_, user)| user.unwrap())
    }

    /// Lets the next login refresh the keys if it needs to.
    fn cooled_down() -> RefreshLimits {
        RefreshLimits {
            cooldown: Duration::ZERO,
            ..Default::default()
        }
    }

    #[actix_web::test]
    async fn login_works_after_a_key_rotation() {
        for with_kid in [true, false] {
            let provider = Provider::start();
            provider.state().with_kid = with_kid;
            let client = provider.client(cooled_down()).await;
            login(&client).await.unwrap();
            assert_eq!(provider.state().discoveries, 1);

            provider.rotate();
            let user = login(&client).await.unwrap();
            assert_eq!(user.oauth2_user.sub, "12345");
            login(&client).await.unwrap();

            let state = provider.state();
            assert_eq!(state.discoveries, 2);
            // One per login: the refresh does not spend the code again.
            assert_eq!(state.token_requests, 3);
        }
    }

    #[actix_web::test]
    async fn clones_and_concurrent_logins_share_a_refresh() {
        let provider = Provider::start();
        let client = provider.client(cooled_down()).await;
        provider.rotate();

        let clones = vec![client; 5];
        for result in join_all(clones.iter().map(login)).await {
            result.unwrap();
        }
        assert_eq!(provider.state().discoveries, 2);
    }

    #[actix_web::test]
    async fn unknown_key_is_refused_without_a_fetch_per_login() {
        let provider = Provider::start();
        let mut client = provider.client(cooled_down()).await;
        provider.state().signer = 1;

        let refused = |result| matches!(result, Err(OAuth2Error::TokenValidation(_)));
        assert!(refused(login(&client).await));
        assert_eq!(provider.state().discoveries, 2);

        set_limits(&mut client, RefreshLimits::default());
        for _ in 0..3 {
            assert!(refused(login(&client).await));
        }
        for result in join_all((0..5).map(|_| login(&client))).await {
            assert!(refused(result));
        }
        assert_eq!(provider.state().discoveries, 2);

        // The good key still works.
        provider.state().signer = 0;
        login(&client).await.unwrap();
    }

    #[actix_web::test]
    async fn wrong_claims_do_not_cause_a_refresh() {
        let provider = Provider::start();
        let client = provider.client(cooled_down()).await;
        let (_, _, verifier, nonce) = client.authorization_url();
        let result = client
            .exchange_code("another-nonce", verifier, nonce.as_ref())
            .await;
        assert!(matches!(result, Err(OAuth2Error::TokenValidation(_))));
        assert_eq!(provider.state().discoveries, 1);
    }

    #[actix_web::test]
    async fn withdrawn_key_is_refused_once_the_keys_are_refreshed() {
        let provider = Provider::start();
        let mut client = provider.client(cooled_down()).await;
        provider.state().published = vec![1];

        login(&client).await.unwrap();
        assert_eq!(provider.state().discoveries, 1);

        let ttl = Duration::ZERO;
        set_limits(
            &mut client,
            RefreshLimits {
                ttl,
                ..cooled_down()
            },
        );
        let result = login(&client).await;
        assert!(matches!(result, Err(OAuth2Error::TokenValidation(_))));
        assert_eq!(provider.state().discoveries, 2);
    }

    #[actix_web::test]
    async fn former_keys_serve_for_a_limited_time_when_a_refresh_fails() {
        for fault in [
            Fault::Down,
            Fault::Stalled,
            Fault::OtherIssuer,
            Fault::InsecureEndpoint,
            Fault::OversizedKeys,
        ] {
            let provider = Provider::start();
            let mut client = provider
                .client(RefreshLimits {
                    ttl: Duration::ZERO,
                    ..cooled_down()
                })
                .await;
            if fault == Fault::Stalled {
                client.http_client =
                    HttpClient::new(Duration::from_secs(2), MAX_RESPONSE_BYTES).unwrap();
            }
            let unavailable = |result| matches!(result, Err(OAuth2Error::Discovery(_)));

            // The refresh fails, the token is signed by a key known before.
            provider.state().fault = fault;
            login(&client).await.unwrap();
            assert_eq!(provider.state().discoveries, 2, "{fault:?}");

            // A key published since cannot be read.
            provider.rotate();
            assert!(unavailable(login(&client).await), "{fault:?}");
            assert_eq!(provider.state().discoveries, 3, "{fault:?}");
            // Nor is it asked for again at once.
            set_limits(&mut client, RefreshLimits::default());
            assert!(unavailable(login(&client).await), "{fault:?}");
            assert_eq!(provider.state().discoveries, 3, "{fault:?}");

            // The known key is too old.
            provider.state().signer = 0;
            login(&client).await.unwrap();
            set_limits(
                &mut client,
                RefreshLimits {
                    max_stale: Duration::ZERO,
                    ..Default::default()
                },
            );
            assert!(unavailable(login(&client).await), "{fault:?}");

            // The provider is back.
            provider.rotate();
            provider.state().fault = Fault::None;
            client.http_client = HttpClient::new(HTTP_TIMEOUT, MAX_RESPONSE_BYTES).unwrap();
            set_limits(&mut client, cooled_down());
            login(&client).await.unwrap();
        }
    }

    #[actix_web::test]
    async fn dropped_login_does_not_start_the_cooldown() {
        let provider = Provider::start();
        let cooldown = Duration::from_secs(1);
        let client = provider
            .client(RefreshLimits {
                cooldown,
                ..Default::default()
            })
            .await;
        provider.rotate();
        provider.state().fault = Fault::Stalled;
        tokio::time::sleep(cooldown).await;

        let refreshing = async {
            while provider.state().discoveries < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            result = login(&client) => panic!("the login was not dropped: {result:?}"),
            () = refreshing => {}
        }

        provider.state().fault = Fault::None;
        login(&client).await.unwrap();
        assert_eq!(provider.state().discoveries, 3);
    }

    #[test]
    fn default_limits() {
        let limits = RefreshLimits::default();
        assert_eq!(limits.ttl, Duration::from_secs(300));
        assert_eq!(limits.max_stale, Duration::from_secs(3600));
        assert_eq!(limits.cooldown, Duration::from_secs(30));
    }
}
