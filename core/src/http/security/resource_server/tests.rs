use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use futures_util::future::BoxFuture;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde_json::{json, Value};

use super::jwks::JwkSetFetcher;
use super::*;

const ISSUER: &str = "https://idp.example.com";
const AUDIENCE: &str = "orders-api";

static KEY_A: OnceLock<RsaPrivateKey> = OnceLock::new();
static KEY_B: OnceLock<RsaPrivateKey> = OnceLock::new();
const URI: &str = "https://idp.example.com/jwks";

fn key_a() -> &'static RsaPrivateKey {
    KEY_A.get_or_init(|| RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap())
}

fn key_b() -> &'static RsaPrivateKey {
    KEY_B.get_or_init(|| RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap())
}

fn jwk(key: &RsaPrivateKey, kid: &str) -> Value {
    json!({
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": "RS256",
        "n": URL_SAFE_NO_PAD.encode(key.n().to_bytes_be()),
        "e": URL_SAFE_NO_PAD.encode(key.e().to_bytes_be()),
    })
}

fn jwk_set(keys: Vec<Value>) -> Vec<u8> {
    serde_json::to_vec(&json!({ "keys": keys })).unwrap()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn claims() -> Value {
    json!({
        "sub": "alice",
        "iss": ISSUER,
        "aud": AUDIENCE,
        "exp": now() + 300,
        "scope": "orders:read",
    })
}

fn sign_with(key: &RsaPrivateKey, alg: Algorithm, kid: Option<&str>, claims: &Value) -> String {
    let mut header = Header::new(alg);
    header.kid = kid.map(str::to_owned);
    let pem = key.to_pkcs1_pem(LineEnding::LF).unwrap();
    encode(
        &header,
        claims,
        &EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn sign(key: &RsaPrivateKey, kid: &str, claims: &Value) -> String {
    sign_with(key, Algorithm::RS256, Some(kid), claims)
}

/// Serves a JWK Set document from memory; `None` simulates a failed fetch.
#[derive(Clone, Default)]
struct FakeFetcher {
    body: Arc<Mutex<Option<Vec<u8>>>>,
    calls: Arc<AtomicUsize>,
    hang: Arc<std::sync::atomic::AtomicBool>,
    /// Makes each fetch yield once before answering, so concurrent requests
    /// see it in flight.
    slow: Arc<std::sync::atomic::AtomicBool>,
    panics: Arc<std::sync::atomic::AtomicBool>,
}

impl FakeFetcher {
    fn serving(body: Vec<u8>) -> Self {
        let fetcher = Self::default();
        fetcher.set(Some(body));
        fetcher
    }

    fn set(&self, body: Option<Vec<u8>>) {
        *self.body.lock().unwrap() = body;
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl JwkSetFetcher for FakeFetcher {
    fn fetch(&self) -> BoxFuture<'static, Result<Vec<u8>, ResourceServerError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.hang.load(Ordering::SeqCst) {
            return Box::pin(futures_util::future::pending());
        }
        let body = self.body.lock().unwrap().clone();
        let slow = self.slow.load(Ordering::SeqCst);
        let panics = self.panics.load(Ordering::SeqCst);
        Box::pin(async move {
            assert!(!panics, "the fetcher panics");
            if slow {
                YieldOnce(false).await;
            }
            body.ok_or(ResourceServerError::JwksUnavailable)
        })
    }
}

/// Returns `Pending` once, then `Ready`.
struct YieldOnce(bool);

impl std::future::Future for YieldOnce {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        if self.0 {
            return std::task::Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    }
}

fn config() -> JwkSetConfig {
    config_for(URI)
}

fn config_for(uri: &str) -> JwkSetConfig {
    JwkSetConfig::new(uri).issuer(ISSUER).audience(AUDIENCE)
}

fn decoder(config: JwkSetConfig, fetcher: &FakeFetcher) -> JwkSetDecoder {
    JwkSetDecoder::with_fetcher(config, Box::new(fetcher.clone())).unwrap()
}

mod configuration {
    use super::*;

    #[test]
    fn requires_https() {
        let err = JwkSetDecoder::new(config_for("http://idp.example.com/jwks")).unwrap_err();
        assert!(matches!(err, ResourceServerError::Configuration(_)));
        assert!(JwkSetDecoder::new(config()).is_ok());
        assert!(JwkSetDecoder::new(
            config_for("http://localhost:8080/jwks").dangerous_allow_http()
        )
        .is_ok());
    }

    #[test]
    fn rejects_invalid_uri() {
        assert!(JwkSetDecoder::new(config_for("not a uri")).is_err());
        assert!(JwkSetDecoder::new(config_for("file:///etc/jwks.json")).is_err());
    }

    fn refusal(config: JwkSetConfig) -> String {
        match JwkSetDecoder::new(config) {
            Err(ResourceServerError::Configuration(message)) => message,
            other => panic!("built or failed otherwise: {other:?}"),
        }
    }

    #[test]
    fn issuer_and_audience_are_required_unless_given_up() {
        let bare = || JwkSetConfig::new(URI);

        assert!(refusal(bare()).contains("allow_any_issuer"));
        assert!(refusal(bare().audience(AUDIENCE)).contains("allow_any_issuer"));
        assert!(refusal(bare().allow_any_audience()).contains("allow_any_issuer"));
        assert!(refusal(bare().issuer(ISSUER)).contains("allow_any_audience"));
        assert!(refusal(bare().allow_any_issuer()).contains("allow_any_audience"));

        for config in [
            bare().issuer(ISSUER).audience(AUDIENCE),
            bare().issuer(ISSUER).allow_any_audience(),
            bare().allow_any_issuer().audience(AUDIENCE),
            bare().allow_any_issuer().allow_any_audience(),
        ] {
            assert!(JwkSetDecoder::new(config).is_ok());
        }
    }

    #[test]
    fn contradictory_or_blank_issuer_and_audience_are_refused() {
        assert!(refusal(config().allow_any_issuer()).contains("contradict"));
        assert!(refusal(config().allow_any_audience()).contains("contradict"));
        assert!(refusal(config().issuer(" ")).contains("blank"));
        assert!(refusal(config().audience("")).contains("blank"));
    }

    #[test]
    fn rejects_empty_or_hmac_algorithms() {
        let fetcher = FakeFetcher::default();
        for algorithms in [vec![], vec![Algorithm::RS256, Algorithm::HS256]] {
            let result = JwkSetDecoder::with_fetcher(
                config().algorithms(algorithms),
                Box::new(fetcher.clone()),
            );
            assert!(matches!(result, Err(ResourceServerError::Configuration(_))));
        }
    }
}

mod decoding {
    use super::*;

    #[actix_web::test]
    async fn valid_token_returns_claims() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);
        let decoded = decoder
            .decode(&sign(key_a(), "a", &claims()))
            .await
            .unwrap();
        assert_eq!(decoded["sub"], "alice");
        // A second token reuses the cached keys.
        decoder
            .decode(&sign(key_a(), "a", &claims()))
            .await
            .unwrap();
        assert_eq!(fetcher.calls(), 1);
    }

    #[actix_web::test]
    async fn token_signed_by_another_key_is_rejected() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);
        let forged = sign(key_b(), "a", &claims());
        assert_eq!(
            decoder.decode(&forged).await,
            Err(ResourceServerError::InvalidToken)
        );
    }

    #[actix_web::test]
    async fn tampered_payload_is_rejected() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);
        let token = sign(key_a(), "a", &claims());
        let mut parts: Vec<&str> = token.split('.').collect();
        let mut other = claims();
        other["sub"] = json!("mallory");
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&other).unwrap());
        parts[1] = &payload;
        assert_eq!(
            decoder.decode(&parts.join(".")).await,
            Err(ResourceServerError::InvalidToken)
        );
    }

    #[actix_web::test]
    async fn expired_and_not_yet_valid_tokens_are_rejected() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);

        let mut expired = claims();
        expired["exp"] = json!(now() - 3600);
        let mut future = claims();
        future["nbf"] = json!(now() + 3600);
        let mut no_exp = claims();
        no_exp.as_object_mut().unwrap().remove("exp");

        for claims in [expired, future, no_exp] {
            assert_eq!(
                decoder.decode(&sign(key_a(), "a", &claims)).await,
                Err(ResourceServerError::InvalidToken)
            );
        }
    }

    #[actix_web::test]
    async fn wrong_or_missing_issuer_and_audience_are_rejected() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);

        let mut wrong_iss = claims();
        wrong_iss["iss"] = json!("https://evil.example.com");
        let mut wrong_aud = claims();
        wrong_aud["aud"] = json!("other-api");
        let mut no_iss = claims();
        no_iss.as_object_mut().unwrap().remove("iss");
        let mut no_aud = claims();
        no_aud.as_object_mut().unwrap().remove("aud");

        for claims in [wrong_iss, wrong_aud, no_iss, no_aud] {
            assert_eq!(
                decoder.decode(&sign(key_a(), "a", &claims)).await,
                Err(ResourceServerError::InvalidToken)
            );
        }
    }

    #[actix_web::test]
    async fn each_opt_out_gives_up_its_own_check_only() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let any_audience = decoder(
            JwkSetConfig::new(URI).issuer(ISSUER).allow_any_audience(),
            &fetcher,
        );
        let any_issuer = decoder(
            JwkSetConfig::new(URI).allow_any_issuer().audience(AUDIENCE),
            &fetcher,
        );
        let mut other_aud = claims();
        other_aud["aud"] = json!("other-api");
        let mut no_aud = claims();
        no_aud.as_object_mut().unwrap().remove("aud");
        let mut other_iss = claims();
        other_iss["iss"] = json!("https://other.example.com");
        let mut no_iss = claims();
        no_iss.as_object_mut().unwrap().remove("iss");

        for claims in [other_aud, no_aud] {
            let token = sign(key_a(), "a", &claims);
            assert!(any_audience.decode(&token).await.is_ok(), "{claims}");
            assert!(any_issuer.decode(&token).await.is_err(), "{claims}");
        }
        for claims in [other_iss, no_iss] {
            let token = sign(key_a(), "a", &claims);
            assert!(any_issuer.decode(&token).await.is_ok(), "{claims}");
            assert!(any_audience.decode(&token).await.is_err(), "{claims}");
        }
    }

    #[actix_web::test]
    async fn dates_that_are_not_numbers_are_rejected() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);
        let mut dated = claims();
        dated["nbf"] = json!(now() - 60);
        assert!(decoder.decode(&sign(key_a(), "a", &dated)).await.is_ok());

        for name in ["exp", "nbf"] {
            for value in [
                json!(now().to_string()),
                json!("never"),
                json!(true),
                json!(null),
                json!([now()]),
                json!({ "at": now() }),
            ] {
                let mut claims = dated.clone();
                claims[name] = value;
                assert_eq!(
                    decoder.decode(&sign(key_a(), "a", &claims)).await,
                    Err(ResourceServerError::InvalidToken),
                    "{claims}"
                );
            }
        }
    }

    #[actix_web::test]
    async fn algorithm_outside_the_allow_list_is_rejected() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![json!({
            "kty": "RSA",
            "kid": "a",
            "n": URL_SAFE_NO_PAD.encode(key_a().n().to_bytes_be()),
            "e": URL_SAFE_NO_PAD.encode(key_a().e().to_bytes_be()),
        })]));
        let decoder = decoder(config(), &fetcher);
        let token = sign_with(key_a(), Algorithm::RS384, Some("a"), &claims());
        assert_eq!(
            decoder.decode(&token).await,
            Err(ResourceServerError::InvalidToken)
        );
        // Rejected before any key lookup.
        assert_eq!(fetcher.calls(), 0);
    }

    #[actix_web::test]
    async fn hmac_token_using_the_public_key_as_secret_is_rejected() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("a".into());
        let public_der = key_a().n().to_bytes_be();
        let token = encode(
            &header,
            &claims(),
            &EncodingKey::from_secret(&public_der).unwrap(),
        )
        .unwrap();
        assert_eq!(
            decoder.decode(&token).await,
            Err(ResourceServerError::InvalidToken)
        );
    }

    /// Signs `claims` under a header `jsonwebtoken::Header` cannot express.
    fn sign_with_header(header: &Value) -> String {
        let pem = key_a().to_pkcs1_pem(LineEnding::LF).unwrap();
        let message = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims()).unwrap()),
        );
        let signature = jsonwebtoken::crypto::sign(
            message.as_bytes(),
            &EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
            Algorithm::RS256,
        )
        .unwrap();
        format!("{message}.{signature}")
    }

    #[actix_web::test]
    async fn critical_header_extensions_are_rejected() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);
        let plain = json!({"alg": "RS256", "kid": "a"});
        assert!(decoder.decode(&sign_with_header(&plain)).await.is_ok());

        // An unknown parameter that is not critical has to be ignored.
        let mut extended = plain.clone();
        extended["https://example.com/ext"] = json!(true);
        assert!(decoder.decode(&sign_with_header(&extended)).await.is_ok());

        for crit in [
            json!(["https://example.com/ext"]),
            json!(["b64"]),
            json!([]),
            json!("exp"),
            json!(null),
        ] {
            let mut header = extended.clone();
            header["crit"] = crit;
            assert_eq!(
                decoder.decode(&sign_with_header(&header)).await,
                Err(ResourceServerError::InvalidToken),
                "{header}"
            );
        }
    }

    #[actix_web::test]
    async fn sender_constrained_tokens_are_rejected() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);
        for cnf in [
            json!({"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}),
            json!({"x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"}),
            json!(null),
        ] {
            let mut bound = claims();
            bound["cnf"] = cnf;
            assert_eq!(
                decoder.decode(&sign(key_a(), "a", &bound)).await,
                Err(ResourceServerError::InvalidToken)
            );
        }
    }

    #[actix_web::test]
    async fn typ_of_another_kind_of_token_is_rejected_by_default() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);

        let mut accepted = vec![json!({"alg": "RS256", "kid": "a"})];
        for typ in [
            "JWT",
            "jwt",
            "application/jwt",
            "at+jwt",
            "AT+JWT",
            "application/at+jwt",
        ] {
            accepted.push(json!({"alg": "RS256", "kid": "a", "typ": typ}));
        }
        for header in accepted {
            assert!(
                decoder.decode(&sign_with_header(&header)).await.is_ok(),
                "{header}"
            );
        }

        for typ in [
            json!("logout+jwt"),
            json!("dpop+jwt"),
            json!("secevent+jwt"),
            json!("application/logout+jwt"),
            json!("id_token"),
            json!("JOSE"),
            json!(""),
            json!("application/"),
            json!("text/jwt"),
            json!(7),
        ] {
            let header = json!({"alg": "RS256", "kid": "a", "typ": typ});
            assert_eq!(
                decoder.decode(&sign_with_header(&header)).await,
                Err(ResourceServerError::InvalidToken),
                "{header}"
            );
        }
    }

    #[actix_web::test]
    async fn required_typ_replaces_the_default_rule() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let custom = decoder(config().required_typ("example-at+jwt"), &fetcher);
        let access_only = decoder(config().required_typ("at+jwt"), &fetcher);
        let full_name = decoder(config().required_typ("application/at+jwt"), &fetcher);

        for typ in [
            "at+jwt",
            "AT+JWT",
            "application/at+jwt",
            "Application/at+JWT",
        ] {
            let token = sign_with_header(&json!({"alg": "RS256", "kid": "a", "typ": typ}));
            assert!(access_only.decode(&token).await.is_ok(), "{typ}");
            assert!(full_name.decode(&token).await.is_ok(), "{typ}");
        }

        let token = sign_with_header(&json!({"alg": "RS256", "kid": "a", "typ": "example-at+jwt"}));
        assert!(custom.decode(&token).await.is_ok());
        let token = sign(key_a(), "a", &claims());
        assert!(custom.decode(&token).await.is_err());

        let untyped = json!({"alg": "RS256", "kid": "a"});
        let mut others = vec![untyped.clone()];
        for typ in [
            "JWT",
            "",
            "application/",
            "at+jwt2",
            "text/at+jwt",
            "é+jwtapplicat",
        ] {
            let mut header = untyped.clone();
            header["typ"] = json!(typ);
            others.push(header);
        }
        for header in others {
            let token = sign_with_header(&header);
            assert_eq!(
                access_only.decode(&token).await,
                Err(ResourceServerError::InvalidToken),
                "{header}"
            );
        }
    }

    #[actix_web::test]
    async fn unsigned_and_garbage_tokens_are_rejected() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","kid":"a"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims()).unwrap());
        for token in [
            format!("{header}.{payload}."),
            "garbage".to_owned(),
            String::new(),
        ] {
            assert_eq!(
                decoder.decode(&token).await,
                Err(ResourceServerError::InvalidToken)
            );
        }
    }

    #[actix_web::test]
    async fn token_without_kid_needs_a_single_candidate_key() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);
        let token = sign_with(key_a(), Algorithm::RS256, None, &claims());
        assert!(decoder.decode(&token).await.is_ok());

        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a"), jwk(key_b(), "b")]));
        let decoder = super::decoder(config(), &fetcher);
        assert_eq!(
            decoder.decode(&token).await,
            Err(ResourceServerError::UnknownKey)
        );
    }
}

mod key_set {
    use super::*;

    #[actix_web::test]
    async fn symmetric_and_encryption_keys_are_ignored() {
        let mut enc = jwk(key_a(), "enc");
        enc["use"] = json!("enc");
        enc["alg"] = json!("RSA-OAEP");
        let oct = json!({"kty": "oct", "kid": "oct", "k": "c2VjcmV0"});
        let fetcher = FakeFetcher::serving(jwk_set(vec![enc, oct]));
        let decoder = decoder(config(), &fetcher);
        assert_eq!(
            decoder.decode(&sign(key_a(), "enc", &claims())).await,
            Err(ResourceServerError::JwksUnavailable)
        );
    }

    #[actix_web::test]
    async fn unsupported_keys_do_not_discard_the_set() {
        let unknown = json!({"kty": "XYZ", "kid": "x"});
        let malformed = json!({"kty": "RSA", "kid": 7});
        let mut odd_alg = jwk(key_b(), "b");
        odd_alg["alg"] = json!("ES999");
        let fetcher = FakeFetcher::serving(jwk_set(vec![
            unknown,
            malformed,
            json!("not a key"),
            odd_alg,
            jwk(key_a(), "a"),
        ]));
        let decoder = decoder(config(), &fetcher);
        assert!(decoder.decode(&sign(key_a(), "a", &claims())).await.is_ok());
    }

    #[actix_web::test]
    async fn short_rsa_keys_are_ignored() {
        let short = RsaPrivateKey::new(&mut rand::thread_rng(), 1024).unwrap();
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(&short, "short"), jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);
        assert_eq!(
            decoder.decode(&sign(&short, "short", &claims())).await,
            Err(ResourceServerError::UnknownKey)
        );
        assert!(decoder.decode(&sign(key_a(), "a", &claims())).await.is_ok());
    }

    #[actix_web::test]
    async fn ed25519_key_verifies_its_own_algorithm() {
        use jsonwebtoken::jwk::Jwk;

        // PKCS#8 of an Ed25519 key: a fixed prefix, then 32 random bytes.
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend_from_slice(&rand::random::<[u8; 32]>());
        let key = EncodingKey::from_ed_der(&der);
        let mut public = Jwk::from_encoding_key(&key, Algorithm::EdDSA).unwrap();
        public.common.key_id = Some("ed".into());

        let fetcher = FakeFetcher::serving(jwk_set(vec![serde_json::to_value(&public).unwrap()]));
        let decoder = decoder(
            config().algorithms(vec![Algorithm::RS256, Algorithm::EdDSA]),
            &fetcher,
        );
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("ed".into());
        let token = encode(&header, &claims(), &key).unwrap();
        assert!(decoder.decode(&token).await.is_ok());
        let (message, _) = token.rsplit_once('.').unwrap();
        let forged = format!("{message}.{}", URL_SAFE_NO_PAD.encode([7u8; 64]));
        assert_eq!(
            decoder.decode(&forged).await,
            Err(ResourceServerError::InvalidToken)
        );
    }

    #[actix_web::test]
    async fn unknown_kid_triggers_a_refresh_for_rotated_keys() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config().refresh_cooldown(Duration::ZERO), &fetcher);
        decoder
            .decode(&sign(key_a(), "a", &claims()))
            .await
            .unwrap();

        fetcher.set(Some(jwk_set(vec![jwk(key_a(), "a"), jwk(key_b(), "b")])));
        let decoded = decoder
            .decode(&sign(key_b(), "b", &claims()))
            .await
            .unwrap();
        assert_eq!(decoded["sub"], "alice");
        assert_eq!(fetcher.calls(), 2);
    }

    #[actix_web::test]
    async fn unknown_kid_within_cooldown_does_not_fetch() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);
        decoder
            .decode(&sign(key_a(), "a", &claims()))
            .await
            .unwrap();

        for kid in ["x", "y", "z"] {
            assert_eq!(
                decoder.decode(&sign(key_a(), kid, &claims())).await,
                Err(ResourceServerError::UnknownKey)
            );
        }
        assert_eq!(fetcher.calls(), 1);
    }

    #[actix_web::test]
    async fn stale_keys_are_refetched_after_the_ttl() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(
            config()
                .cache_ttl(Duration::ZERO)
                .refresh_cooldown(Duration::ZERO),
            &fetcher,
        );
        decoder
            .decode(&sign(key_a(), "a", &claims()))
            .await
            .unwrap();
        decoder
            .decode(&sign(key_a(), "a", &claims()))
            .await
            .unwrap();
        assert_eq!(fetcher.calls(), 2);
    }

    #[actix_web::test]
    async fn removed_key_stops_working_after_refresh() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(
            config()
                .cache_ttl(Duration::ZERO)
                .refresh_cooldown(Duration::ZERO),
            &fetcher,
        );
        decoder
            .decode(&sign(key_a(), "a", &claims()))
            .await
            .unwrap();

        fetcher.set(Some(jwk_set(vec![jwk(key_b(), "b")])));
        assert_eq!(
            decoder.decode(&sign(key_a(), "a", &claims())).await,
            Err(ResourceServerError::UnknownKey)
        );
    }

    #[actix_web::test]
    async fn failed_refresh_keeps_the_cached_keys() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(
            config()
                .cache_ttl(Duration::ZERO)
                .refresh_cooldown(Duration::ZERO),
            &fetcher,
        );
        decoder
            .decode(&sign(key_a(), "a", &claims()))
            .await
            .unwrap();

        fetcher.set(Some(b"not json".to_vec()));
        assert!(decoder.decode(&sign(key_a(), "a", &claims())).await.is_ok());
        fetcher.set(None);
        assert!(decoder.decode(&sign(key_a(), "a", &claims())).await.is_ok());
        assert_eq!(fetcher.calls(), 3);
    }

    #[actix_web::test]
    async fn unreachable_provider_without_cache_is_reported() {
        let fetcher = FakeFetcher::default();
        let decoder = decoder(config(), &fetcher);
        assert_eq!(
            decoder.decode(&sign(key_a(), "a", &claims())).await,
            Err(ResourceServerError::JwksUnavailable)
        );
    }

    #[actix_web::test]
    async fn concurrent_misses_share_one_fetch() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        // The first request is still fetching when the others look up the
        // key: they must wait for it, not fail.
        fetcher.slow.store(true, Ordering::SeqCst);
        let decoder = decoder(config(), &fetcher);
        let token = sign(key_a(), "a", &claims());
        let (first, second, third) = futures_util::join!(
            decoder.decode(&token),
            decoder.decode(&token),
            decoder.decode(&token)
        );
        assert!(first.is_ok() && second.is_ok() && third.is_ok());
        assert_eq!(fetcher.calls(), 1);
    }

    /// The token may be a good one: that is not a refused login.
    #[cfg(feature = "audit")]
    #[actix_web::test]
    async fn outage_is_not_a_failed_login_in_the_audit_log() {
        use crate::http::security::audit::testing::Captured;
        use crate::http::security::{report, AsyncAuthenticator};
        use actix_web::test::TestRequest;

        let captured = Captured::start();
        let authenticator =
            BearerTokenAuthenticator::new(decoder(config(), &FakeFetcher::default()));
        let token = sign(key_a(), "a", &claims());
        let req = TestRequest::default()
            .insert_header(("Authorization", format!("Bearer {token}")))
            .to_srv_request();

        assert!(authenticator.authenticate_request(&req).await.is_none());
        report::authentication(&req, None, false, true);

        assert_eq!(
            captured.types(),
            ["JWKS_REFRESH_FAILED", "AUTHENTICATION_BACKEND_ERROR"]
        );
        let events = captured.all();
        assert_eq!(events[1].field("error"), "\"JWK Set unavailable\"");
        captured.assert_without(&[&token]);
    }

    #[actix_web::test]
    async fn outage_stays_reported_during_the_cooldown() {
        let fetcher = FakeFetcher::default();
        let decoder = decoder(config(), &fetcher);
        for _ in 0..3 {
            assert_eq!(
                decoder.decode(&sign(key_a(), "a", &claims())).await,
                Err(ResourceServerError::JwksUnavailable)
            );
        }
        assert_eq!(fetcher.calls(), 1);
    }

    #[actix_web::test]
    async fn dropped_request_leaves_its_fetch_running() {
        use futures_util::FutureExt as _;

        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        fetcher.slow.store(true, Ordering::SeqCst);
        let decoder = decoder(config(), &fetcher);
        let token = sign(key_a(), "a", &claims());
        // Polled once, then dropped mid-fetch, as when the client goes away.
        assert!(decoder.decode(&token).now_or_never().is_none());

        assert!(decoder.decode(&token).await.is_ok());
        assert_eq!(fetcher.calls(), 1);
    }

    /// Clients that come and go do not make a fetch each.
    #[actix_web::test]
    async fn dropped_requests_do_not_repeat_the_fetch() {
        use futures_util::FutureExt as _;

        let fetcher = FakeFetcher::default();
        fetcher.hang.store(true, Ordering::SeqCst);
        let decoder = decoder(config(), &fetcher);
        let token = sign(key_a(), "a", &claims());
        for _ in 0..5 {
            assert!(decoder.decode(&token).now_or_never().is_none());
            tokio::task::yield_now().await;
        }
        assert_eq!(fetcher.calls(), 1);
    }

    /// The keys are missing because of the fetch, not because of the token.
    #[actix_web::test]
    async fn fetch_that_panics_counts_as_a_failed_one() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        fetcher.panics.store(true, Ordering::SeqCst);
        let decoder = decoder(config(), &fetcher);
        let token = sign(key_a(), "a", &claims());
        for _ in 0..2 {
            assert_eq!(
                decoder.decode(&token).await,
                Err(ResourceServerError::JwksUnavailable)
            );
        }
        assert_eq!(fetcher.calls(), 1);
    }

    /// The decoder is shared by the workers, and the one that fetches may be
    /// the first to stop.
    #[test]
    fn fetch_whose_runtime_stops_counts_as_a_failed_one() {
        use futures_util::FutureExt as _;

        let fetcher = FakeFetcher::default();
        fetcher.hang.store(true, Ordering::SeqCst);
        let decoder = decoder(config(), &fetcher);
        let token = sign(key_a(), "a", &claims());
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };

        let stopping = runtime();
        stopping.block_on(async {
            assert!(decoder.decode(&token).now_or_never().is_none());
            tokio::task::yield_now().await;
        });
        assert_eq!(fetcher.calls(), 1);
        drop(stopping);

        assert_eq!(
            runtime().block_on(decoder.decode(&token)),
            Err(ResourceServerError::JwksUnavailable)
        );
        assert_eq!(fetcher.calls(), 1);
    }

    #[actix_web::test]
    async fn cached_keys_expire_after_max_stale_when_fetches_fail() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(
            config()
                .cache_ttl(Duration::ZERO)
                .refresh_cooldown(Duration::ZERO)
                .max_stale(Duration::from_millis(200)),
            &fetcher,
        );
        let token = sign(key_a(), "a", &claims());
        decoder.decode(&token).await.unwrap();

        fetcher.set(None);
        assert!(decoder.decode(&token).await.is_ok());
        std::thread::sleep(Duration::from_millis(250));
        assert_eq!(
            decoder.decode(&token).await,
            Err(ResourceServerError::JwksUnavailable)
        );

        fetcher.set(Some(jwk_set(vec![jwk(key_a(), "a")])));
        assert!(decoder.decode(&token).await.is_ok());
    }

    #[actix_web::test]
    async fn keys_are_matched_by_type() {
        // An RSA and an EC key without `alg`, as some providers publish them.
        let mut rsa = jwk(key_a(), "a");
        rsa.as_object_mut().unwrap().remove("alg");
        rsa.as_object_mut().unwrap().remove("kid");
        let ec = json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode([1u8; 32]),
            "y": URL_SAFE_NO_PAD.encode([2u8; 32]),
        });
        let fetcher = FakeFetcher::serving(jwk_set(vec![ec, rsa]));
        let decoder = decoder(
            config().algorithms(vec![Algorithm::ES256, Algorithm::RS256]),
            &fetcher,
        );
        let token = sign_with(key_a(), Algorithm::RS256, None, &claims());
        assert!(decoder.decode(&token).await.is_ok());
    }

    #[actix_web::test]
    async fn explicit_refresh_ignores_the_cooldown() {
        let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
        let decoder = decoder(config(), &fetcher);
        decoder.refresh().await.unwrap();
        decoder.refresh().await.unwrap();
        assert_eq!(fetcher.calls(), 2);
        decoder
            .decode(&sign(key_a(), "a", &claims()))
            .await
            .unwrap();
        assert_eq!(fetcher.calls(), 2);
    }
}

mod through_middleware {
    use super::*;
    use crate::http::security::middleware::SecurityTransform;
    use crate::http::security::{Access, AuthorizationManager, RequestMatcherAuthorizer};
    use actix_web::http::header::AUTHORIZATION;
    use actix_web::http::StatusCode;
    use actix_web::test::{call_service, init_service, TestRequest};
    use actix_web::{web, App, HttpResponse};

    static DECODER: OnceLock<JwkSetDecoder> = OnceLock::new();

    fn shared_decoder() -> JwkSetDecoder {
        DECODER
            .get_or_init(|| {
                let fetcher = FakeFetcher::serving(jwk_set(vec![jwk(key_a(), "a")]));
                super::decoder(config(), &fetcher)
            })
            .clone()
    }

    fn authenticator() -> BearerTokenAuthenticator {
        BearerTokenAuthenticator::new(shared_decoder()).roles_claim("realm_access.roles")
    }

    fn authorizer() -> RequestMatcherAuthorizer {
        AuthorizationManager::request_matcher()
            .bearer_challenge()
            .add_matcher("/admin.*", Access::new().roles(vec!["ADMIN"]))
            .add_matcher(
                "/orders.*",
                Access::new().authorities(vec!["SCOPE_orders:read"]),
            )
    }

    async fn status(bearer: Option<String>, path: &str) -> StatusCode {
        let app = init_service(
            App::new()
                .wrap(
                    SecurityTransform::new()
                        .config_authenticator(authenticator)
                        .config_authorizer(authorizer),
                )
                .default_service(web::to(HttpResponse::Ok)),
        )
        .await;
        let mut req = TestRequest::get().uri(path);
        if let Some(token) = bearer {
            req = req.insert_header((AUTHORIZATION, format!("Bearer {token}")));
        }
        call_service(&app, req.to_request()).await.status()
    }

    #[actix_web::test]
    async fn scope_grants_access() {
        let token = sign(key_a(), "a", &claims());
        assert_eq!(status(Some(token), "/orders").await, StatusCode::OK);
    }

    #[actix_web::test]
    async fn missing_role_is_forbidden() {
        let token = sign(key_a(), "a", &claims());
        assert_eq!(status(Some(token), "/admin").await, StatusCode::FORBIDDEN);
    }

    #[cfg(feature = "audit")]
    #[actix_web::test]
    async fn refused_token_is_reported_once() {
        use crate::http::security::audit::testing::Captured;

        let captured = Captured::start();
        let mut expired = claims();
        expired["exp"] = json!(now() - 3600);
        for (token, reason) in [
            (sign(key_b(), "a", &claims()), "invalid_token"),
            (sign(key_a(), "a", &expired), "expired_token"),
            (sign(key_a(), "unheard-of", &claims()), "unknown_key"),
            ("two words".to_owned(), "malformed_credentials"),
        ] {
            assert_eq!(
                status(Some(token.clone()), "/orders").await,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                captured.types(),
                ["AUTHENTICATION_FAILURE", "AUTHENTICATION_REQUIRED"]
            );
            let event = &captured.all()[0];
            assert_eq!(event.field("reason"), reason);
            assert_eq!(event.field("credential"), "bearer_token");
            captured.assert_without(&[&token]);
            captured.clear();
        }

        let token = sign(key_a(), "a", &claims());
        status(Some(token.clone()), "/orders").await;
        assert_eq!(
            captured.types(),
            ["AUTHENTICATION_SUCCESS", "ACCESS_GRANTED"]
        );
        captured.assert_without(&[&token]);
    }

    #[actix_web::test]
    async fn role_from_nested_claim_grants_access() {
        let mut admin = claims();
        admin["realm_access"] = json!({"roles": ["ADMIN"]});
        let token = sign(key_a(), "a", &admin);
        assert_eq!(status(Some(token), "/admin").await, StatusCode::OK);
    }

    #[actix_web::test]
    async fn missing_forged_or_expired_token_is_unauthorized() {
        let mut expired = claims();
        expired["exp"] = json!(now() - 3600);
        for bearer in [
            None,
            Some(sign(key_b(), "a", &claims())),
            Some(sign(key_a(), "a", &expired)),
            Some("garbage".to_owned()),
        ] {
            assert_eq!(status(bearer, "/orders").await, StatusCode::UNAUTHORIZED);
        }
    }
}

mod http_fetch {
    use super::*;
    use actix_web::{web, App, HttpRequest, HttpResponse, HttpServer};

    /// Serves `/jwks`, a `/redirect` to it, and an oversized `/big` document
    /// on a random local port.
    fn spawn_provider() -> String {
        let body = jwk_set(vec![jwk(key_a(), "a")]);
        let server = HttpServer::new(move || {
            let body = body.clone();
            App::new()
                .route(
                    "/jwks",
                    web::get().to(move |req: HttpRequest| {
                        let body = body.clone();
                        async move {
                            let user_agent = req.headers().get("user-agent");
                            if user_agent.is_none_or(|v| {
                                v != concat!("actix-security/", env!("CARGO_PKG_VERSION"))
                            }) {
                                return HttpResponse::Forbidden().finish();
                            }
                            HttpResponse::Ok()
                                .content_type("application/json")
                                .body(body)
                        }
                    }),
                )
                .route(
                    "/redirect",
                    web::get().to(|| async {
                        HttpResponse::Found()
                            .insert_header(("Location", "/jwks"))
                            .finish()
                    }),
                )
                .route(
                    "/big",
                    web::get().to(|| async { HttpResponse::Ok().body(vec![b' '; 4096]) }),
                )
        })
        .workers(1)
        .bind(("127.0.0.1", 0))
        .unwrap();
        let addr = server.addrs()[0];
        actix_web::rt::spawn(server.run());
        format!("http://{addr}")
    }

    fn http_decoder(uri: String) -> JwkSetDecoder {
        JwkSetDecoder::new(
            JwkSetConfig::new(uri)
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .max_response_bytes(2048)
                .dangerous_allow_http(),
        )
        .unwrap()
    }

    #[actix_web::test]
    async fn fetches_keys_over_http() {
        let base = spawn_provider();
        let decoder = http_decoder(format!("{base}/jwks"));
        let claims = decoder
            .decode(&sign(key_a(), "a", &claims()))
            .await
            .unwrap();
        assert_eq!(claims["sub"], "alice");
    }

    #[actix_web::test]
    async fn does_not_follow_redirects() {
        let base = spawn_provider();
        let decoder = http_decoder(format!("{base}/redirect"));
        assert_eq!(
            decoder.refresh().await,
            Err(ResourceServerError::JwksUnavailable)
        );
    }

    #[actix_web::test]
    async fn caps_the_response_size() {
        let base = spawn_provider();
        let decoder = http_decoder(format!("{base}/big"));
        assert_eq!(
            decoder.refresh().await,
            Err(ResourceServerError::JwksUnavailable)
        );
    }

    #[actix_web::test]
    async fn missing_document_is_unavailable() {
        let base = spawn_provider();
        let decoder = http_decoder(format!("{base}/missing"));
        assert_eq!(
            decoder.decode(&sign(key_a(), "a", &claims())).await,
            Err(ResourceServerError::JwksUnavailable)
        );
    }
}
