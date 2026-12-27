//! Password encoding utilities.
//!
//! # Spring Security Equivalent
//! `org.springframework.security.crypto.password.PasswordEncoder`
//!
//! # Feature Flags
//! - `argon2`: Enables `Argon2PasswordEncoder` (recommended, default)
//! - `bcrypt`: Enables `BCryptPasswordEncoder` (widely compatible)
//! - `pbkdf2`: Enables `Pbkdf2PasswordEncoder` (the function of NIST SP 800-132)
//! - `scrypt`: Enables `SCryptPasswordEncoder` (memory-hard)

use crate::http::security::constant_time::constant_time_eq_str;
#[cfg(feature = "argon2")]
use argon2::password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier};
#[cfg(feature = "argon2")]
use argon2::Argon2;

/// Trait for encoding and verifying passwords.
///
/// # Spring Security Equivalent
/// `PasswordEncoder` interface
///
/// # Example
/// ```ignore
/// use actix_security_core::http::security::crypto::{PasswordEncoder, Argon2PasswordEncoder};
///
/// let encoder = Argon2PasswordEncoder::new();
/// let hash = encoder.encode("my_password");
/// assert!(encoder.matches("my_password", &hash));
/// ```
pub trait PasswordEncoder: Send + Sync {
    /// Encode the raw password.
    ///
    /// The password comes from a user: any text is encoded, whatever its
    /// length. An encoder whose algorithm reads a limited number of bytes
    /// must not drop the end of a longer password, nor panic on it (see
    /// `BCryptPasswordEncoder` for one way to take it whole).
    ///
    /// # Spring Equivalent
    /// `PasswordEncoder.encode(CharSequence rawPassword)`
    fn encode(&self, raw_password: &str) -> String;

    /// Verify a raw password against an encoded password.
    ///
    /// A stored value that the built-in hash encoders cannot evaluate never
    /// matches, and still costs one hash: a login refused at once would tell
    /// that the account exists. An encoder of yours should do the same.
    ///
    /// # Spring Equivalent
    /// `PasswordEncoder.matches(CharSequence rawPassword, String encodedPassword)`
    fn matches(&self, raw_password: &str, encoded_password: &str) -> bool;

    /// Returns true if the encoded password should be upgraded for better security.
    ///
    /// The built-in encoders answer `true` for a hash that is weaker than
    /// what [`encode`](Self::encode) makes in any of its parameters, and for
    /// one they cannot read.
    ///
    /// # Spring Equivalent
    /// `PasswordEncoder.upgradeEncoding(String encodedPassword)`
    fn upgrade_encoding(&self, _encoded_password: &str) -> bool {
        false
    }
}

/// An encoder that computes a hash to check a password.
#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
trait HashEncoder: PasswordEncoder {
    /// Whether the password matches, or `None` when no hash was computed: the
    /// stored value cannot be read, or asks for more than the encoder allows.
    fn evaluate(&self, raw_password: &str, encoded_password: &str) -> Option<bool>;

    /// The check of a password. Never at once: the one of an unknown user
    /// costs a hash, so a faster answer tells that the account exists.
    fn check(&self, raw_password: &str, encoded_password: &str) -> bool {
        self.evaluate(raw_password, encoded_password)
            .unwrap_or_else(|| {
                spend_a_check(self, raw_password);
                false
            })
    }
}

/// Does the work of one password check with the parameters of `encoder`, and
/// compares nothing.
#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
fn spend_a_check<E: PasswordEncoder + ?Sized>(encoder: &E, raw_password: &str) {
    #[cfg(test)]
    decoys::count();
    let _ = std::hint::black_box(encoder.encode(raw_password));
}

/// How many hashes a test computed for nothing.
#[cfg(all(
    test,
    any(
        feature = "argon2",
        feature = "bcrypt",
        feature = "pbkdf2",
        feature = "scrypt"
    )
))]
mod decoys {
    use std::cell::Cell;

    thread_local!(static COMPUTED: Cell<usize> = const { Cell::new(0) });

    pub(super) fn count() {
        COMPUTED.set(COMPUTED.get() + 1);
    }

    /// Those computed on this thread during `check`, which refuses.
    pub(super) fn refusing(check: impl FnOnce() -> bool) -> usize {
        COMPUTED.set(0);
        assert!(!check(), "never a match");
        COMPUTED.get()
    }
}

/// Whether a parameter is given twice. Such a hash is ambiguous: the limits
/// would be checked on one value and the hash computed with the other.
#[cfg(any(feature = "argon2", feature = "pbkdf2"))]
fn repeats<T: PartialEq>(names: impl Iterator<Item = T>) -> bool {
    let mut seen = Vec::new();
    for name in names {
        if seen.contains(&name) {
            return true;
        }
        seen.push(name);
    }
    false
}

/// Argon2 password encoder - the recommended encoder for new applications.
///
/// # Spring Security Equivalent
/// `Argon2PasswordEncoder`
///
/// Argon2 is the winner of the Password Hashing Competition and is recommended
/// by OWASP for password storage.
///
/// New hashes are Argon2id version 1.3. Verification reads the variant, the
/// version and the cost from the stored hash, so that hashes made with other
/// parameters keep working. It refuses, without computing it, a hash
/// that asks for more than [`MAX_MEMORY_KIB`](Self::MAX_MEMORY_KIB),
/// [`MAX_WORK`](Self::MAX_WORK) or [`MAX_PARALLELISM`](Self::MAX_PARALLELISM):
/// whoever can write a hash into the user store must not be able to tie up
/// the server with it.
///
/// # Feature Flag
/// Requires the `argon2` feature (enabled by default).
///
/// # Example
/// ```
/// use actix_security_core::http::security::crypto::{PasswordEncoder, Argon2PasswordEncoder};
///
/// let encoder = Argon2PasswordEncoder::new();
/// let hash = encoder.encode("secret_password");
///
/// // Verify correct password
/// assert!(encoder.matches("secret_password", &hash));
///
/// // Verify wrong password
/// assert!(!encoder.matches("wrong_password", &hash));
///
/// // More memory: 64 MiB, 3 iterations, 4 lanes
/// let stronger = Argon2PasswordEncoder::with_params(64 * 1024, 3, 4).unwrap();
/// assert!(stronger.upgrade_encoding(&hash));
/// ```
#[cfg(feature = "argon2")]
#[derive(Clone)]
pub struct Argon2PasswordEncoder {
    argon2: Argon2<'static>,
}

#[cfg(feature = "argon2")]
impl Argon2PasswordEncoder {
    /// Default memory, in KiB (19 MiB).
    pub const DEFAULT_MEMORY_KIB: u32 = argon2::Params::DEFAULT_M_COST;
    /// Default number of iterations.
    pub const DEFAULT_ITERATIONS: u32 = argon2::Params::DEFAULT_T_COST;
    /// Default number of lanes.
    pub const DEFAULT_PARALLELISM: u32 = argon2::Params::DEFAULT_P_COST;
    /// Lowest memory accepted when building an encoder, in KiB: the OWASP
    /// minimum for 2 iterations, which is also the default.
    pub const MIN_MEMORY_KIB: u32 = Self::DEFAULT_MEMORY_KIB;
    /// Lowest number of iterations accepted when building an encoder.
    pub const MIN_ITERATIONS: u32 = Self::DEFAULT_ITERATIONS;
    /// Highest memory accepted (256 MiB), when building an encoder and when
    /// verifying a stored hash.
    pub const MAX_MEMORY_KIB: u32 = 256 * 1024;
    /// Highest work accepted (memory in KiB times iterations), when building
    /// an encoder and when verifying a stored hash: about 27 times the
    /// default, or 4 iterations over the highest memory.
    pub const MAX_WORK: u64 = 1 << 20;
    /// Highest number of lanes accepted, when building an encoder and when
    /// verifying a stored hash.
    pub const MAX_PARALLELISM: u32 = 64;
    const HASH_LENGTH: usize = argon2::Params::DEFAULT_OUTPUT_LEN;

    /// Creates a new Argon2 password encoder with default settings:
    /// Argon2id, 19 MiB of memory, 2 iterations, 1 lane.
    pub fn new() -> Self {
        Argon2PasswordEncoder {
            argon2: Argon2::default(),
        }
    }

    /// Creates an encoder with custom parameters: the memory in KiB, the
    /// number of iterations and the number of lanes.
    ///
    /// Each password check takes that much memory, and several run at once
    /// (see [`PasswordCheckLimit`](crate::http::security::PasswordCheckLimit)).
    /// The lanes are computed one after the other: more of them do not make
    /// a check faster.
    ///
    /// # Errors
    /// When the memory is outside [`MIN_MEMORY_KIB`](Self::MIN_MEMORY_KIB)..=[`MAX_MEMORY_KIB`](Self::MAX_MEMORY_KIB),
    /// the iterations are below [`MIN_ITERATIONS`](Self::MIN_ITERATIONS),
    /// memory times iterations exceeds [`MAX_WORK`](Self::MAX_WORK), or the
    /// lanes are outside 1..=[`MAX_PARALLELISM`](Self::MAX_PARALLELISM).
    pub fn with_params(
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<Self, InvalidEncoderParams> {
        if memory_kib < Self::MIN_MEMORY_KIB || iterations < Self::MIN_ITERATIONS {
            return Err(InvalidEncoderParams {
                reason: "Argon2 needs at least 19456 KiB of memory and 2 iterations",
            });
        }
        if !Self::within_limits(memory_kib, iterations, parallelism) {
            return Err(InvalidEncoderParams {
                reason: "Argon2 parameters above the supported maximum, or no lane",
            });
        }
        Ok(Self::build(memory_kib, iterations, parallelism))
    }

    /// An encoder that is fast because it protects nothing, for the tests of
    /// an application: 8 KiB of memory, 1 iteration.
    ///
    /// # Warning
    /// **NEVER use this in production!** Its hashes are cracked at the speed
    /// of a plain digest.
    pub fn insecure_for_tests() -> Self {
        Self::build(argon2::Params::MIN_M_COST, 1, 1)
    }

    fn build(memory_kib: u32, iterations: u32, parallelism: u32) -> Self {
        let params = argon2::Params::new(memory_kib, iterations, parallelism, None)
            .expect("Argon2 parameters are checked by the caller");
        Self {
            argon2: Argon2::from(params),
        }
    }

    fn within_limits(memory_kib: u32, iterations: u32, parallelism: u32) -> bool {
        memory_kib <= Self::MAX_MEMORY_KIB
            && (1..=Self::MAX_PARALLELISM).contains(&parallelism)
            && u64::from(memory_kib) * u64::from(iterations) <= Self::MAX_WORK
    }

    /// Parses a stored hash and checks its parameters are within limits.
    fn parse(encoded_password: &str) -> Option<(PasswordHash, argon2::Params)> {
        let hash = PasswordHash::new(encoded_password).ok()?;
        argon2::Algorithm::new(hash.algorithm.as_str()).ok()?;
        if repeats(hash.params.iter().map(|(name, _)| name)) {
            return None;
        }
        // Checked on the raw values, before `argon2::Params` sees them: its
        // constructor multiplies the lanes without an overflow check, which
        // panics in debug builds on hostile values.
        let value = |name: &str, default: u32| match hash.params.get(name) {
            Some(value) => value.decimal().ok(),
            None => Some(default),
        };
        if !Self::within_limits(
            value("m", Self::DEFAULT_MEMORY_KIB)?,
            value("t", Self::DEFAULT_ITERATIONS)?,
            value("p", Self::DEFAULT_PARALLELISM)?,
        ) {
            return None;
        }
        let params = argon2::Params::try_from(&hash).ok()?;
        Some((hash, params))
    }
}

#[cfg(feature = "argon2")]
impl Default for Argon2PasswordEncoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "argon2")]
impl PasswordEncoder for Argon2PasswordEncoder {
    fn encode(&self, raw_password: &str) -> String {
        self.argon2
            .hash_password(raw_password.as_bytes())
            .expect("Failed to hash password")
            .to_string()
    }

    fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
        self.check(raw_password, encoded_password)
    }

    fn upgrade_encoding(&self, encoded_password: &str) -> bool {
        match Self::parse(encoded_password) {
            Some((hash, params)) => {
                let current = self.argon2.params();
                hash.algorithm != argon2::ARGON2ID_IDENT
                    || hash.version != Some(argon2::Version::V0x13.into())
                    || params.m_cost() < current.m_cost()
                    || params.t_cost() < current.t_cost()
                    || params.p_cost() < current.p_cost()
                    || hash.hash.is_none_or(|h| h.len() < Self::HASH_LENGTH)
            }
            None => true,
        }
    }
}

#[cfg(feature = "argon2")]
impl HashEncoder for Argon2PasswordEncoder {
    fn evaluate(&self, raw_password: &str, encoded_password: &str) -> Option<bool> {
        let (hash, _) = Self::parse(encoded_password)?;
        // Without them `verify_password` answers like for a wrong password,
        // and computes nothing.
        if hash.salt.is_none() || hash.hash.is_none() {
            return None;
        }
        match self.argon2.verify_password(raw_password.as_bytes(), &hash) {
            Ok(()) => Some(true),
            Err(argon2::password_hash::Error::PasswordInvalid) => Some(false),
            Err(_) => None,
        }
    }
}

/// BCrypt password encoder - widely compatible with other frameworks.
///
/// # Spring Security Equivalent
/// `BCryptPasswordEncoder`
///
/// BCrypt is a widely-used password hashing algorithm that is compatible with
/// many other frameworks (PHP, Node.js, etc.). Use this when migrating from
/// other systems or for interoperability.
///
/// # Passwords over 72 bytes
/// bcrypt itself reads 72 bytes and ignores the rest. Nothing is ignored
/// here: a longer password is first reduced with HMAC-SHA256, keyed by the
/// salt, and stored in the `$bcrypt-sha256$v=2,t=2b,r=12$<salt>$<hash>`
/// format of Python's passlib. Other bcrypt implementations do not read that
/// format, and it takes 83 characters where a `$2b$` hash takes 60, plus 8
/// for the `{bcrypt}` prefix of [`DelegatingPasswordEncoder`]: check the
/// width of the column. Passwords up to 72 bytes are stored as plain
/// `$2b$` hashes.
///
/// A `$2b$` hash never matches a password over 72 bytes: it was made from
/// the first 72 bytes alone, and any other ending would match as well.
///
/// # Cost
/// Verification reads the cost from the stored hash. A low one still
/// verifies ([`upgrade_encoding`](PasswordEncoder::upgrade_encoding) tells
/// when to replace the hash); one above [`MAX_COST`](Self::MAX_COST) is
/// refused without being computed, since each step doubles the time and
/// a hash planted in the store could keep a thread busy for days.
///
/// # Feature Flag
/// Requires the `bcrypt` feature.
///
/// # Example
/// ```ignore
/// use actix_security_core::http::security::crypto::{PasswordEncoder, BCryptPasswordEncoder};
///
/// let encoder = BCryptPasswordEncoder::new();
/// let hash = encoder.encode("secret_password");
///
/// // Verify correct password
/// assert!(encoder.matches("secret_password", &hash));
/// ```
#[cfg(feature = "bcrypt")]
#[derive(Clone)]
pub struct BCryptPasswordEncoder {
    cost: u32,
}

#[cfg(feature = "bcrypt")]
impl BCryptPasswordEncoder {
    /// Longest password, in bytes, that bcrypt reads whole.
    const MAX_PLAIN_LEN: usize = 72;

    /// Default cost.
    pub const DEFAULT_COST: u32 = 12;
    /// Lowest cost accepted when building an encoder.
    pub const MIN_COST: u32 = 10;
    /// Highest cost accepted, when building an encoder and when verifying a
    /// stored hash: 16 times the work of the default.
    pub const MAX_COST: u32 = 16;

    /// Creates a new BCrypt password encoder with default cost (12).
    pub fn new() -> Self {
        Self {
            cost: Self::DEFAULT_COST,
        }
    }

    /// Creates a new BCrypt password encoder with custom cost.
    ///
    /// Each step doubles the time of a password check. Default is 12.
    ///
    /// # Panics
    /// If `cost` is outside [`MIN_COST`](Self::MIN_COST)..=[`MAX_COST`](Self::MAX_COST).
    pub fn with_cost(cost: u32) -> Self {
        assert!(
            (Self::MIN_COST..=Self::MAX_COST).contains(&cost),
            "BCryptPasswordEncoder::with_cost takes a cost from {} to {}, not {cost}; \
             tests can use BCryptPasswordEncoder::insecure_for_tests()",
            Self::MIN_COST,
            Self::MAX_COST,
        );
        Self { cost }
    }

    /// An encoder that is fast because it protects little, for the tests of
    /// an application: cost 4.
    ///
    /// # Warning
    /// **NEVER use this in production!**
    pub fn insecure_for_tests() -> Self {
        Self { cost: 4 }
    }

    /// Create encoder with strength level.
    ///
    /// - `weak`: cost 10 (the lowest accepted)
    /// - `default`: cost 12 (balanced)
    /// - `strong`: cost 14 (secure, slower)
    pub fn with_strength(strength: &str) -> Self {
        let cost = match strength {
            "weak" => 10,
            "strong" => 14,
            _ => 12,
        };
        Self { cost }
    }
}

#[cfg(feature = "bcrypt")]
impl Default for BCryptPasswordEncoder {
    fn default() -> Self {
        Self::new()
    }
}

/// The base64 of bcrypt. Not `bcrypt::BASE_64`: its type comes from the
/// `base64` release that crate depends on, which is not always ours.
#[cfg(feature = "bcrypt")]
const BCRYPT_BASE64: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::BCRYPT,
    base64::engine::general_purpose::NO_PAD,
);

/// A stored bcrypt hash, taken apart.
#[cfg(feature = "bcrypt")]
struct StoredBcrypt {
    cost: u32,
    /// The hash as bcrypt writes it (`$2b$12$...`).
    bcrypt: String,
    /// The salt that keys the HMAC of the password, for a `$bcrypt-sha256$`
    /// hash.
    hmac_key: Option<String>,
}

#[cfg(feature = "bcrypt")]
impl StoredBcrypt {
    const SHA256_PREFIX: &'static str = "$bcrypt-sha256$v=2,t=2b,r=";
    const SALT_LEN: usize = 22;

    /// Parses a stored hash and checks its cost is within limits.
    fn parse(encoded_password: &str) -> Option<Self> {
        use base64::Engine;

        let (bcrypt, hmac_key) = match encoded_password.strip_prefix(Self::SHA256_PREFIX) {
            Some(rest) => {
                let mut parts = rest.split('$');
                let (cost, salt, digest) = (parts.next()?, parts.next()?, parts.next()?);
                if parts.next().is_some() || salt.len() != Self::SALT_LEN {
                    return None;
                }
                let cost: u32 = cost.parse().ok()?;
                (
                    format!("$2b${cost:02}${salt}{digest}"),
                    Some(salt.to_string()),
                )
            }
            None => (encoded_password.to_string(), None),
        };
        // The parser `bcrypt::verify` uses: the cost checked here is the one
        // it goes by.
        let cost = bcrypt.parse::<bcrypt::HashParts>().ok()?.get_cost();
        // `bcrypt::verify` decodes the digest once the hash is computed: the
        // error would come after one hash, and the decoy would be a second.
        let salt_and_digest = bcrypt.rsplit('$').find(|part| !part.is_empty())?;
        BCRYPT_BASE64
            .decode(salt_and_digest.get(Self::SALT_LEN..)?)
            .ok()?;
        (cost <= BCryptPasswordEncoder::MAX_COST).then_some(Self {
            cost,
            bcrypt,
            hmac_key,
        })
    }
}

/// What stands for a password in a `$bcrypt-sha256$` hash: 44 characters,
/// without NUL, that depend on all of its bytes.
///
/// The key is the salt. An unkeyed digest would let whoever holds a plain
/// SHA-256 of the password, from the leak of another site, use it here.
#[cfg(feature = "bcrypt")]
fn bcrypt_sha256_input(raw_password: &str, salt: &str) -> String {
    use base64::prelude::{Engine, BASE64_STANDARD};
    use hmac::{Hmac, Mac};

    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(salt.as_bytes())
        .expect("HMAC takes a key of any length");
    mac.update(raw_password.as_bytes());
    BASE64_STANDARD.encode(mac.finalize().into_bytes())
}

#[cfg(feature = "bcrypt")]
impl PasswordEncoder for BCryptPasswordEncoder {
    fn encode(&self, raw_password: &str) -> String {
        use base64::Engine;
        use rand::RngCore;

        if raw_password.len() <= Self::MAX_PLAIN_LEN {
            return bcrypt::hash(raw_password, self.cost)
                .expect("Failed to hash password with bcrypt");
        }

        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let key = BCRYPT_BASE64.encode(salt);
        let hash = bcrypt::hash_with_salt(bcrypt_sha256_input(raw_password, &key), self.cost, salt)
            .expect("Failed to hash password with bcrypt")
            .format_for_version(bcrypt::Version::TwoB);
        let digest = hash
            .rsplit_once(&key)
            .map(|(_, digest)| digest)
            .expect("a bcrypt hash carries its salt");
        format!(
            "{}{}${key}${digest}",
            StoredBcrypt::SHA256_PREFIX,
            self.cost
        )
    }

    fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
        self.check(raw_password, encoded_password)
    }

    fn upgrade_encoding(&self, encoded_password: &str) -> bool {
        match StoredBcrypt::parse(encoded_password) {
            // `$2x$` marks the hashes of a crypt_blowfish bug.
            Some(stored) => stored.cost < self.cost || stored.bcrypt.starts_with("$2x$"),
            None => true, // Invalid hash or unable to parse, recommend re-encoding
        }
    }
}

#[cfg(feature = "bcrypt")]
impl HashEncoder for BCryptPasswordEncoder {
    fn evaluate(&self, raw_password: &str, encoded_password: &str) -> Option<bool> {
        let stored = StoredBcrypt::parse(encoded_password)?;
        // `parse` has read the digest: the errors that `bcrypt::verify` has
        // left come before it computes anything.
        match &stored.hmac_key {
            Some(key) => {
                bcrypt::verify(bcrypt_sha256_input(raw_password, key), &stored.bcrypt).ok()
            }
            None if raw_password.len() > Self::MAX_PLAIN_LEN => {
                // Never a match, but answered at once it would tell an
                // account with a plain hash from one with a `$bcrypt-sha256$`
                // hash, or from the check of an unknown user.
                let checked = std::hint::black_box(bcrypt::verify("", &stored.bcrypt));
                checked.ok().map(|_| false)
            }
            None => bcrypt::verify(raw_password, &stored.bcrypt).ok(),
        }
    }
}

/// Error returned when a password encoder is built with parameters outside
/// the supported range.
#[cfg(any(feature = "argon2", feature = "pbkdf2", feature = "scrypt"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[display("invalid password encoder parameters: {reason}")]
pub struct InvalidEncoderParams {
    reason: &'static str,
}

/// PBKDF2 password encoder (PBKDF2-HMAC-SHA256).
///
/// # Spring Security Equivalent
/// `Pbkdf2PasswordEncoder` with `SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA256`,
/// a 16-byte random salt and a 256-bit hash, as with its `SPRING_SECURITY_v5_8`
/// defaults. The iteration count is higher: 600,000, the OWASP minimum, where
/// Spring has 310,000.
///
/// Use it when a policy asks for the password hashing function that NIST
/// approves (SP 800-132). Otherwise prefer [`Argon2PasswordEncoder`]. The
/// `pbkdf2` crate that computes it is not a FIPS 140 validated module: this
/// encoder alone does not make an application FIPS 140 compliant.
///
/// Hashes are written in the PHC string format
/// (`$pbkdf2-sha256$i=600000,l=32$<salt>$<hash>`), not in Spring's hex format,
/// so hashes produced by Spring's `Pbkdf2PasswordEncoder` cannot be verified.
///
/// Verification reads the iteration count from the stored hash and refuses
/// hashes above [`Pbkdf2PasswordEncoder::MAX_ITERATIONS`], so the work a
/// tampered hash can cause is bounded to a few times the default. Hashes with
/// fewer iterations than [`Pbkdf2PasswordEncoder::MIN_ITERATIONS`] still
/// verify. `$pbkdf2-sha512$` hashes are verified too.
///
/// # Feature Flag
/// Requires the `pbkdf2` feature.
///
/// # Example
/// ```ignore
/// use actix_security_core::http::security::crypto::{PasswordEncoder, Pbkdf2PasswordEncoder};
///
/// let encoder = Pbkdf2PasswordEncoder::new();
/// let hash = encoder.encode("secret_password");
///
/// assert!(hash.starts_with("$pbkdf2-sha256$i=600000,l=32$"));
/// assert!(encoder.matches("secret_password", &hash));
/// assert!(!encoder.matches("wrong_password", &hash));
/// ```
#[cfg(feature = "pbkdf2")]
#[derive(Debug, Clone, Copy)]
pub struct Pbkdf2PasswordEncoder {
    iterations: u32,
}

#[cfg(feature = "pbkdf2")]
impl Pbkdf2PasswordEncoder {
    /// Default iteration count.
    pub const DEFAULT_ITERATIONS: u32 = 600_000;
    /// Lowest iteration count accepted when building an encoder: the OWASP
    /// minimum for HMAC-SHA256, which is also the default.
    pub const MIN_ITERATIONS: u32 = 600_000;
    /// Highest iteration count accepted, when building an encoder and when
    /// verifying a stored hash.
    pub const MAX_ITERATIONS: u32 = 2_000_000;
    const HASH_LENGTH: usize = 32;

    /// Creates an encoder with the default iteration count (600,000).
    pub fn new() -> Self {
        Self {
            iterations: Self::DEFAULT_ITERATIONS,
        }
    }

    /// Creates an encoder with a custom iteration count.
    ///
    /// # Errors
    /// When `iterations` is outside
    /// [`MIN_ITERATIONS`](Self::MIN_ITERATIONS)..=[`MAX_ITERATIONS`](Self::MAX_ITERATIONS).
    pub fn with_iterations(iterations: u32) -> Result<Self, InvalidEncoderParams> {
        if !(Self::MIN_ITERATIONS..=Self::MAX_ITERATIONS).contains(&iterations) {
            return Err(InvalidEncoderParams {
                reason: "PBKDF2 takes from 600000 to 2000000 iterations",
            });
        }
        Ok(Self { iterations })
    }

    /// An encoder that is fast because it protects little, for the tests of
    /// an application: 1,000 iterations.
    ///
    /// # Warning
    /// **NEVER use this in production!**
    pub fn insecure_for_tests() -> Self {
        Self {
            iterations: pbkdf2::Params::MIN_ROUNDS,
        }
    }

    /// The iteration count used for new hashes.
    pub fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Parses a stored hash and checks its parameters are within limits.
    fn parse(encoded_password: &str) -> Option<(pbkdf2::phc::PasswordHash, pbkdf2::Params)> {
        let hash = pbkdf2::phc::PasswordHash::new(encoded_password).ok()?;
        pbkdf2::Algorithm::new(hash.algorithm.as_str()).ok()?;
        if repeats(hash.params.iter().map(|(name, _)| name)) {
            return None;
        }
        let params = pbkdf2::Params::try_from(&hash).ok()?;
        if params.rounds() > Self::MAX_ITERATIONS {
            return None;
        }
        Some((hash, params))
    }
}

#[cfg(feature = "pbkdf2")]
impl Default for Pbkdf2PasswordEncoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "pbkdf2")]
impl PasswordEncoder for Pbkdf2PasswordEncoder {
    fn encode(&self, raw_password: &str) -> String {
        use pbkdf2::password_hash::PasswordHasher;

        let params = pbkdf2::Params::new_with_output_len(self.iterations, Self::HASH_LENGTH)
            .expect("PBKDF2 parameters are validated at construction");
        pbkdf2::Pbkdf2::new(pbkdf2::Algorithm::Pbkdf2Sha256, params)
            .hash_password(raw_password.as_bytes())
            .expect("Failed to hash password with PBKDF2")
            .to_string()
    }

    fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
        self.check(raw_password, encoded_password)
    }

    fn upgrade_encoding(&self, encoded_password: &str) -> bool {
        match Self::parse(encoded_password) {
            Some((hash, params)) => {
                hash.algorithm.as_str() != pbkdf2::Algorithm::PBKDF2_SHA256_ID
                    || params.rounds() < self.iterations
                    || params.output_len() < Self::HASH_LENGTH
            }
            None => true,
        }
    }
}

#[cfg(feature = "pbkdf2")]
impl HashEncoder for Pbkdf2PasswordEncoder {
    fn evaluate(&self, raw_password: &str, encoded_password: &str) -> Option<bool> {
        use pbkdf2::password_hash::{Error, PasswordVerifier};

        let (hash, _) = Self::parse(encoded_password)?;
        // Without them `verify_password` answers like for a wrong password,
        // and computes nothing.
        if hash.salt.is_none() || hash.hash.is_none() {
            return None;
        }
        // The hash comparison inside `verify_password` is constant time.
        match pbkdf2::Pbkdf2::SHA256.verify_password(raw_password.as_bytes(), &hash) {
            Ok(()) => Some(true),
            Err(Error::PasswordInvalid) => Some(false),
            Err(_) => None,
        }
    }
}

/// scrypt password encoder.
///
/// # Spring Security Equivalent
/// `SCryptPasswordEncoder` with memory cost r = 8, parallelization p = 1, a
/// 32-byte key and a 16-byte random salt, as with its `SPRING_SECURITY_v5_8`
/// defaults. The CPU cost is higher: N = 131072 (`ln=17`), the OWASP
/// recommendation, where Spring has 65536.
///
/// Each password check takes 128 MiB of memory with the default parameters,
/// and several run at once (see
/// [`PasswordCheckLimit`](crate::http::security::PasswordCheckLimit)).
///
/// Hashes are written in the PHC string format
/// (`$scrypt$ln=17,r=8,p=1$<salt>$<hash>`), not in Spring's own format, so
/// hashes produced by Spring's `SCryptPasswordEncoder` cannot be verified.
///
/// Verification reads the cost parameters from the stored hash and refuses,
/// without computing them, hashes whose main buffer (128 * r * N bytes)
/// exceeds [`SCryptPasswordEncoder::MAX_MEMORY_BYTES`], whose work (N * r * p)
/// exceeds [`SCryptPasswordEncoder::MAX_WORK`], or whose r or p exceed
/// [`SCryptPasswordEncoder::MAX_BLOCK_SIZE`] and
/// [`SCryptPasswordEncoder::MAX_PARALLELISM`]. A tampered hash can therefore
/// cost at most about 256 MiB and 4 times the default work. Hashes with lower
/// costs than an encoder can be built with still verify.
///
/// # Feature Flag
/// Requires the `scrypt` feature.
///
/// # Example
/// ```ignore
/// use actix_security_core::http::security::crypto::{PasswordEncoder, SCryptPasswordEncoder};
///
/// let encoder = SCryptPasswordEncoder::new();
/// let hash = encoder.encode("secret_password");
///
/// assert!(hash.starts_with("$scrypt$ln=17,r=8,p=1$"));
/// assert!(encoder.matches("secret_password", &hash));
/// assert!(!encoder.matches("wrong_password", &hash));
/// ```
#[cfg(feature = "scrypt")]
#[derive(Debug, Clone, Copy)]
pub struct SCryptPasswordEncoder {
    params: scrypt::Params,
}

#[cfg(feature = "scrypt")]
impl SCryptPasswordEncoder {
    /// Default CPU cost as a power of two (N = 2^17 = 131072).
    pub const DEFAULT_LOG_N: u8 = 17;
    /// Default memory cost (block size).
    pub const DEFAULT_R: u32 = 8;
    /// Default parallelization.
    pub const DEFAULT_P: u32 = 1;
    /// Highest size of the main buffer (128 * r * N bytes) accepted, when
    /// building an encoder and when verifying a stored hash. The default
    /// parameters use 128 MiB.
    pub const MAX_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
    /// Highest work (N * r * p) accepted, when building an encoder and when
    /// verifying a stored hash: 4 times the default 2^17 * 8 * 1.
    pub const MAX_WORK: u64 = 1 << 22;
    /// Highest block size r accepted. With [`MAX_PARALLELISM`](Self::MAX_PARALLELISM)
    /// it keeps the second buffer scrypt allocates (128 * r * p bytes) at
    /// 128 KiB or less.
    pub const MAX_BLOCK_SIZE: u32 = 64;
    /// Highest parallelization accepted, when building an encoder and when
    /// verifying a stored hash.
    pub const MAX_PARALLELISM: u32 = 16;
    /// The least parallelization that goes with each N, for r = 8: less
    /// memory has to be paid for with more passes. These are the settings
    /// OWASP lists as equivalent.
    const MIN_P_FOR_LOG_N: [(u8, u32); 5] = [(17, 1), (16, 2), (15, 3), (14, 5), (13, 10)];
    const KEY_LENGTH: usize = 32;

    /// Creates an encoder with the default costs (N = 131072, r = 8, p = 1).
    pub fn new() -> Self {
        Self::with_params(Self::DEFAULT_LOG_N, Self::DEFAULT_R, Self::DEFAULT_P)
            .expect("default scrypt parameters are valid")
    }

    /// Creates an encoder with custom cost parameters. `log_n` is the base-2
    /// logarithm of the CPU cost N.
    ///
    /// The lowest settings accepted are the ones OWASP lists, each with r = 8
    /// or more: N = 2^17 with p = 1, 2^16 with p = 2, 2^15 with p = 3, 2^14
    /// with p = 5, 2^13 with p = 10. The memory of a check is 128 * r * N
    /// bytes, whatever p is.
    ///
    /// # Errors
    /// When the parameters are below these settings or exceed [`MAX_MEMORY_BYTES`](Self::MAX_MEMORY_BYTES),
    /// [`MAX_WORK`](Self::MAX_WORK), [`MAX_BLOCK_SIZE`](Self::MAX_BLOCK_SIZE)
    /// or [`MAX_PARALLELISM`](Self::MAX_PARALLELISM).
    pub fn with_params(log_n: u8, r: u32, p: u32) -> Result<Self, InvalidEncoderParams> {
        let invalid = InvalidEncoderParams {
            reason: "scrypt parameters above the supported maximum",
        };
        let strong_enough = r >= Self::DEFAULT_R
            && Self::MIN_P_FOR_LOG_N
                .iter()
                .any(|(min_log_n, min_p)| log_n >= *min_log_n && p >= *min_p);
        if !strong_enough {
            return Err(InvalidEncoderParams {
                reason: "scrypt needs r = 8 and N = 2^17 with p = 1, 2^16 with p = 2, \
                         2^15 with p = 3, 2^14 with p = 5 or 2^13 with p = 10, or more",
            });
        }
        if !Self::within_limits(log_n, r, p) {
            return Err(invalid);
        }
        let params = scrypt::Params::new_with_output_len(log_n, r, p, Self::KEY_LENGTH)
            .map_err(|_| invalid)?;
        Ok(Self { params })
    }

    /// An encoder that is fast because it protects little, for the tests of
    /// an application: N = 1024, r = 8, p = 1.
    ///
    /// # Warning
    /// **NEVER use this in production!**
    pub fn insecure_for_tests() -> Self {
        Self {
            params: scrypt::Params::new_with_output_len(10, 8, 1, Self::KEY_LENGTH)
                .expect("valid scrypt parameters"),
        }
    }

    /// Also keeps `r * p` (at most 1024 here) far below the `u32` overflow
    /// in `scrypt::Params::new`.
    fn within_limits(log_n: u8, r: u32, p: u32) -> bool {
        if !(1..64).contains(&log_n)
            || !(1..=Self::MAX_BLOCK_SIZE).contains(&r)
            || !(1..=Self::MAX_PARALLELISM).contains(&p)
        {
            return false;
        }
        let n = 1u128 << log_n;
        let memory = 128 * u128::from(r) * n;
        let work = n * u128::from(r) * u128::from(p);
        memory <= u128::from(Self::MAX_MEMORY_BYTES) && work <= u128::from(Self::MAX_WORK)
    }

    /// Parses a stored hash and checks its parameters are within limits.
    fn parse(encoded_password: &str) -> Option<(scrypt::phc::PasswordHash, scrypt::Params)> {
        let hash = scrypt::phc::PasswordHash::new(encoded_password).ok()?;
        if hash.algorithm != scrypt::phc::ALG_ID {
            return None;
        }
        // The limits are checked on the raw values before `scrypt::Params`
        // sees them: its constructor computes `r * p` without overflow
        // checks, which panics in debug builds on hostile values.
        let mut log_n = u32::from(scrypt::Params::RECOMMENDED_LOG_N);
        let mut r = scrypt::Params::RECOMMENDED_R;
        let mut p = scrypt::Params::RECOMMENDED_P;
        let mut seen = [false; 3];
        for (ident, value) in hash.params.iter() {
            let value = value.decimal().ok()?;
            let (slot, index) = match ident.as_str() {
                "ln" => (&mut log_n, 0),
                "r" => (&mut r, 1),
                "p" => (&mut p, 2),
                _ => return None,
            };
            if std::mem::replace(&mut seen[index], true) {
                // A repeated parameter makes the hash ambiguous.
                return None;
            }
            *slot = value;
        }
        if !Self::within_limits(u8::try_from(log_n).ok()?, r, p) {
            return None;
        }
        let params = scrypt::Params::try_from(&hash).ok()?;
        Some((hash, params))
    }
}

#[cfg(feature = "scrypt")]
impl Default for SCryptPasswordEncoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "scrypt")]
impl PasswordEncoder for SCryptPasswordEncoder {
    fn encode(&self, raw_password: &str) -> String {
        use scrypt::password_hash::PasswordHasher;

        scrypt::Scrypt::new_with_params(self.params)
            .hash_password(raw_password.as_bytes())
            .expect("Failed to hash password with scrypt")
            .to_string()
    }

    fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
        self.check(raw_password, encoded_password)
    }

    fn upgrade_encoding(&self, encoded_password: &str) -> bool {
        match Self::parse(encoded_password) {
            Some((hash, params)) => {
                params.log_n() < self.params.log_n()
                    || params.r() < self.params.r()
                    || params.p() < self.params.p()
                    || hash.hash.is_none_or(|h| h.len() < Self::KEY_LENGTH)
            }
            None => true,
        }
    }
}

#[cfg(feature = "scrypt")]
impl HashEncoder for SCryptPasswordEncoder {
    fn evaluate(&self, raw_password: &str, encoded_password: &str) -> Option<bool> {
        use scrypt::password_hash::{Error, PasswordVerifier};

        let (hash, _) = Self::parse(encoded_password)?;
        // Without them `verify_password` answers like for a wrong password,
        // and computes nothing.
        if hash.salt.is_none() || hash.hash.is_none() {
            return None;
        }
        // The hash comparison inside `verify_password` is constant time.
        match scrypt::Scrypt::new().verify_password(raw_password.as_bytes(), &hash) {
            Ok(()) => Some(true),
            Err(Error::PasswordInvalid) => Some(false),
            Err(_) => None,
        }
    }
}

/// No-op password encoder that stores passwords in plain text.
///
/// # Spring Security Equivalent
/// `NoOpPasswordEncoder`
///
/// # Warning
/// **NEVER use this in production!** This is only for testing/development.
/// Passwords are stored in plain text without any hashing. Nothing in this
/// crate uses it unless it is given to it.
///
/// # Example
/// ```
/// use actix_security_core::http::security::crypto::{PasswordEncoder, NoOpPasswordEncoder};
///
/// let encoder = NoOpPasswordEncoder;
/// let encoded = encoder.encode("password");
/// assert_eq!(encoded, "password"); // Plain text!
/// assert!(encoder.matches("password", &encoded));
/// ```
#[derive(Clone, Copy, Default)]
pub struct NoOpPasswordEncoder;

impl PasswordEncoder for NoOpPasswordEncoder {
    fn encode(&self, raw_password: &str) -> String {
        raw_password.to_string()
    }

    fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
        constant_time_eq_str(raw_password, encoded_password)
    }
}

/// Default encoding algorithm for DelegatingPasswordEncoder.
///
/// A variant exists when the feature of its encoder is enabled. The default is
/// the first of Argon2, BCrypt, scrypt and PBKDF2 that is.
#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultEncoder {
    /// Use Argon2 (recommended, requires the `argon2` feature)
    #[cfg(feature = "argon2")]
    Argon2,
    /// Use BCrypt (compatible, requires the `bcrypt` feature)
    #[cfg(feature = "bcrypt")]
    BCrypt,
    /// Use PBKDF2-HMAC-SHA256 (requires the `pbkdf2` feature)
    #[cfg(feature = "pbkdf2")]
    Pbkdf2,
    /// Use scrypt (requires the `scrypt` feature)
    #[cfg(feature = "scrypt")]
    Scrypt,
}

#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
impl Default for DefaultEncoder {
    fn default() -> Self {
        #[cfg(feature = "argon2")]
        return Self::Argon2;
        #[cfg(all(feature = "bcrypt", not(feature = "argon2")))]
        return Self::BCrypt;
        #[cfg(all(feature = "scrypt", not(any(feature = "argon2", feature = "bcrypt"))))]
        return Self::Scrypt;
        #[cfg(all(
            feature = "pbkdf2",
            not(any(feature = "argon2", feature = "bcrypt", feature = "scrypt"))
        ))]
        return Self::Pbkdf2;
    }
}

#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
impl DefaultEncoder {
    /// The `{id}` prefix written in front of hashes from this encoder.
    fn id(self) -> &'static str {
        match self {
            #[cfg(feature = "argon2")]
            DefaultEncoder::Argon2 => "argon2",
            #[cfg(feature = "bcrypt")]
            DefaultEncoder::BCrypt => "bcrypt",
            #[cfg(feature = "pbkdf2")]
            DefaultEncoder::Pbkdf2 => "pbkdf2",
            #[cfg(feature = "scrypt")]
            DefaultEncoder::Scrypt => "scrypt",
        }
    }
}

/// Delegating password encoder that supports multiple encoding formats.
///
/// # Spring Security Equivalent
/// `DelegatingPasswordEncoder`
///
/// This encoder can verify passwords encoded with different algorithms
/// by detecting the encoding format from a prefix in the stored hash.
///
/// Supported formats:
/// - `{argon2}hash` - Argon2 encoded password (requires the `argon2` feature)
/// - `{bcrypt}hash` - BCrypt encoded password (requires the `bcrypt` feature)
/// - `{pbkdf2}hash` - PBKDF2 PHC string (requires the `pbkdf2` feature)
/// - `{scrypt}hash` - scrypt PHC string (requires the `scrypt` feature)
/// - `{noop}plain` - Plain text, refused unless
///   [`allow_plain_text_passwords`](Self::allow_plain_text_passwords) is called
///   (for testing only!)
/// - `{null}` - A password that never matches (external accounts such as
///   SAML, OAuth2 or LDAP users)
///
/// Un-prefixed `$argon2...`, `$2...`, `$bcrypt-sha256$...`, `$pbkdf2-...` and
/// `$scrypt$...` hashes are accepted for migration from stores written before the prefix
/// convention. Any other stored value never
/// matches: there is no plain-text fallback, as in Spring's
/// `DelegatingPasswordEncoder` which throws for an unknown id.
///
/// A stored value that is refused without being evaluated (`{noop}`, `{null}`,
/// an unknown prefix, a hash of a disabled feature or above the highest cost)
/// costs one hash of the default encoder, like the check of an unknown user:
/// the time of the refusal does not tell that the account exists.
///
/// # Feature Flag
/// Requires one of the `argon2` (enabled by default), `bcrypt`, `pbkdf2` and
/// `scrypt` features. New passwords are encoded with the first of Argon2, BCrypt,
/// scrypt and PBKDF2 that is enabled, unless
/// [`default_encoder`](Self::default_encoder) says otherwise.
///
/// # Example
/// ```
/// use actix_security_core::http::security::crypto::{PasswordEncoder, DelegatingPasswordEncoder};
///
/// let encoder = DelegatingPasswordEncoder::new();
///
/// // Encode with default (argon2)
/// let hash = encoder.encode("password");
/// assert!(hash.starts_with("{argon2}"));
/// assert!(encoder.matches("password", &hash));
///
/// // Plain text and unknown formats never match
/// assert!(!encoder.matches("plain", "{noop}plain"));
/// assert!(!encoder.matches("plain", "plain"));
/// assert!(!encoder.matches("", ""));
/// assert!(!encoder.matches("{null}", "{null}"));
/// ```
#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
#[derive(Clone)]
pub struct DelegatingPasswordEncoder {
    #[cfg(feature = "argon2")]
    argon2: Argon2PasswordEncoder,
    #[cfg(feature = "bcrypt")]
    bcrypt: BCryptPasswordEncoder,
    #[cfg(feature = "pbkdf2")]
    pbkdf2: Pbkdf2PasswordEncoder,
    #[cfg(feature = "scrypt")]
    scrypt: SCryptPasswordEncoder,
    default_encoder: DefaultEncoder,
    plain_text: bool,
}

#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
impl DelegatingPasswordEncoder {
    /// Creates a new delegating password encoder.
    /// Default encoding is Argon2, or the next algorithm that is enabled
    /// (see [`DefaultEncoder`]).
    pub fn new() -> Self {
        DelegatingPasswordEncoder {
            #[cfg(feature = "argon2")]
            argon2: Argon2PasswordEncoder::new(),
            #[cfg(feature = "bcrypt")]
            bcrypt: BCryptPasswordEncoder::new(),
            #[cfg(feature = "pbkdf2")]
            pbkdf2: Pbkdf2PasswordEncoder::new(),
            #[cfg(feature = "scrypt")]
            scrypt: SCryptPasswordEncoder::new(),
            default_encoder: DefaultEncoder::default(),
            plain_text: false,
        }
    }

    /// Accepts `{noop}` passwords: the text after the prefix is the password
    /// itself.
    ///
    /// # Warning
    /// **NEVER use this in production!** Whoever reads the user store can log
    /// in as any user whose password is stored that way. It is off by
    /// default, and a warning is printed when it is turned on.
    pub fn allow_plain_text_passwords(mut self) -> Self {
        static WARNED: std::sync::Once = std::sync::Once::new();
        // Once: `SecurityTransform` builds an authenticator, and with it an
        // encoder, for each worker thread.
        WARNED.call_once(|| {
            eprintln!(
                "Warning: DelegatingPasswordEncoder accepts plain-text {{noop}} passwords, \
                 do not use it in production"
            );
        });
        self.plain_text = true;
        self
    }

    /// Set the default encoder to use for new passwords.
    pub fn default_encoder(mut self, encoder: DefaultEncoder) -> Self {
        self.default_encoder = encoder;
        self
    }

    /// Use BCrypt as the default encoder.
    #[cfg(feature = "bcrypt")]
    pub fn use_bcrypt(self) -> Self {
        self.default_encoder(DefaultEncoder::BCrypt)
    }

    /// Use PBKDF2 as the default encoder.
    #[cfg(feature = "pbkdf2")]
    pub fn use_pbkdf2(self) -> Self {
        self.default_encoder(DefaultEncoder::Pbkdf2)
    }

    /// Use scrypt as the default encoder.
    #[cfg(feature = "scrypt")]
    pub fn use_scrypt(self) -> Self {
        self.default_encoder(DefaultEncoder::Scrypt)
    }

    /// Replace the Argon2 encoder, for example to change its parameters.
    #[cfg(feature = "argon2")]
    pub fn argon2_encoder(mut self, encoder: Argon2PasswordEncoder) -> Self {
        self.argon2 = encoder;
        self
    }

    /// Replace the BCrypt encoder, for example to change its cost.
    #[cfg(feature = "bcrypt")]
    pub fn bcrypt_encoder(mut self, encoder: BCryptPasswordEncoder) -> Self {
        self.bcrypt = encoder;
        self
    }

    /// Replace the PBKDF2 encoder, for example to change its iteration count.
    #[cfg(feature = "pbkdf2")]
    pub fn pbkdf2_encoder(mut self, encoder: Pbkdf2PasswordEncoder) -> Self {
        self.pbkdf2 = encoder;
        self
    }

    /// Replace the scrypt encoder, for example to change its cost parameters.
    #[cfg(feature = "scrypt")]
    pub fn scrypt_encoder(mut self, encoder: SCryptPasswordEncoder) -> Self {
        self.scrypt = encoder;
        self
    }

    /// The encoder registered under `id`, if its feature is enabled.
    fn encoder_for(&self, id: &str) -> Option<&dyn HashEncoder> {
        match id {
            #[cfg(feature = "argon2")]
            "argon2" => Some(&self.argon2),
            #[cfg(feature = "bcrypt")]
            "bcrypt" => Some(&self.bcrypt),
            #[cfg(feature = "pbkdf2")]
            "pbkdf2" => Some(&self.pbkdf2),
            #[cfg(feature = "scrypt")]
            "scrypt" => Some(&self.scrypt),
            _ => None,
        }
    }
}

#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
impl Default for DelegatingPasswordEncoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
impl PasswordEncoder for DelegatingPasswordEncoder {
    fn encode(&self, raw_password: &str) -> String {
        let id = self.default_encoder.id();
        let encoder = self
            .encoder_for(id)
            .expect("a default encoder exists only when its feature is enabled");
        format!("{{{id}}}{}", encoder.encode(raw_password))
    }

    fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
        self.check(raw_password, encoded_password)
    }

    fn upgrade_encoding(&self, encoded_password: &str) -> bool {
        let default_id = self.default_encoder.id();
        match split_id(encoded_password) {
            Some((id, hash)) if id == default_id => self
                .encoder_for(id)
                .is_none_or(|encoder| encoder.upgrade_encoding(hash)),
            _ => true,
        }
    }
}

#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
impl HashEncoder for DelegatingPasswordEncoder {
    fn evaluate(&self, raw_password: &str, encoded_password: &str) -> Option<bool> {
        if let Some((id, hash)) = split_id(encoded_password) {
            if id == "noop" && self.plain_text {
                return Some(constant_time_eq_str(raw_password, hash));
            }
            // `{null}`, `{noop}` when it is not allowed and unknown ids have
            // no encoder: never a match.
            return self.encoder_for(id)?.evaluate(raw_password, hash);
        }
        // An unknown bare value: never a match.
        let id = bare_hash_id(encoded_password)?;
        self.encoder_for(id)?
            .evaluate(raw_password, encoded_password)
    }
}

/// Splits `{id}hash` into its id and hash.
#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
fn split_id(encoded_password: &str) -> Option<(&str, &str)> {
    let rest = encoded_password.strip_prefix('{')?;
    let end = rest.find('}')?;
    Some((&rest[..end], &rest[end + 1..]))
}

/// The encoder id of an un-prefixed hash, recognised by its own format.
#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
fn bare_hash_id(encoded_password: &str) -> Option<&'static str> {
    if encoded_password.starts_with("$argon2") {
        Some("argon2")
    } else if encoded_password.starts_with("$2") || encoded_password.starts_with("$bcrypt-sha256$")
    {
        Some("bcrypt")
    } else if encoded_password.starts_with("$pbkdf2-") {
        Some("pbkdf2")
    } else if encoded_password.starts_with("$scrypt$") {
        Some("scrypt")
    } else {
        None
    }
}

#[cfg(all(test, feature = "argon2"))]
mod tests {
    use super::*;

    #[test]
    fn test_argon2_encoder() {
        let encoder = Argon2PasswordEncoder::new();
        let password = "test_password_123";

        let hash = encoder.encode(password);

        // Hash should not equal plain password
        assert_ne!(hash, password);

        // Should verify correctly
        assert!(encoder.matches(password, &hash));
        assert!(!encoder.matches("wrong_password", &hash));
    }

    #[test]
    fn test_noop_encoder() {
        let encoder = NoOpPasswordEncoder;
        let password = "plain_password";

        let encoded = encoder.encode(password);
        assert_eq!(encoded, password);
        assert!(encoder.matches(password, &encoded));
    }

    #[test]
    fn test_delegating_encoder() {
        let encoder = DelegatingPasswordEncoder::new();

        // Test argon2 encoding
        let hash = encoder.encode("password");
        assert!(hash.starts_with("{argon2}"));
        assert!(encoder.matches("password", &hash));

        // Un-prefixed argon2 hash is accepted for migration
        let bare = hash.trim_start_matches("{argon2}");
        assert!(encoder.matches("password", bare));
    }

    #[test]
    fn plain_text_is_refused_unless_allowed() {
        let encoder = DelegatingPasswordEncoder::new();
        assert!(!encoder.matches("plain", "{noop}plain"));
        assert!(!encoder.matches("", "{noop}"));

        let encoder = encoder.allow_plain_text_passwords();
        assert!(encoder.matches("plain", "{noop}plain"));
        assert!(!encoder.matches("other", "{noop}plain"));
        assert!(encoder.clone().matches("plain", "{noop}plain"));
        // Read, never written, and still to be replaced.
        assert!(encoder.encode("plain").starts_with("{argon2}"));
        assert!(encoder.upgrade_encoding("{noop}plain"));
        // The rest stays refused.
        assert!(!encoder.matches("plain", "plain"));
        assert!(!encoder.matches("{null}", "{null}"));
    }

    #[test]
    fn test_delegating_encoder_never_falls_back_to_plain_text() {
        let encoder = DelegatingPasswordEncoder::new();

        assert!(!encoder.matches("plain", "plain"));
        assert!(!encoder.matches("", ""));
        assert!(!encoder.matches("{null}", "{null}"));
        assert!(!encoder.matches("x", "{unknown}x"));
        assert!(!encoder.matches("{noop}plain", "{noop}plain"));
    }

    #[test]
    fn test_delegating_encoder_upgrade() {
        let encoder = DelegatingPasswordEncoder::new();
        let hash = encoder.encode("password");

        // Test upgrade recommendation
        assert!(encoder.upgrade_encoding("{noop}plain"));
        assert!(!encoder.upgrade_encoding(&hash));
    }
}

/// What costs a hash though there is nothing to compare the password with.
#[cfg(all(
    test,
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
mod decoy_tests {
    use super::*;

    const SALT_AND_HASH: &str =
        "c29tZXNhbHRzb21lc2FsdA$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";

    fn delegating() -> DelegatingPasswordEncoder {
        DelegatingPasswordEncoder::new()
            .argon2_encoder(Argon2PasswordEncoder::insecure_for_tests())
            .bcrypt_encoder(BCryptPasswordEncoder::insecure_for_tests())
            .pbkdf2_encoder(Pbkdf2PasswordEncoder::insecure_for_tests())
            .scrypt_encoder(SCryptPasswordEncoder::insecure_for_tests())
    }

    #[test]
    fn value_that_is_not_evaluated_costs_one_hash() {
        let encoder = delegating();
        for stored in [
            String::new(),
            "secret".into(),
            "{null}".into(),
            "{noop}secret".into(),
            "{noop}".into(),
            "{unknown}secret".into(),
            "{argon2}secret".into(),
            "{argon2}$argon2id$v=19$m=8,t=1,p=1".into(),
            "{argon2}$argon2id$v=19$m=8,t=1,p=1$c29tZXNhbHRzb21lc2FsdA".into(),
            format!("{{argon2}}$argon2id$v=19$m=4194304,t=1,p=1${SALT_AND_HASH}"),
            format!("$argon2id$v=19$m=8,m=4194304,t=1,p=1${SALT_AND_HASH}"),
            format!("{{bcrypt}}$2b$17${}", "a".repeat(53)),
            // Below what bcrypt computes, and a salt it cannot read.
            format!("{{bcrypt}}$2b$03${}", "a".repeat(53)),
            format!("{{bcrypt}}$2b$04${}", "!".repeat(53)),
            // A salt it can read, before a digest it cannot.
            format!("{{bcrypt}}$2b$04${}{}", ".".repeat(22), "!".repeat(31)),
            format!(
                "{{bcrypt}}$bcrypt-sha256$v=2,t=2b,r=4${}${}",
                ".".repeat(22),
                "!".repeat(31)
            ),
            format!("{{pbkdf2}}$pbkdf2-sha256$i=2000001,l=32${SALT_AND_HASH}"),
            "{pbkdf2}$pbkdf2-sha256$i=1000,l=32$c29tZXNhbHRzb21lc2FsdA".into(),
            format!("{{scrypt}}$scrypt$ln=30,r=8,p=1${SALT_AND_HASH}"),
            "{scrypt}$scrypt$ln=10,r=8,p=1$c29tZXNhbHRzb21lc2FsdA".into(),
        ] {
            for password in ["secret", "", &stored, &"long".repeat(30)] {
                assert_eq!(
                    decoys::refusing(|| encoder.matches(password, &stored)),
                    1,
                    "{stored}"
                );
            }
        }
    }

    #[test]
    fn bcrypt_digest_that_cannot_be_read_is_refused_before_the_hash() {
        let salt = ".".repeat(22);
        for (digest, readable) in [(".".repeat(31), true), ("!".repeat(31), false)] {
            for stored in [
                format!("$2b$04${salt}{digest}"),
                format!("$bcrypt-sha256$v=2,t=2b,r=4${salt}${digest}"),
            ] {
                assert_eq!(StoredBcrypt::parse(&stored).is_some(), readable, "{stored}");
            }
        }
    }

    #[test]
    fn value_that_was_evaluated_costs_no_other_hash() {
        let encoder = delegating();
        for default in [
            DefaultEncoder::Argon2,
            DefaultEncoder::BCrypt,
            DefaultEncoder::Pbkdf2,
            DefaultEncoder::Scrypt,
        ] {
            let stored = encoder.clone().default_encoder(default).encode("secret");
            for password in ["wrong".to_string(), String::new(), "long".repeat(30)] {
                assert_eq!(
                    decoys::refusing(|| encoder.matches(&password, &stored)),
                    0,
                    "{stored}"
                );
            }
            assert!(encoder.matches("secret", &stored));
        }
        let encoder = encoder.allow_plain_text_passwords();
        assert_eq!(
            decoys::refusing(|| encoder.matches("wrong", "{noop}secret")),
            0
        );
    }

    #[test]
    fn single_encoders_do_the_same() {
        let encoders: [(&dyn PasswordEncoder, String); 4] = [
            (
                &Argon2PasswordEncoder::insecure_for_tests(),
                format!("$argon2id$v=19$m=4194304,t=1,p=1${SALT_AND_HASH}"),
            ),
            (
                &BCryptPasswordEncoder::insecure_for_tests(),
                format!("$2b$17${}", "a".repeat(53)),
            ),
            (
                &Pbkdf2PasswordEncoder::insecure_for_tests(),
                format!("$pbkdf2-sha256$i=2000001,l=32${SALT_AND_HASH}"),
            ),
            (
                &SCryptPasswordEncoder::insecure_for_tests(),
                format!("$scrypt$ln=30,r=8,p=1${SALT_AND_HASH}"),
            ),
        ];
        for (encoder, excessive) in &encoders {
            for stored in ["", "secret", "{null}", excessive] {
                assert_eq!(
                    decoys::refusing(|| encoder.matches("secret", stored)),
                    1,
                    "{stored}"
                );
            }
            let stored = encoder.encode("secret");
            assert_eq!(decoys::refusing(|| encoder.matches("wrong", &stored)), 0);
        }
    }
}

/// Run with one hash feature at a time: `--no-default-features --features ..`.
#[cfg(all(
    test,
    any(
        feature = "argon2",
        feature = "bcrypt",
        feature = "pbkdf2",
        feature = "scrypt"
    )
))]
mod default_encoder_tests {
    use super::*;

    #[test]
    fn default_is_the_first_enabled_hash() {
        let expected = if cfg!(feature = "argon2") {
            "argon2"
        } else if cfg!(feature = "bcrypt") {
            "bcrypt"
        } else if cfg!(feature = "scrypt") {
            "scrypt"
        } else {
            "pbkdf2"
        };
        let encoder = DelegatingPasswordEncoder::new();
        let hash = encoder.encode("secret");
        assert!(hash.starts_with(&format!("{{{expected}}}$")), "{hash}");
        assert!(encoder.matches("secret", &hash));
        assert!(!encoder.matches("wrong", &hash));
        assert!(!encoder.upgrade_encoding(&hash));
    }

    #[test]
    fn external_account_costs_the_check_of_an_unknown_user() {
        let encoder = DelegatingPasswordEncoder::new();
        assert_eq!(decoys::refusing(|| encoder.matches("secret", "{null}")), 1);
        let hash = encoder.encode("secret");
        assert_eq!(decoys::refusing(|| encoder.matches("wrong", &hash)), 0);
    }
}

#[cfg(all(test, feature = "argon2"))]
mod argon2_tests {
    use super::*;

    const SALT_AND_HASH: &str =
        "c29tZXNhbHRzb21lc2FsdA$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";
    /// Reference implementation (test.c), password "password": m = 65536,
    /// t = 2, p = 1, salt "somesalt".
    const KNOWN_ARGON2ID: &str = "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ\
        $CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";
    /// Same source, m = 256, version 1.0 of the algorithm.
    const KNOWN_ARGON2I_V16: &str = "$argon2i$v=16$m=256,t=2,p=1$c29tZXNhbHQ\
        $/U3YPXYsSb3q9XxHvc0MLxur+GP960kN9j7emXX8zwY";

    /// Written by `argon2` 0.5.3, password "not-a-real-password".
    const STORED_BY_0_5: [&str; 5] = [
        "$argon2id$v=19$m=19456,t=2,p=1$GQZg6mS/JWD5UR2YVn82cw\
            $2fRKZXOH23JQ5IF6gf+2XvnwGy8XrsLrxGLV4HgHZ84",
        "$argon2id$v=19$m=20000,t=3,p=2$7P+ekzezI3dcagLnC8Cfzw\
            $kok6XtKkRYA3/cnzpkOvPdof+6NdYQ/3lSv7cwEQNY4",
        "$argon2i$v=19$m=256,t=2,p=1$DZBHQw8QIhkqamCcA+2WCw\
            $n/rKhSE2+k+ZvFxhbkeff6rL+nyGXZ/Yxm4AX9hteFE",
        "$argon2d$v=19$m=256,t=2,p=1$HT4gwmE4VHcG7I7EAvScMw\
            $AFHeROEt6TMLEmLiu22bRHnz9gvANvDtAfAS/xnzb1Q",
        "$argon2id$v=16$m=256,t=2,p=1$Qlq0eDpfvk4qbYqlDbdC0A\
            $GvTbmF1cfpwqLIzffYtSXYx/9MqPsM399V2QcNTdOe8",
    ];

    fn hash(params: &str) -> String {
        format!("$argon2id$v=19${params}${SALT_AND_HASH}")
    }

    #[test]
    fn known_answer_vectors() {
        let encoder = Argon2PasswordEncoder::new();
        for known in [KNOWN_ARGON2ID, KNOWN_ARGON2I_V16] {
            assert!(encoder.matches("password", known), "{known}");
            assert!(!encoder.matches("passworD", known), "{known}");
        }
    }

    #[test]
    fn hashes_stored_by_argon2_0_5_still_verify() {
        let encoder = Argon2PasswordEncoder::new();
        let delegating = DelegatingPasswordEncoder::new();
        for stored in STORED_BY_0_5 {
            assert!(encoder.matches("not-a-real-password", stored), "{stored}");
            assert!(!encoder.matches("not-a-real-passworD", stored), "{stored}");
            let prefixed = format!("{{argon2}}{stored}");
            assert!(delegating.matches("not-a-real-password", &prefixed));
            assert!(!delegating.matches("not-a-real-passworD", &prefixed));
        }
        assert!(!encoder.upgrade_encoding(STORED_BY_0_5[0]));
    }

    #[test]
    fn encodes_with_the_given_parameters() {
        let hash = Argon2PasswordEncoder::new().encode("secret");
        assert!(
            hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{hash}"
        );

        let encoder = Argon2PasswordEncoder::with_params(20_000, 3, 2).unwrap();
        let hash = encoder.encode("secret");
        assert!(
            hash.starts_with("$argon2id$v=19$m=20000,t=3,p=2$"),
            "{hash}"
        );
        assert!(encoder.matches("secret", &hash));
        assert!(!encoder.matches("secreT", &hash));
        assert!(!encoder.upgrade_encoding(&hash));
        assert!(Argon2PasswordEncoder::new().matches("secret", &hash));

        let hash = Argon2PasswordEncoder::insecure_for_tests().encode("secret");
        assert!(hash.starts_with("$argon2id$v=19$m=8,t=1,p=1$"), "{hash}");
        assert!(Argon2PasswordEncoder::new().matches("secret", &hash));
    }

    #[test]
    fn param_bounds_are_enforced() {
        for (m, t, p) in [
            (19_455, 2, 1),
            (19_456, 1, 1),
            (u32::MAX, 2, 1),
            (262_145, 2, 1),
            (262_144, 5, 1),
            (19_456, 54, 1),
            (19_456, u32::MAX, 1),
            (19_456, 2, 0),
            (19_456, 2, 65),
            (19_456, 2, u32::MAX),
        ] {
            assert!(
                Argon2PasswordEncoder::with_params(m, t, p).is_err(),
                "m={m},t={t},p={p}"
            );
        }
        for (m, t, p) in [
            (19_456, 2, 1),
            (65_536, 3, 4),
            (262_144, 4, 64),
            (19_456, 53, 1),
        ] {
            let encoder = Argon2PasswordEncoder::with_params(m, t, p).unwrap();
            // Whatever an encoder can be built with has to be readable.
            let hash = hash(&format!("m={m},t={t},p={p}"));
            assert!(Argon2PasswordEncoder::parse(&hash).is_some(), "{hash}");
            assert!(!encoder.upgrade_encoding(&hash), "{hash}");
        }
    }

    #[test]
    fn excessive_costs_are_refused_without_hashing() {
        let encoder = Argon2PasswordEncoder::new();
        for params in [
            "m=4194304,t=1,p=1",
            "m=4294967295,t=1,p=1",
            "m=262145,t=1,p=1",
            "m=262144,t=5,p=1",
            "m=8,t=4294967295,p=1",
            "m=8,t=131073,p=1",
            "m=19456,t=2,p=65",
            "m=19456,t=2,p=4294967295",
            "t=54",
            "m=99999999999,t=1,p=1",
            "m=19456,t=2,p=0",
            // The limits must not be checked on another value than the one
            // the hash is computed with.
            "m=19456,m=4194304,t=2,p=1",
            "m=4194304,m=19456,t=2,p=1",
            "m=19456,t=2,t=4294967295,p=1",
            "m=19456,t=2,p=1,p=65",
            "m=19456,m=19456,t=2,p=1",
        ] {
            let hash = hash(params);
            assert!(Argon2PasswordEncoder::parse(&hash).is_none(), "{hash}");
            assert!(!encoder.matches("password", &hash), "{hash}");
            assert!(encoder.upgrade_encoding(&hash), "{hash}");
        }
    }

    #[test]
    fn upgrade_when_anything_is_below_the_current_parameters() {
        let encoder = Argon2PasswordEncoder::with_params(20_000, 3, 2).unwrap();
        assert!(!encoder.upgrade_encoding(&hash("m=20000,t=3,p=2")));
        assert!(!encoder.upgrade_encoding(&hash("m=65536,t=4,p=4")));
        for weaker in ["m=19999,t=3,p=2", "m=20000,t=2,p=2", "m=20000,t=3,p=1"] {
            assert!(encoder.upgrade_encoding(&hash(weaker)), "{weaker}");
        }

        let current = hash("m=20000,t=3,p=2");
        for weaker in [
            current.replace("argon2id", "argon2i"),
            current.replace("argon2id", "argon2d"),
            current.replace("v=19", "v=16"),
            current.replace("$v=19", ""),
            // A 16-byte hash.
            current.replace(
                "CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc",
                "CTFhFdXPJO1aFaMaO6Mm5Q",
            ),
        ] {
            assert!(
                Argon2PasswordEncoder::parse(&weaker).is_some(),
                "still verified: {weaker}"
            );
            assert!(encoder.upgrade_encoding(&weaker), "{weaker}");
        }
        assert!(encoder.upgrade_encoding("secret"));
        assert!(encoder.upgrade_encoding(""));
    }

    #[test]
    fn delegating_encoder_goes_by_the_parameters_of_its_encoder() {
        let hash = DelegatingPasswordEncoder::new()
            .argon2_encoder(Argon2PasswordEncoder::insecure_for_tests())
            .encode("secret");
        assert!(hash.starts_with("{argon2}$argon2id$v=19$m=8,"), "{hash}");

        let encoder = DelegatingPasswordEncoder::new();
        assert!(encoder.matches("secret", &hash));
        assert!(encoder.upgrade_encoding(&hash));
        assert!(encoder.upgrade_encoding(&format!("{{argon2}}{KNOWN_ARGON2I_V16}")));
    }
}

#[cfg(all(test, feature = "bcrypt"))]
mod bcrypt_tests {
    use super::*;

    /// Published by passlib for its `bcrypt_sha256` hash, password
    /// "password".
    const KNOWN_SHA256_HASH: &str =
        "$bcrypt-sha256$v=2,t=2b,r=12$n79VH.0Q2TMWmt3Oqt9uku$Kq4Noyk3094Y2QlB8NdRT8SvGiI4ft2";
    /// jBCrypt vector, password "abc".
    const KNOWN_HASH: &str = "$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i";

    fn fast() -> BCryptPasswordEncoder {
        BCryptPasswordEncoder::insecure_for_tests()
    }

    #[test]
    fn known_answer_vectors() {
        let encoder = fast();
        assert!(encoder.matches("abc", KNOWN_HASH));
        assert!(!encoder.matches("abd", KNOWN_HASH));
        assert!(encoder.matches("password", KNOWN_SHA256_HASH));
        assert!(!encoder.matches("Password", KNOWN_SHA256_HASH));
    }

    #[test]
    fn password_bcrypt_reads_whole_gets_a_plain_hash() {
        let encoder = fast();
        for password in ["", "secret", &"x".repeat(71), &"x".repeat(72)] {
            let hash = encoder.encode(password);
            assert!(hash.starts_with("$2b$04$"), "{hash}");
            assert_eq!(hash.len(), 60);
            assert!(encoder.matches(password, &hash));
            assert!(!encoder.matches("wrong", &hash));
        }
    }

    #[test]
    fn long_password_does_not_match_the_hash_of_its_first_72_bytes() {
        let encoder = fast();
        let start = "x".repeat(72);
        let hash = encoder.encode(&start);
        for ending in ["y", "x", "\0", &"z".repeat(500)] {
            assert!(!encoder.matches(&format!("{start}{ending}"), &hash));
        }

        // What 0.6 stored for a longer password: the ending is lost.
        let truncated = bcrypt::hash(format!("{start}ending"), 4).unwrap();
        assert!(!encoder.matches(&format!("{start}ending"), &truncated));
        assert!(!encoder.matches(&format!("{start}other"), &truncated));
    }

    #[test]
    fn every_byte_of_a_long_password_counts() {
        let encoder = fast();
        let password = format!("{}ending", "x".repeat(72));
        let hash = encoder.encode(&password);

        assert!(hash.starts_with("$bcrypt-sha256$v=2,t=2b,r=4$"), "{hash}");
        // One character less than with a two-digit cost.
        assert_eq!(hash.len(), 82);
        assert!(encoder.matches(&password, &hash));
        assert!(!encoder.matches(&"x".repeat(72), &hash));
        assert!(!encoder.matches(&format!("{}endinG", "x".repeat(72)), &hash));
        assert!(!encoder.matches(&format!("{password}!"), &hash));
        assert_ne!(encoder.encode(&password), hash, "salted");
    }

    /// Counted in bytes, not in characters, and never cut inside one.
    #[test]
    fn long_password_may_be_any_text() {
        let encoder = fast();
        let accents = "\u{e9}".repeat(37);
        assert_eq!(accents.chars().count(), 37);
        for password in [accents, "\u{1f600}".repeat(5000), "\0".repeat(100)] {
            let hash = encoder.encode(&password);
            assert!(hash.starts_with("$bcrypt-sha256$"), "{hash}");
            assert!(encoder.matches(&password, &hash));
        }
    }

    #[test]
    fn lowest_and_highest_costs() {
        assert_eq!(BCryptPasswordEncoder::with_cost(10).cost, 10);
        assert_eq!(BCryptPasswordEncoder::with_cost(16).cost, 16);
        assert_eq!(BCryptPasswordEncoder::with_strength("weak").cost, 10);
    }

    #[test]
    #[should_panic(expected = "takes a cost from 10 to 16, not 9")]
    fn cost_below_the_minimum_panics() {
        BCryptPasswordEncoder::with_cost(9);
    }

    #[test]
    #[should_panic(expected = "takes a cost from 10 to 16, not 17")]
    fn cost_above_the_maximum_panics() {
        BCryptPasswordEncoder::with_cost(17);
    }

    /// Both formats: the cost is refused, not computed.
    #[test]
    fn excessive_cost_is_refused_without_hashing() {
        let encoder = fast();
        for cost in [17, 31, 32, 99] {
            for hash in [
                KNOWN_HASH.replace("$06$", &format!("${cost}$")),
                KNOWN_SHA256_HASH.replace("r=12", &format!("r={cost}")),
            ] {
                assert!(StoredBcrypt::parse(&hash).is_none(), "{hash}");
                assert!(!encoder.matches("password", &hash), "{hash}");
                assert!(encoder.upgrade_encoding(&hash), "{hash}");
            }
        }
        for hash in [
            KNOWN_HASH.replace("$06$", "$16$"),
            KNOWN_SHA256_HASH.replace("r=12", "r=16"),
        ] {
            assert!(StoredBcrypt::parse(&hash).is_some(), "{hash}");
        }
    }

    #[test]
    fn upgrade_when_the_cost_is_lower() {
        let encoder = BCryptPasswordEncoder::with_cost(12);
        assert!(encoder.upgrade_encoding(KNOWN_HASH));
        assert!(!encoder.upgrade_encoding(&KNOWN_HASH.replace("$06$", "$12$")));
        assert!(!encoder.upgrade_encoding(&KNOWN_HASH.replace("$06$", "$13$")));
        assert!(encoder.upgrade_encoding(&KNOWN_HASH.replace("$2a$06$", "$2x$12$")));
        assert!(!encoder.upgrade_encoding(KNOWN_SHA256_HASH));
        assert!(BCryptPasswordEncoder::with_cost(13).upgrade_encoding(KNOWN_SHA256_HASH));
        assert!(encoder.upgrade_encoding("secret"));
    }

    /// What bcrypt is given for a long password is not itself a password.
    #[test]
    fn reduced_password_is_not_a_password() {
        let encoder = fast();
        let password = "p".repeat(100);
        let hash = encoder.encode(&password);
        let salt = hash.split('$').nth(3).unwrap();
        assert!(!encoder.matches(&bcrypt_sha256_input(&password, salt), &hash));
    }

    #[test]
    fn malformed_hashes_are_rejected() {
        let encoder = fast();
        let salt = "n79VH.0Q2TMWmt3Oqt9uku";
        let digest = "Kq4Noyk3094Y2QlB8NdRT8SvGiI4ft2";
        for hash in [
            String::new(),
            "secret".to_string(),
            "$2b$".to_string(),
            "$2b$12$short".to_string(),
            "$2b$xx$n79VH.0Q2TMWmt3Oqt9ukuKq4Noyk3094Y2QlB8NdRT8SvGiI4ft2".to_string(),
            "$2b$99$n79VH.0Q2TMWmt3Oqt9ukuKq4Noyk3094Y2QlB8NdRT8SvGiI4ft2".to_string(),
            "$bcrypt-sha256$".to_string(),
            format!("$bcrypt-sha256$v=1,t=2b,r=12${salt}${digest}"),
            format!("$bcrypt-sha256$2b,12${salt}${digest}"),
            format!("$bcrypt-sha256$v=2,t=2b,r=x${salt}${digest}"),
            format!("$bcrypt-sha256$v=2,t=2b,r=12${salt}"),
            format!("$bcrypt-sha256$v=2,t=2b,r=12${salt}${digest}$"),
            format!("$bcrypt-sha256$v=2,t=2b,r=12${salt}K${}", &digest[1..]),
            format!("$bcrypt-sha256$v=2,t=2b,r=12${salt}$\u{e9}{}", &digest[2..]),
        ] {
            assert!(!encoder.matches("password", &hash), "{hash}");
        }
    }

    #[cfg(feature = "argon2")]
    #[test]
    fn delegating_encoder_reads_both_formats() {
        let encoder = DelegatingPasswordEncoder::new();
        for password in ["secret".to_string(), "x".repeat(80)] {
            let hash = fast().encode(&password);
            assert!(encoder.matches(&password, &hash), "{hash}");
            assert!(encoder.matches(&password, &format!("{{bcrypt}}{hash}")));
            assert!(!encoder.matches(&password[..5], &hash));
        }
    }
}

#[cfg(all(test, feature = "pbkdf2"))]
mod pbkdf2_tests {
    use super::*;

    /// PBKDF2-HMAC-SHA256 vector (P = "passwordPASSWORDpassword",
    /// S = "saltSALTsaltSALTsaltSALTsaltSALTsalt", c = 4096, dkLen = 40).
    const KNOWN_HASH_4096: &str = "$pbkdf2-sha256$i=4096,l=40\
        $c2FsdFNBTFRzYWx0U0FMVHNhbHRTQUxUc2FsdFNBTFRzYWx0\
        $NIyJ28vTKy8y2BS4EW6EzysXNH68GAAYHE4qH7jdU+HGNVGMfaxH6Q";
    /// Spring's defaults, and ours before 0.7 (c = 310000, dkLen = 32) for P = "password",
    /// S = "saltSALTsaltSALT", computed with OpenSSL.
    const KNOWN_HASH_SPRING: &str = "$pbkdf2-sha256$i=310000,l=32\
        $c2FsdFNBTFRzYWx0U0FMVA$UGjxXYfPSI1yBu4Pg8LMH9O3fugNapmmHukhaXL8eeY";

    fn fast() -> Pbkdf2PasswordEncoder {
        Pbkdf2PasswordEncoder::insecure_for_tests()
    }

    #[test]
    fn known_answer_vectors() {
        let encoder = Pbkdf2PasswordEncoder::new();
        assert!(encoder.matches("passwordPASSWORDpassword", KNOWN_HASH_4096));
        assert!(!encoder.matches("passwordPASSWORDpassworD", KNOWN_HASH_4096));
        assert!(encoder.matches("password", KNOWN_HASH_SPRING));
        assert!(!encoder.matches("Password", KNOWN_HASH_SPRING));
        assert!(encoder.upgrade_encoding(KNOWN_HASH_SPRING));
    }

    #[test]
    fn encode_uses_the_defaults_and_round_trips() {
        let encoder = Pbkdf2PasswordEncoder::new();
        let hash = encoder.encode("secret");
        assert!(hash.starts_with("$pbkdf2-sha256$i=600000,l=32$"), "{hash}");
        assert!(encoder.matches("secret", &hash));
        assert!(!encoder.matches("secreT", &hash));
        assert!(!encoder.upgrade_encoding(&hash));
    }

    #[test]
    fn salt_is_random() {
        let encoder = fast();
        let a = encoder.encode("same");
        let b = encoder.encode("same");
        assert_ne!(a, b);
        assert!(encoder.matches("same", &a));
        assert!(encoder.matches("same", &b));
    }

    #[test]
    fn wrong_and_empty_passwords_do_not_match() {
        let encoder = fast();
        let hash = encoder.encode("secret");
        assert!(!encoder.matches("", &hash));
        assert!(!encoder.matches("wrong", &hash));

        let empty = encoder.encode("");
        assert!(encoder.matches("", &empty));
        assert!(!encoder.matches("x", &empty));
    }

    #[test]
    fn malformed_hashes_are_rejected() {
        let encoder = fast();
        let valid = encoder.encode("secret");
        let hash_part = valid.rsplit('$').next().unwrap();
        let cases = [
            String::new(),
            "secret".to_string(),
            "$pbkdf2-sha256$".to_string(),
            "$pbkdf2-sha256$i=1000,l=32$".to_string(),
            "$pbkdf2-sha256$i=abc,l=32$c2FsdFNBTFRzYWx0U0FMVA$UGjxXYfPSI1yBu4Pg8LMH9O3fugNapmmHukhaXL8eeY".to_string(),
            "$pbkdf2-sha256$i=310000,l=32$c2FsdFNBTFRzYWx0U0FMVA$".to_string(),
            "$pbkdf2-sha256$i=310000,l=32$c2FsdFNBTFRzYWx0U0FMVA$!!!".to_string(),
            "$pbkdf2-sha256$i=310000,l=32$$UGjxXYfPSI1yBu4Pg8LMH9O3fugNapmmHukhaXL8eeY".to_string(),
            // Output length that disagrees with the hash.
            "$pbkdf2-sha256$i=310000,l=64$c2FsdFNBTFRzYWx0U0FMVA$UGjxXYfPSI1yBu4Pg8LMH9O3fugNapmmHukhaXL8eeY".to_string(),
            // Below the minimum iteration count.
            "$pbkdf2-sha256$i=1,l=32$c2FsdFNBTFRzYWx0U0FMVA$UGjxXYfPSI1yBu4Pg8LMH9O3fugNapmmHukhaXL8eeY".to_string(),
            // Unsupported algorithms.
            "$pbkdf2$i=310000$c2FsdFNBTFRzYWx0U0FMVA$UGjxXYfPSI1yBu4Pg8LMH9O3fugNapmmHukhaXL8eeY".to_string(),
            "$pbkdf2-md5$i=310000,l=32$c2FsdFNBTFRzYWx0U0FMVA$UGjxXYfPSI1yBu4Pg8LMH9O3fugNapmmHukhaXL8eeY".to_string(),
            format!("$scrypt$ln=10,r=8,p=1$c2FsdFNBTFRzYWx0U0FMVA${hash_part}"),
            format!("{{pbkdf2}}{valid}"),
            format!("{valid}$extra"),
        ];
        for case in &cases {
            assert!(!encoder.matches("secret", case), "{case}");
            assert!(encoder.upgrade_encoding(case), "{case}");
        }
    }

    #[test]
    fn excessive_iterations_are_refused_without_hashing() {
        let encoder = fast();
        let hash = format!(
            "$pbkdf2-sha256$i={},l=32$c2FsdFNBTFRzYWx0U0FMVA$UGjxXYfPSI1yBu4Pg8LMH9O3fugNapmmHukhaXL8eeY",
            u32::MAX
        );
        assert!(Pbkdf2PasswordEncoder::parse(&hash).is_none());
        assert!(!encoder.matches("password", &hash));
        let just_above = hash.replace(&u32::MAX.to_string(), "2000001");
        assert!(Pbkdf2PasswordEncoder::parse(&just_above).is_none());
        for params in [
            "i=1000,i=2000001,l=32",
            "i=2000001,i=1000,l=32",
            "i=1000,l=32,l=32",
        ] {
            let repeated = hash.replace(&format!("i={},l=32", u32::MAX), params);
            assert!(
                Pbkdf2PasswordEncoder::parse(&repeated).is_none(),
                "{repeated}"
            );
        }
    }

    #[test]
    fn iteration_bounds_are_enforced() {
        assert!(Pbkdf2PasswordEncoder::with_iterations(1000).is_err());
        assert!(Pbkdf2PasswordEncoder::with_iterations(599_999).is_err());
        assert!(
            Pbkdf2PasswordEncoder::with_iterations(Pbkdf2PasswordEncoder::MIN_ITERATIONS).is_ok()
        );
        assert!(
            Pbkdf2PasswordEncoder::with_iterations(Pbkdf2PasswordEncoder::MAX_ITERATIONS + 1)
                .is_err()
        );
        assert_eq!(
            Pbkdf2PasswordEncoder::with_iterations(Pbkdf2PasswordEncoder::MAX_ITERATIONS)
                .unwrap()
                .iterations(),
            2_000_000
        );
    }

    /// Whatever an encoder can be built with has to be readable.
    #[test]
    fn hash_of_the_highest_iteration_count_is_read() {
        let hash = KNOWN_HASH_SPRING.replace("310000", "2000000");
        assert!(Pbkdf2PasswordEncoder::parse(&hash).is_some());
    }

    #[test]
    fn upgrade_when_iterations_are_lower() {
        let hash = fast().encode("secret");
        assert!(Pbkdf2PasswordEncoder::new().upgrade_encoding(&hash));
        assert!(!fast().upgrade_encoding(&hash));
        assert!(Pbkdf2PasswordEncoder::new().upgrade_encoding(KNOWN_HASH_4096));
    }
}

#[cfg(all(test, feature = "scrypt"))]
mod scrypt_tests {
    use super::*;

    /// passlib's scrypt example (N = 65536, r = 8, p = 1), password "password".
    /// These were our defaults before 0.7.
    const KNOWN_HASH_LN16: &str =
        "$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CbdRSCdEBsjjJxD+iCs5E";
    /// N = 1024, r = 8, p = 16, P = "password", S = "saltSALTsaltSALT",
    /// computed with OpenSSL.
    const KNOWN_HASH_P16: &str =
        "$scrypt$ln=10,r=8,p=16$c2FsdFNBTFRzYWx0U0FMVA$umtjgSPOPS39QLBNw4matTPPlcEZbLyZwvk5XMLvCPU";

    fn fast() -> SCryptPasswordEncoder {
        SCryptPasswordEncoder::insecure_for_tests()
    }

    #[test]
    fn known_answer_vectors() {
        let encoder = fast();
        assert!(encoder.matches("password", KNOWN_HASH_LN16));
        assert!(!encoder.matches("passworD", KNOWN_HASH_LN16));
        assert!(SCryptPasswordEncoder::new().upgrade_encoding(KNOWN_HASH_LN16));
        assert!(encoder.matches("password", KNOWN_HASH_P16));
        assert!(!encoder.matches("passworD", KNOWN_HASH_P16));
    }

    #[test]
    fn encode_uses_the_defaults_and_round_trips() {
        let encoder = SCryptPasswordEncoder::new();
        let hash = encoder.encode("secret");
        assert!(hash.starts_with("$scrypt$ln=17,r=8,p=1$"), "{hash}");
        assert!(encoder.matches("secret", &hash));
        assert!(!encoder.matches("secreT", &hash));
        assert!(!encoder.upgrade_encoding(&hash));
    }

    #[test]
    fn salt_is_random() {
        let encoder = fast();
        let a = encoder.encode("same");
        let b = encoder.encode("same");
        assert_ne!(a, b);
        assert!(encoder.matches("same", &a));
        assert!(encoder.matches("same", &b));
    }

    #[test]
    fn wrong_and_empty_passwords_do_not_match() {
        let encoder = fast();
        let hash = encoder.encode("secret");
        assert!(!encoder.matches("", &hash));
        assert!(!encoder.matches("wrong", &hash));

        let empty = encoder.encode("");
        assert!(encoder.matches("", &empty));
        assert!(!encoder.matches("x", &empty));
    }

    #[test]
    fn malformed_hashes_are_rejected() {
        let encoder = fast();
        let valid = encoder.encode("secret");
        let cases = [
            String::new(),
            "secret".to_string(),
            "$scrypt$".to_string(),
            "$scrypt$ln=10,r=8,p=1$".to_string(),
            "$scrypt$ln=x,r=8,p=1$c2FsdFNBTFRzYWx0U0FMVA$umtjgSPOPS39QLBNw4matTPPlcEZbLyZwvk5XMLvCPU".to_string(),
            "$scrypt$ln=10,r=0,p=1$c2FsdFNBTFRzYWx0U0FMVA$umtjgSPOPS39QLBNw4matTPPlcEZbLyZwvk5XMLvCPU".to_string(),
            "$scrypt$ln=10,r=8,p=0$c2FsdFNBTFRzYWx0U0FMVA$umtjgSPOPS39QLBNw4matTPPlcEZbLyZwvk5XMLvCPU".to_string(),
            "$scrypt$ln=10,r=8,p=1,x=1$c2FsdFNBTFRzYWx0U0FMVA$umtjgSPOPS39QLBNw4matTPPlcEZbLyZwvk5XMLvCPU".to_string(),
            "$scrypt$ln=10,r=8,p=16$c2FsdFNBTFRzYWx0U0FMVA$".to_string(),
            "$scrypt$ln=10,r=8,p=16$c2FsdFNBTFRzYWx0U0FMVA$!!!".to_string(),
            "$scrypt$ln=10,r=8,p=16$$umtjgSPOPS39QLBNw4matTPPlcEZbLyZwvk5XMLvCPU".to_string(),
            "$scrypt$v=1$ln=10,r=8,p=16$c2FsdFNBTFRzYWx0U0FMVA$umtjgSPOPS39QLBNw4matTPPlcEZbLyZwvk5XMLvCPU".to_string(),
            "$7$C6..../....SodiumChloride$kBGj9fHznVYFQMEn/qDCfrDevf9YDtcDdKvEqHJLV8D".to_string(),
            "$argon2id$v=19$m=19456,t=2,p=1$c2FsdFNBTFRzYWx0U0FMVA$umtjgSPOPS39QLBNw4matTPPlcEZbLyZwvk5XMLvCPU".to_string(),
            format!("{{scrypt}}{valid}"),
            format!("{valid}$extra"),
        ];
        for case in &cases {
            assert!(!encoder.matches("password", case), "{case}");
            assert!(!encoder.matches("secret", case), "{case}");
            assert!(encoder.upgrade_encoding(case), "{case}");
        }
    }

    #[test]
    fn excessive_costs_are_refused_without_hashing() {
        let encoder = fast();
        let salt_and_hash = "c2FsdFNBTFRzYWx0U0FMVA$umtjgSPOPS39QLBNw4matTPPlcEZbLyZwvk5XMLvCPU";
        for params in [
            "ln=40,r=8,p=1",
            "ln=63,r=8,p=1",
            "ln=255,r=8,p=1",
            "ln=18,r=16,p=1",
            "ln=10,r=4294967295,p=1",
            "ln=10,r=8,p=17",
            "ln=10,r=8,p=4294967295",
            "ln=10,r=4294967295,p=4294967295",
            "ln=10,r=134217728,p=16",
            "ln=0,r=8,p=1",
            "ln=10,r=8,p=1,r=9",
            // Within the main buffer cap, but a 2 GiB second buffer.
            "ln=1,r=1048576,p=16",
            // 256 MiB main buffer, 64 times the default work.
            "ln=14,r=128,p=16",
            "ln=14,r=64,p=16",
            "ln=19,r=8,p=1",
            "ln=10,r=65,p=1",
        ] {
            let hash = format!("$scrypt${params}${salt_and_hash}");
            assert!(SCryptPasswordEncoder::parse(&hash).is_none(), "{hash}");
            assert!(!encoder.matches("password", &hash), "{hash}");
        }
    }

    #[test]
    fn param_bounds_are_enforced() {
        for (log_n, r, p) in [
            (0, 8, 1),
            (17, 0, 1),
            (17, 8, 0),
            (17, 8, 17),
            (18, 16, 1),
            (64, 8, 1),
            (14, 64, 16),
            (17, 65, 1),
            // Weaker than what OWASP lists.
            (10, 8, 1),
            (16, 8, 1),
            (15, 8, 2),
            (14, 8, 4),
            (13, 8, 9),
            (12, 8, 16),
            (17, 7, 1),
        ] {
            assert!(
                SCryptPasswordEncoder::with_params(log_n, r, p).is_err(),
                "ln={log_n},r={r},p={p}"
            );
        }
        for (log_n, r, p) in [
            (17, 8, 1),
            (16, 8, 2),
            (15, 8, 3),
            (14, 8, 5),
            (13, 8, 10),
            (18, 8, 1),
            (17, 16, 1),
            (17, 8, 4),
        ] {
            let encoder = SCryptPasswordEncoder::with_params(log_n, r, p);
            assert!(encoder.is_ok(), "ln={log_n},r={r},p={p}");
            // Whatever an encoder can be built with has to be readable.
            let hash = KNOWN_HASH_LN16.replace("ln=16,r=8,p=1", &format!("ln={log_n},r={r},p={p}"));
            assert!(SCryptPasswordEncoder::parse(&hash).is_some(), "{hash}");
            assert!(!encoder.unwrap().upgrade_encoding(&hash), "{hash}");
        }
    }

    #[test]
    fn upgrade_when_costs_are_lower() {
        let hash = fast().encode("secret");
        assert!(SCryptPasswordEncoder::new().upgrade_encoding(&hash));
        assert!(!fast().upgrade_encoding(&hash));
    }
}

#[cfg(all(test, feature = "argon2", feature = "pbkdf2", feature = "scrypt"))]
mod delegating_kdf_tests {
    use super::*;

    fn encoder() -> DelegatingPasswordEncoder {
        DelegatingPasswordEncoder::new()
            .pbkdf2_encoder(Pbkdf2PasswordEncoder::insecure_for_tests())
            .scrypt_encoder(SCryptPasswordEncoder::insecure_for_tests())
    }

    #[test]
    fn encodes_with_pbkdf2_prefix() {
        let encoder = encoder().use_pbkdf2();
        let hash = encoder.encode("secret");
        assert!(
            hash.starts_with("{pbkdf2}$pbkdf2-sha256$i=1000,l=32$"),
            "{hash}"
        );
        assert!(encoder.matches("secret", &hash));
        assert!(!encoder.matches("wrong", &hash));
        assert!(!encoder.upgrade_encoding(&hash));
        // Readable by an encoder whose default is another algorithm.
        assert!(DelegatingPasswordEncoder::new().matches("secret", &hash));
    }

    #[test]
    fn encodes_with_scrypt_prefix() {
        let encoder = encoder().use_scrypt();
        let hash = encoder.encode("secret");
        assert!(hash.starts_with("{scrypt}$scrypt$ln=10,r=8,p=1$"), "{hash}");
        assert!(encoder.matches("secret", &hash));
        assert!(!encoder.matches("wrong", &hash));
        assert!(!encoder.upgrade_encoding(&hash));
        assert!(DelegatingPasswordEncoder::new().matches("secret", &hash));
    }

    #[test]
    fn accepts_bare_hashes_for_migration() {
        let encoder = encoder();
        let pbkdf2 = Pbkdf2PasswordEncoder::insecure_for_tests().encode("secret");
        let scrypt = SCryptPasswordEncoder::insecure_for_tests().encode("secret");
        assert!(encoder.matches("secret", &pbkdf2));
        assert!(encoder.matches("secret", &scrypt));
        assert!(!encoder.matches("wrong", &pbkdf2));
        assert!(!encoder.matches("wrong", &scrypt));
        assert!(encoder.upgrade_encoding(&pbkdf2));
    }

    #[test]
    fn prefix_and_hash_algorithm_must_agree() {
        let encoder = encoder();
        let pbkdf2 = encoder.clone().use_pbkdf2().encode("secret");
        let scrypt = encoder.clone().use_scrypt().encode("secret");
        let pbkdf2_body = pbkdf2.strip_prefix("{pbkdf2}").unwrap();
        let scrypt_body = scrypt.strip_prefix("{scrypt}").unwrap();
        assert!(!encoder.matches("secret", &format!("{{scrypt}}{pbkdf2_body}")));
        assert!(!encoder.matches("secret", &format!("{{pbkdf2}}{scrypt_body}")));
        assert!(!encoder.matches("secret", &format!("{{argon2}}{pbkdf2_body}")));
        assert!(!encoder.matches("secret", &format!("{{noop}}{pbkdf2_body}")));
    }

    #[test]
    fn upgrades_towards_the_default_encoder() {
        let encoder = encoder();
        let argon2 = encoder.encode("secret");
        let pbkdf2 = encoder.clone().use_pbkdf2().encode("secret");
        assert!(!encoder.upgrade_encoding(&argon2));
        assert!(encoder.upgrade_encoding(&pbkdf2));
        assert!(encoder.clone().use_pbkdf2().upgrade_encoding(&argon2));
        // Same id, but fewer iterations than the configured encoder.
        assert!(DelegatingPasswordEncoder::new()
            .use_pbkdf2()
            .upgrade_encoding(&pbkdf2));
    }

    #[test]
    fn unknown_and_malformed_values_never_match() {
        let encoder = encoder().use_pbkdf2();
        for value in [
            "", "{", "{pbkdf2", "{pbkdf2}", "{scrypt}", "{null}", "$pbkdf2-", "$scrypt$",
        ] {
            assert!(!encoder.matches("", value), "{value}");
            assert!(!encoder.matches(value, value), "{value}");
        }
    }
}
