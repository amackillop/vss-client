//! Provides the [`SigsAuthProvider`].

use crate::headers::{VssHeaderProvider, VssHeaderProviderError};
use async_trait::async_trait;
use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey, SignOnly};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

const CACHE_TTL: Duration = Duration::from_secs(3600);
const MAX_CLOCK_DRIFT_SECS: u64 = 300;

/// A 64-byte constant which, after appending the public key, is signed in order to prove knowledge
/// of the corresponding private key.
pub const SIGNING_CONSTANT: &'static [u8] =
	b"VSS Signature Authorizer Signing Salt Constant..................";

fn build_token(secret_key: &SecretKey, secp_ctx: &Secp256k1<SignOnly>, now: u64) -> String {
	let pubkey = secret_key.public_key(secp_ctx);

	// 2^64 serialized as a string is 20 bytes.
	let mut buffer = [0u8; SIGNING_CONSTANT.len() + 33 + 20];
	let mut stream = &mut buffer[..];
	stream.write_all(SIGNING_CONSTANT).unwrap();
	stream.write_all(&pubkey.serialize()).unwrap();
	write!(stream, "{now}").unwrap();
	let bytes_remaining = stream.len();
	let bytes_to_sign = &buffer[..buffer.len() - bytes_remaining];

	let hash = Sha256::hash(&bytes_to_sign);
	let sig = secp_ctx.sign_ecdsa(&Message::from_digest(hash.to_byte_array()), secret_key);
	let mut out = String::with_capacity((33 + 64 + 20) * 2);
	write!(&mut out, "{pubkey:x}").unwrap();
	for c in sig.serialize_compact() {
		write!(&mut out, "{:02x}", c).unwrap();
	}
	write!(&mut out, "{now}").unwrap();
	out
}

struct CachedHeader {
	header_value: String,
	signed_wall_secs: u64,
	signed_at: Instant,
}

impl CachedHeader {
	fn is_fresh(&self, now_wall_secs: u64, now: Instant) -> bool {
		let elapsed = now.saturating_duration_since(self.signed_at).as_secs();
		let expected_wall_secs = self.signed_wall_secs as i128 + elapsed as i128;
		let drift = (now_wall_secs as i128 - expected_wall_secs).unsigned_abs();
		elapsed < CACHE_TTL.as_secs() && drift <= MAX_CLOCK_DRIFT_SECS as u128
	}
}

/// A simple auth provider which simply proves knowledge of a private key.
///
/// It provides a good default authentication mechanism for testing, or in the case that
/// denial-of-service protection against new-account-flooding is mitigated at another layer
/// (e.g. via Apple DeviceCheck or similar remote attestation technologies).
pub struct SigsAuthProvider {
	key: SecretKey,
	secp_ctx: Secp256k1<SignOnly>,
	default_headers: HashMap<String, String>,
	cache: Mutex<Option<CachedHeader>>,
}

impl SigsAuthProvider {
	/// Creates a new auth provider which simply proves knowledge of a private key.
	///
	/// This provides an incredibly simple authentication scheme and allows the server to ensure
	/// data for separate clients is kept separate, without any application-specific logic.
	///
	/// In addition to the automatically-added `Authorization` header, any headers provided in
	/// `default_headers` (except an `Authorization` header) will be added to the headers list.
	pub fn new(key: SecretKey, default_headers: HashMap<String, String>) -> Self {
		let secp_ctx = Secp256k1::signing_only();
		SigsAuthProvider { secp_ctx, key, default_headers, cache: Mutex::new(None) }
	}

	fn cache(&self) -> MutexGuard<'_, Option<CachedHeader>> {
		self.cache.lock().unwrap_or_else(PoisonError::into_inner)
	}

	fn authorization_at(&self, now_wall_secs: u64, now: Instant) -> String {
		let mut cache = self.cache();
		if let Some(cached) = cache.as_ref().filter(|c| c.is_fresh(now_wall_secs, now)) {
			return cached.header_value.clone();
		}
		let header_value = build_token(&self.key, &self.secp_ctx, now_wall_secs);
		*cache = Some(CachedHeader {
			header_value: header_value.clone(),
			signed_wall_secs: now_wall_secs,
			signed_at: now,
		});
		header_value
	}
}

#[async_trait]
impl VssHeaderProvider for SigsAuthProvider {
	async fn get_headers(
		&self, _request: &[u8],
	) -> Result<HashMap<String, String>, VssHeaderProviderError> {
		let old_time = "System time must be at least Jan 1, 1970";
		let now_wall_secs =
			SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).expect(old_time).as_secs();
		let authorization = self.authorization_at(now_wall_secs, Instant::now());
		let mut headers = self.default_headers.clone();
		headers.insert("Authorization".to_owned(), authorization);
		Ok(headers)
	}

	fn invalidate_cache(&self) {
		*self.cache() = None;
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	const SIGNED_WALL_SECS: u64 = 1_700_000_000;

	fn signed_provider() -> (SigsAuthProvider, String, Instant) {
		let key = SecretKey::from_slice(&[0xab; 32]).unwrap();
		let provider = SigsAuthProvider::new(key, HashMap::new());
		let signed_at = Instant::now();
		let header = provider.authorization_at(SIGNED_WALL_SECS, signed_at);
		(provider, header, signed_at)
	}

	/// Asks for a header `elapsed` monotonic seconds and `wall` wall-clock seconds after signing.
	fn assert_cached(elapsed: u64, wall: i64, expect_hit: bool) {
		let (provider, first, signed_at) = signed_provider();
		let now_wall_secs = SIGNED_WALL_SECS.checked_add_signed(wall).unwrap();
		let second =
			provider.authorization_at(now_wall_secs, signed_at + Duration::from_secs(elapsed));
		if expect_hit {
			assert_eq!(second, first);
		} else {
			assert_ne!(second, first);
			assert!(second.ends_with(&now_wall_secs.to_string()));
		}
	}

	#[test]
	fn header_is_reused_until_the_ttl() {
		assert_cached(59 * 60, 59 * 60, true);
		assert_cached(3599, 3599, true);
		assert_cached(3600, 3600, false);
		assert_cached(61 * 60, 61 * 60, false);
	}

	#[test]
	fn wall_clock_jump_forces_a_new_signature() {
		assert_cached(60, 60 + 300, true);
		assert_cached(60, 60 + 301, false);
		assert_cached(600, 600 - 300, true);
		assert_cached(600, 600 - 301, false);
	}

	#[test]
	fn invalidation_forces_a_new_signature() {
		let (provider, first, signed_at) = signed_provider();
		provider.invalidate_cache();
		let second = provider.authorization_at(SIGNED_WALL_SECS + 1, signed_at);
		assert_ne!(second, first);
	}

	#[tokio::test]
	async fn get_headers_reuses_the_signature() {
		let key = SecretKey::from_slice(&[0xab; 32]).unwrap();
		let provider = SigsAuthProvider::new(key, HashMap::new());
		let first = provider.get_headers(&[]).await.unwrap();
		// Long enough for the timestamp, and so an uncached signature, to change.
		tokio::time::sleep(Duration::from_millis(1100)).await;
		assert_eq!(provider.get_headers(&[]).await.unwrap(), first);
	}
}
