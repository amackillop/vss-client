use bitreq::Client;
use prost::Message;
use std::collections::HashMap;
use std::default::Default;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use log::trace;

use crate::error::VssError;
use crate::headers::{FixedHeaders, VssHeaderProvider, VssHeaderProviderError};
use crate::types::{
	AcquireLeaseRequest, AcquireLeaseResponse, DeleteObjectRequest, DeleteObjectResponse,
	GetLeaseRequest, GetLeaseResponse, GetObjectRequest, GetObjectResponse, ListKeyVersionsRequest,
	ListKeyVersionsResponse, PutObjectRequest, PutObjectResponse, ReleaseLeaseRequest,
	ReleaseLeaseResponse, RenewLeaseRequest, RenewLeaseResponse,
};
use crate::util::retry::{retry, RetryPolicy, SkipTerminalErrors};
use crate::util::KeyValueVecKeyPrinter;

const APPLICATION_OCTET_STREAM: &str = "application/octet-stream";
const CONTENT_TYPE: &str = "content-type";
const DEFAULT_TIMEOUT_SECS: u64 = 10;
const RENEW_LEASE_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MAX_RESPONSE_BODY_SIZE: usize = 16 * 1024 * 1024;
pub(crate) const MAX_ERROR_BODY_SIZE: usize = 64 * 1024;
const DEFAULT_CLIENT_CAPACITY: usize = 10;
const PROTOCOL_VERSION_HEADER: &str = "vss-protocol-version";
const PROTOCOL_VERSION: &str = "0";

/// Thin-client to access a hosted instance of Versioned Storage Service (VSS).
/// The provided [`VssClient`] API is minimalistic and is congruent to the VSS server-side API.
#[derive(Clone)]
pub struct VssClient<R>
where
	R: RetryPolicy<E = VssError>,
{
	base_url: String,
	client: Client,
	retry_policy: R,
	header_provider: Arc<dyn VssHeaderProvider>,
	max_response_body_size: usize,
}

impl<R: RetryPolicy<E = VssError>> VssClient<R> {
	/// Constructs a [`VssClient`] using `base_url` as the VSS server endpoint.
	pub fn new(base_url: String, retry_policy: R) -> Self {
		let client = Client::new(DEFAULT_CLIENT_CAPACITY);
		Self::from_client(base_url, client, retry_policy)
	}

	/// Constructs a [`VssClient`] from a given [`bitreq::Client`], using `base_url` as the VSS server endpoint.
	pub fn from_client(base_url: String, client: Client, retry_policy: R) -> Self {
		Self {
			base_url,
			client,
			retry_policy,
			header_provider: Arc::new(FixedHeaders::new(HashMap::new())),
			max_response_body_size: DEFAULT_MAX_RESPONSE_BODY_SIZE,
		}
	}

	/// Constructs a [`VssClient`] from a given [`bitreq::Client`], using `base_url` as the VSS server endpoint.
	///
	/// HTTP headers will be provided by the given `header_provider`.
	pub fn from_client_and_headers(
		base_url: String, client: Client, retry_policy: R,
		header_provider: Arc<dyn VssHeaderProvider>,
	) -> Self {
		let max_response_body_size = DEFAULT_MAX_RESPONSE_BODY_SIZE;
		Self { base_url, client, retry_policy, header_provider, max_response_body_size }
	}

	/// Constructs a [`VssClient`] using `base_url` as the VSS server endpoint.
	///
	/// HTTP headers will be provided by the given `header_provider`.
	pub fn new_with_headers(
		base_url: String, retry_policy: R, header_provider: Arc<dyn VssHeaderProvider>,
	) -> Self {
		let client = Client::new(DEFAULT_CLIENT_CAPACITY);
		let max_response_body_size = DEFAULT_MAX_RESPONSE_BODY_SIZE;
		Self { base_url, client, retry_policy, header_provider, max_response_body_size }
	}

	/// Sets the 2xx body limit in bytes (default 16 MiB); others get the smaller of it and 64 KiB.
	pub fn with_max_response_body_size(mut self, max_response_body_size: usize) -> Self {
		self.max_response_body_size = max_response_body_size;
		self
	}

	/// Returns the underlying base URL.
	pub fn base_url(&self) -> &str {
		&self.base_url
	}

	/// Fetches a value against a given `key` in `request`.
	/// Makes a service call to the `GetObject` endpoint of the VSS server.
	/// For API contract/usage, refer to docs for [`GetObjectRequest`] and [`GetObjectResponse`].
	pub async fn get_object(
		&self, request: &GetObjectRequest,
	) -> Result<GetObjectResponse, VssError> {
		let request_id: u64 = rand::random();
		trace!("Sending GetObjectRequest {} for key {}.", request_id, request.key);
		let may_resign = AtomicBool::new(true);
		let res = retry(
			|| async {
				let url = format!("{}/getObject", self.base_url);
				self.post_request(request, &url, true, &may_resign).await.and_then(
					|response: GetObjectResponse| {
						if response.value.is_none() {
							Err(VssError::InternalServerError(
								"VSS Server API Violation, expected value in GetObjectResponse but found none".to_string(),
							))
						} else {
							Ok(response)
						}
					},
				)
			},
			&SkipTerminalErrors(&self.retry_policy),
		)
		.await;
		if let Err(ref e) = res {
			trace!("GetObjectRequest {} failed: {}", request_id, e);
		}
		res
	}

	/// Writes multiple [`PutObjectRequest::transaction_items`] as part of a single transaction.
	/// Makes a service call to the `PutObject` endpoint of the VSS server, with multiple items.
	/// Items in the `request` are written in a single all-or-nothing transaction.
	/// For API contract/usage, refer to docs for [`PutObjectRequest`] and [`PutObjectResponse`].
	pub async fn put_object(
		&self, request: &PutObjectRequest,
	) -> Result<PutObjectResponse, VssError> {
		let request_id: u64 = rand::random();
		trace!(
			"Sending PutObjectRequest {} for transaction_items {} and delete_items {}.",
			request_id,
			KeyValueVecKeyPrinter(&request.transaction_items),
			KeyValueVecKeyPrinter(&request.delete_items),
		);
		let may_resign = AtomicBool::new(true);
		let res = retry(
			|| async {
				let url = format!("{}/putObjects", self.base_url);
				self.post_request(request, &url, false, &may_resign).await
			},
			&SkipTerminalErrors(&self.retry_policy),
		)
		.await;
		if let Err(ref e) = res {
			trace!("PutObjectRequest {} failed: {}", request_id, e);
		}
		res
	}

	/// Deletes the given `key` and `value` in `request`.
	/// Makes a service call to the `DeleteObject` endpoint of the VSS server.
	/// For API contract/usage, refer to docs for [`DeleteObjectRequest`] and [`DeleteObjectResponse`].
	pub async fn delete_object(
		&self, request: &DeleteObjectRequest,
	) -> Result<DeleteObjectResponse, VssError> {
		let request_id: u64 = rand::random();
		trace!(
			"Sending DeleteObjectRequest {} for key {:?}",
			request_id,
			request.key_value.as_ref().map(|t| &t.key)
		);
		let may_resign = AtomicBool::new(true);
		let res = retry(
			|| async {
				let url = format!("{}/deleteObject", self.base_url);
				self.post_request(request, &url, true, &may_resign).await
			},
			&SkipTerminalErrors(&self.retry_policy),
		)
		.await;
		if let Err(ref e) = res {
			trace!("DeleteObjectRequest {} failed: {}", request_id, e);
		}
		res
	}

	/// Lists keys and their corresponding version for a given [`ListKeyVersionsRequest::store_id`].
	/// Makes a service call to the `ListKeyVersions` endpoint of the VSS server.
	/// For API contract/usage, refer to docs for [`ListKeyVersionsRequest`] and [`ListKeyVersionsResponse`].
	pub async fn list_key_versions(
		&self, request: &ListKeyVersionsRequest,
	) -> Result<ListKeyVersionsResponse, VssError> {
		let request_id: u64 = rand::random();
		trace!(
			"Sending ListKeyVersionsRequest {} for key_prefix {:?}, page_size {:?}, page_token {:?}",
			request_id,
			request.key_prefix,
			request.page_size,
			request.page_token
		);
		let may_resign = AtomicBool::new(true);
		let res = retry(
			|| async {
				let url = format!("{}/listKeyVersions", self.base_url);
				self.post_request(request, &url, true, &may_resign).await
			},
			&SkipTerminalErrors(&self.retry_policy),
		)
		.await;
		if let Err(ref e) = res {
			trace!("ListKeyVersionsRequest {} failed: {}", request_id, e);
		}
		res
	}

	/// Reports the lease state of a store through the `GetLease` endpoint.
	pub async fn get_lease(&self, request: &GetLeaseRequest) -> Result<GetLeaseResponse, VssError> {
		self.lease_request("getLease", request, None).await
	}

	/// Acquires the lease of a store through the `AcquireLease` endpoint.
	pub async fn acquire_lease(
		&self, request: &AcquireLeaseRequest,
	) -> Result<AcquireLeaseResponse, VssError> {
		self.lease_request("acquireLease", request, None).await
	}

	/// Renews a held lease. Each attempt, header signing included, times out after 5 seconds.
	pub async fn renew_lease(
		&self, request: &RenewLeaseRequest,
	) -> Result<RenewLeaseResponse, VssError> {
		self.lease_request("renewLease", request, Some(RENEW_LEASE_TIMEOUT)).await
	}

	/// Releases a held lease through the `ReleaseLease` endpoint.
	pub async fn release_lease(
		&self, request: &ReleaseLeaseRequest,
	) -> Result<ReleaseLeaseResponse, VssError> {
		self.lease_request("releaseLease", request, None).await
	}

	async fn lease_request<Rq: Message, Rs: Message + Default>(
		&self, endpoint: &str, request: &Rq, attempt_timeout: Option<Duration>,
	) -> Result<Rs, VssError> {
		let request_id: u64 = rand::random();
		trace!("Sending {} request {}.", endpoint, request_id);
		let url = format!("{}/{}", self.base_url, endpoint);
		let may_resign = AtomicBool::new(true);
		let res = retry(
			|| async {
				match attempt_timeout {
					Some(timeout) => {
						self.post_request_with_timeout(request, &url, timeout, &may_resign).await
					},
					None => self.post_request(request, &url, false, &may_resign).await,
				}
			},
			&SkipTerminalErrors(&self.retry_policy),
		)
		.await;
		if let Err(ref e) = res {
			trace!("{} request {} failed: {}", endpoint, request_id, e);
		}
		res
	}

	async fn post_request_with_timeout<Rq: Message, Rs: Message + Default>(
		&self, request: &Rq, url: &str, timeout: Duration, may_resign: &AtomicBool,
	) -> Result<Rs, VssError> {
		// Safe to drop: since bitreq 0.3.8, later non-pipelined requests skip an abandoned connection.
		tokio::time::timeout(timeout, self.post_request(request, url, false, may_resign))
			.await
			.unwrap_or_else(|_| {
				Err(VssError::InternalError(format!(
					"Request to {} exceeded its {:?} timeout",
					url, timeout
				)))
			})
	}

	async fn post_request<Rq: Message, Rs: Message + Default>(
		&self, request: &Rq, url: &str, enable_pipelining: bool, may_resign: &AtomicBool,
	) -> Result<Rs, VssError> {
		match self.send_once(request.encode_to_vec(), url, enable_pipelining).await {
			Err(VssError::AuthError(message)) if may_resign.swap(false, Ordering::Relaxed) => {
				// The message can hold a whole login response; free it before the next one.
				drop(message);
				self.header_provider.invalidate_cache();
				self.send_once(request.encode_to_vec(), url, enable_pipelining).await
			},
			result => result,
		}
	}

	async fn send_once<Rs: Message + Default>(
		&self, request_body: Vec<u8>, url: &str, enable_pipelining: bool,
	) -> Result<Rs, VssError> {
		let headers =
			self.header_provider.get_headers(&request_body).await.map_err(|e| match e {
				VssHeaderProviderError::ResponseBodyTooLarge { status, limit } => {
					VssError::ResponseBodyTooLarge { status, limit }
				},
				e => VssError::AuthError(e.to_string()),
			})?;

		let mut http_request = bitreq::post(url)
			.with_header(CONTENT_TYPE, APPLICATION_OCTET_STREAM)
			.with_headers(headers)
			.with_body(request_body)
			.with_timeout(DEFAULT_TIMEOUT_SECS)
			.with_max_body_size(Some(self.max_response_body_size))
			// bitreq ignores a larger error cap, and `BodyOverflow` must only mean a 2xx body.
			.with_max_error_body_size(MAX_ERROR_BODY_SIZE.min(self.max_response_body_size));

		if enable_pipelining {
			http_request = http_request.with_pipelining();
		}

		let response = self.client.send_async(http_request).await.map_err(|e| match e {
			bitreq::Error::BodyOverflow => {
				VssError::ResponseBodyTooLarge { status: 200, limit: self.max_response_body_size }
			},
			e => VssError::from(e),
		})?;
		let status_code = response.status_code;
		let served_version = response.headers.get(PROTOCOL_VERSION_HEADER).map(String::as_str);
		// Reverse proxies (e.g. nginx limit_req / upstream 5xx) omit vss-protocol-version.
		if served_version.is_none() && matches!(status_code, 429 | 500 | 502 | 503 | 504) {
			return Err(VssError::InternalServerError(format!(
				"HTTP {status_code} response without {PROTOCOL_VERSION_HEADER} header"
			)));
		}
		// Return early in case of version mismatch, this issue must be solved first.
		if served_version != Some(PROTOCOL_VERSION) {
			let mut response = response;
			return Err(VssError::VSSVersionMismatchError {
				version_served: response.headers.remove(PROTOCOL_VERSION_HEADER),
				version_expected: String::from(PROTOCOL_VERSION),
			});
		}

		let payload = response.into_bytes();

		if (200..300).contains(&status_code) {
			let response = Rs::decode(&payload[..])?;
			Ok(response)
		} else {
			Err(VssError::new(status_code, payload))
		}
	}
}
