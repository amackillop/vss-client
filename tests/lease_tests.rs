#[cfg(test)]
mod lease_tests {
	use async_trait::async_trait;
	use mockito::{self, Matcher};
	use prost::Message;
	use std::collections::HashMap;
	use std::io::{ErrorKind, Read, Write};
	use std::net::{TcpListener, TcpStream};
	use std::sync::Arc;
	use std::time::{Duration, Instant};
	use vss_client_ng::client::VssClient;
	use vss_client_ng::error::VssError;
	use vss_client_ng::headers::{VssHeaderProvider, VssHeaderProviderError};
	use vss_client_ng::types::{
		AcquireLeaseRequest, AcquireLeaseResponse, DeleteObjectRequest, ErrorCode, ErrorResponse,
		GetLeaseRequest, GetLeaseResponse, GetObjectRequest, GetObjectResponse, KeyValue,
		LeaseState, PutObjectRequest, ReleaseLeaseRequest, ReleaseLeaseResponse, RenewLeaseRequest,
		RenewLeaseResponse,
	};
	use vss_client_ng::util::retry::{ExponentialBackoffRetryPolicy, RetryPolicy};

	fn retry_policy(max_attempts: u32) -> impl RetryPolicy<E = VssError> {
		ExponentialBackoffRetryPolicy::new(Duration::from_millis(1)).with_max_attempts(max_attempts)
	}

	fn mock_rpc<Rq: Message, Rs: Message>(
		path: &str, request: &Rq, response: &Rs,
	) -> mockito::Mock {
		mockito::mock("POST", path)
			.match_body(request.encode_to_vec())
			.with_status(200)
			.with_header("vss-protocol-version", "0")
			.with_body(response.encode_to_vec())
			.expect(1)
			.create()
	}

	fn mock_error(status: usize, code: ErrorCode) -> mockito::Mock {
		let response = ErrorResponse { error_code: code.into(), message: "refused".to_string() };
		mockito::mock("POST", Matcher::Any)
			.with_status(status)
			.with_header("vss-protocol-version", "0")
			.with_body(response.encode_to_vec())
			.expect(1)
	}

	fn fenced_key_value() -> KeyValue {
		KeyValue { key: "k1".to_string(), version: 2, value: b"v".to_vec(), key_seq: Some(8) }
	}

	fn renew_request() -> RenewLeaseRequest {
		RenewLeaseRequest { store_id: "store".to_string(), owner_id: vec![7; 32], lease_epoch: 3 }
	}

	#[tokio::test]
	async fn test_get_lease() {
		let request = GetLeaseRequest { store_id: "store".to_string() };
		let response = GetLeaseResponse {
			state: LeaseState::Held.into(),
			lease_epoch: 3,
			last_heartbeat_secs: Some(1_700_000_000),
			initialized: true,
		};
		let mock = mock_rpc("/getLease", &request, &response);
		let client = VssClient::new(mockito::server_url(), retry_policy(3));

		assert_eq!(client.get_lease(&request).await.unwrap(), response);
		mock.assert();
	}

	#[tokio::test]
	async fn test_acquire_lease() {
		let request = AcquireLeaseRequest {
			store_id: "store".to_string(),
			owner_id: vec![7; 32],
			force_takeover: true,
			allow_create: false,
			expected_state: LeaseState::Released.into(),
			expected_epoch: 2,
			device_id: Some(vec![9; 32]),
		};
		let response = AcquireLeaseResponse { lease_epoch: 3, initialized: true };
		let mock = mock_rpc("/acquireLease", &request, &response);
		let client = VssClient::new(mockito::server_url(), retry_policy(3));

		assert_eq!(client.acquire_lease(&request).await.unwrap(), response);
		mock.assert();
	}

	#[tokio::test]
	async fn test_renew_lease() {
		let request = renew_request();
		let mock = mock_rpc("/renewLease", &request, &RenewLeaseResponse {});
		let client = VssClient::new(mockito::server_url(), retry_policy(3));

		assert_eq!(client.renew_lease(&request).await.unwrap(), RenewLeaseResponse {});
		mock.assert();
	}

	#[tokio::test]
	async fn test_release_lease() {
		let request = ReleaseLeaseRequest {
			store_id: "store".to_string(),
			owner_id: vec![7; 32],
			lease_epoch: 3,
		};
		let mock = mock_rpc("/releaseLease", &request, &ReleaseLeaseResponse {});
		let client = VssClient::new(mockito::server_url(), retry_policy(3));

		assert_eq!(client.release_lease(&request).await.unwrap(), ReleaseLeaseResponse {});
		mock.assert();
	}

	#[tokio::test]
	async fn test_lease_held_is_not_retried() {
		let mock = mock_error(409, ErrorCode::LeaseHeldException).create();
		let client = VssClient::new(mockito::server_url(), retry_policy(3));

		let result = client.acquire_lease(&AcquireLeaseRequest::default()).await;

		assert!(matches!(result, Err(VssError::LeaseHeldError(m)) if m == "refused"));
		mock.assert();
	}

	#[tokio::test]
	async fn test_lease_epoch_mismatch_is_not_retried() {
		let mock = mock_error(409, ErrorCode::LeaseEpochMismatchException).create();
		let client = VssClient::new(mockito::server_url(), retry_policy(3));

		let result = client.renew_lease(&renew_request()).await;

		assert!(matches!(result, Err(VssError::LeaseEpochMismatchError(m)) if m == "refused"));
		mock.assert();
	}

	#[tokio::test]
	async fn test_fenced_put_epoch_mismatch_is_not_retried() {
		let request = PutObjectRequest {
			store_id: "store".to_string(),
			transaction_items: vec![fenced_key_value()],
			lease_epoch: Some(3),
			..Default::default()
		};
		let mock = mock_error(409, ErrorCode::LeaseEpochMismatchException)
			.match_body(request.encode_to_vec())
			.create();
		let client = VssClient::new(mockito::server_url(), retry_policy(3));

		let result = client.put_object(&request).await;

		assert!(matches!(result, Err(VssError::LeaseEpochMismatchError(m)) if m == "refused"));
		mock.assert();
	}

	#[tokio::test]
	async fn test_fenced_delete_epoch_mismatch_is_not_retried() {
		let request = DeleteObjectRequest {
			store_id: "store".to_string(),
			key_value: Some(fenced_key_value()),
			lease_epoch: Some(3),
		};
		let mock = mock_error(409, ErrorCode::LeaseEpochMismatchException)
			.match_body(request.encode_to_vec())
			.create();
		let client = VssClient::new(mockito::server_url(), retry_policy(3));

		let result = client.delete_object(&request).await;

		assert!(matches!(result, Err(VssError::LeaseEpochMismatchError(m)) if m == "refused"));
		mock.assert();
	}

	async fn assert_bad_request(body: Vec<u8>, expected: &str) {
		let client = VssClient::new(mockito::server_url(), retry_policy(3));
		for path in ["/getLease", "/acquireLease"] {
			let mock = mockito::mock("POST", path)
				.with_status(400)
				.with_header("vss-protocol-version", "0")
				.with_body(&body)
				.expect(1)
				.create();

			let result = match path {
				"/getLease" => client.get_lease(&Default::default()).await.map(drop),
				_ => client.acquire_lease(&Default::default()).await.map(drop),
			};

			assert!(
				matches!(&result, Err(VssError::InvalidRequestError(m)) if m == expected),
				"{path}: {result:?}"
			);
			mock.assert();
		}
	}

	#[tokio::test]
	async fn test_unknown_lease_route_is_an_invalid_request() {
		assert_bad_request(b"Invalid request path.".to_vec(), "Invalid request path.").await;
	}

	#[tokio::test]
	async fn test_empty_bad_request_is_an_invalid_request() {
		assert_bad_request(Vec::new(), "").await;
	}

	#[tokio::test]
	async fn test_protobuf_invalid_request_is_not_retried() {
		let response = ErrorResponse {
			error_code: ErrorCode::InvalidRequestException.into(),
			message: "refused".to_string(),
		};
		assert_bad_request(response.encode_to_vec(), "refused").await;
	}

	#[tokio::test]
	async fn test_plain_text_bad_request_is_capped_before_a_split_character() {
		let prefix = "a".repeat(1023);
		let body = format!("{prefix}\u{20ac}{}", "b".repeat(4096));
		assert_bad_request(body.into_bytes(), &prefix).await;
	}

	fn respond(stream: &mut TcpStream, body: &[u8]) {
		let head = format!(
			"HTTP/1.1 200 OK\r\nvss-protocol-version: 0\r\nconnection: keep-alive\r\ncontent-length: {}\r\n\r\n",
			body.len()
		);
		stream.write_all(&[head.as_bytes(), body].concat()).unwrap();
	}

	fn read_bodiless_request(stream: &mut TcpStream) {
		let mut request = Vec::new();
		while !request.ends_with(b"\r\n\r\n") {
			let mut byte = [0];
			stream.read_exact(&mut byte).unwrap();
			request.push(byte[0]);
		}
	}

	#[tokio::test]
	async fn test_lease_rpcs_are_not_pipelined() {
		for rpc in ["getLease", "acquireLease", "renewLease", "releaseLease"] {
			let listener = TcpListener::bind("127.0.0.1:0").unwrap();
			let base_url = format!("http://{}", listener.local_addr().unwrap());
			let (first_read, first_was_read) = tokio::sync::oneshot::channel();
			let server = std::thread::spawn(move || {
				let (mut stream, _) = listener.accept().unwrap();
				let value = Some(fenced_key_value());
				let get_response = GetObjectResponse { value }.encode_to_vec();
				read_bodiless_request(&mut stream);
				first_read.send(()).unwrap();
				stream.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
				let sent_early = match stream.peek(&mut [0; 1]) {
					Ok(1) => true,
					Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
						false
					},
					other => panic!("{other:?}"),
				};
				respond(&mut stream, &get_response);
				stream.set_read_timeout(None).unwrap();
				read_bodiless_request(&mut stream);
				respond(&mut stream, &[]);
				sent_early
			});
			let client = VssClient::new(base_url, retry_policy(1));

			let get = GetObjectRequest::default();
			let lease = async {
				first_was_read.await.unwrap();
				match rpc {
					"getLease" => client.get_lease(&Default::default()).await.map(drop),
					"acquireLease" => client.acquire_lease(&Default::default()).await.map(drop),
					"renewLease" => client.renew_lease(&Default::default()).await.map(drop),
					_ => client.release_lease(&Default::default()).await.map(drop),
				}
			};
			let both = async { tokio::join!(client.get_object(&get), lease) };
			let (get_result, lease_result) =
				tokio::time::timeout(Duration::from_secs(8), both).await.expect("RPCs hung");

			get_result.unwrap();
			lease_result.unwrap();
			assert!(!server.join().unwrap(), "{rpc} was pipelined");
		}
	}

	async fn assert_renew_times_out(client: &VssClient<impl RetryPolicy<E = VssError>>) {
		let expected =
			format!("Request to {}/renewLease exceeded its 5s timeout", client.base_url());

		let started = Instant::now();
		let request = renew_request();
		let result = tokio::time::timeout(Duration::from_secs(8), client.renew_lease(&request))
			.await
			.expect("renewal deadline did not fire");
		let elapsed = started.elapsed();

		assert!(matches!(&result, Err(VssError::InternalError(m)) if *m == expected), "{result:?}");
		assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
	}

	#[tokio::test]
	async fn test_renew_lease_times_out_on_silent_server() {
		// Never accepted: the kernel completes the handshake and no reply ever comes.
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let base_url = format!("http://{}", listener.local_addr().unwrap());

		assert_renew_times_out(&VssClient::new(base_url, retry_policy(1))).await;
	}

	#[tokio::test]
	async fn test_renew_lease_retries_a_timed_out_attempt() {
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let base_url = format!("http://{}", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			let (_silent, _) = listener.accept().unwrap();
			let (mut answered, _) = listener.accept().unwrap();
			let _ = answered.read(&mut [0; 4096]).unwrap();
			answered
				.write_all(
					b"HTTP/1.1 200 OK\r\nvss-protocol-version: 0\r\ncontent-length: 0\r\n\r\n",
				)
				.unwrap();
		});
		let client = VssClient::new(base_url, retry_policy(2));
		let request = renew_request();

		let started = Instant::now();
		let result = tokio::time::timeout(Duration::from_secs(8), client.renew_lease(&request))
			.await
			.expect("renewal deadline did not fire");

		assert_eq!(result.unwrap(), RenewLeaseResponse {});
		assert!(started.elapsed() >= Duration::from_secs(5));
	}

	struct StalledHeaderProvider;

	#[async_trait]
	impl VssHeaderProvider for StalledHeaderProvider {
		async fn get_headers(
			&self, _request: &[u8],
		) -> Result<HashMap<String, String>, VssHeaderProviderError> {
			std::future::pending().await
		}
	}

	#[tokio::test]
	async fn test_renew_lease_times_out_on_stalled_header_provider() {
		let client = VssClient::new_with_headers(
			"http://unused.invalid".to_string(),
			retry_policy(1),
			Arc::new(StalledHeaderProvider),
		);

		assert_renew_times_out(&client).await;
	}
}
