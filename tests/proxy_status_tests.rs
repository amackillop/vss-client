use prost::Message;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use vss_client_ng::client::VssClient;
use vss_client_ng::error::VssError;
use vss_client_ng::types::{GetObjectRequest, GetObjectResponse, KeyValue};
use vss_client_ng::util::retry::{ExponentialBackoffRetryPolicy, RetryPolicy};

fn ldk_style_retry_policy(max_attempts: u32) -> impl RetryPolicy<E = VssError> {
	ExponentialBackoffRetryPolicy::new(Duration::from_millis(1))
		.with_max_attempts(max_attempts)
		.skip_retry_on_error(|e: &VssError| {
			matches!(
				e,
				VssError::NoSuchKeyError(..)
					| VssError::InvalidRequestError(..)
					| VssError::ConflictError(..)
					| VssError::VSSVersionMismatchError { .. }
			)
		})
}

fn spawn_scripted_server(responses: Vec<Vec<u8>>) -> (String, Arc<AtomicUsize>) {
	let listener = TcpListener::bind("127.0.0.1:0").unwrap();
	let base_url = format!("http://{}", listener.local_addr().unwrap());
	let hits = Arc::new(AtomicUsize::new(0));
	let hits_clone = Arc::clone(&hits);

	std::thread::spawn(move || {
		for raw in responses {
			let Ok((mut stream, _)) = listener.accept() else { break };
			hits_clone.fetch_add(1, Ordering::SeqCst);
			let _ = stream.read(&mut [0; 4096]);
			let _ = stream.write_all(&raw);
			let _ = stream.flush();
		}
	});

	(base_url, hits)
}

fn http_response(status: u16, extra_headers: &str, body: &[u8]) -> Vec<u8> {
	let mut out = format!(
		"HTTP/1.1 {status} Status\r\nconnection: close\r\ncontent-length: {}\r\n{extra_headers}\r\n",
		body.len()
	)
	.into_bytes();
	out.extend_from_slice(body);
	out
}

fn ok_get_object_response(key: &str) -> Vec<u8> {
	let body = GetObjectResponse {
		value: Some(KeyValue {
			key: key.to_string(),
			version: 1,
			value: b"ok".to_vec(),
			key_seq: None,
		}),
	}
	.encode_to_vec();
	http_response(200, "vss-protocol-version: 0\r\n", &body)
}

#[tokio::test]
async fn headerless_proxy_429_and_5xx_retry_and_succeed() {
	for status in [429_u16, 500, 502, 503, 504] {
		let (base_url, hits) = spawn_scripted_server(vec![
			http_response(status, "content-type: text/html\r\n", b"<html>proxy error</html>"),
			ok_get_object_response("k1"),
		]);
		let client = VssClient::new(base_url, ldk_style_retry_policy(3));
		let req = GetObjectRequest { store_id: "s".to_string(), key: "k1".to_string() };

		let resp = client.get_object(&req).await.unwrap_or_else(|e| {
			panic!("status {status} without vss-protocol-version should retry and succeed: {e}")
		});
		assert_eq!(resp.value.unwrap().value, b"ok");
		assert_eq!(hits.load(Ordering::SeqCst), 2, "status {status}");
	}
}

#[tokio::test]
async fn headerless_proxy_429_and_503_report_internal_server_error_when_retries_exhausted() {
	for status in [429_u16, 503] {
		let (base_url, hits) = spawn_scripted_server(vec![
			http_response(status, "", b""),
			http_response(status, "", b""),
		]);
		let client = VssClient::new(base_url, ldk_style_retry_policy(2));
		let req = GetObjectRequest { store_id: "s".to_string(), key: "k1".to_string() };

		let err = client.get_object(&req).await.unwrap_err();
		assert!(
			matches!(&err, VssError::InternalServerError(msg) if msg.contains(&status.to_string())),
			"status {status}: got {err:?}"
		);
		assert_eq!(hits.load(Ordering::SeqCst), 2, "status {status}");
	}
}

#[tokio::test]
async fn headerless_200_4xx_and_501_still_fail_as_version_mismatch_without_retry() {
	for status in [200_u16, 400, 401, 404, 501] {
		let (base_url, hits) = spawn_scripted_server(vec![
			http_response(status, "", b"not a vss server"),
			ok_get_object_response("k1"),
		]);
		let client = VssClient::new(base_url, ldk_style_retry_policy(3));
		let req = GetObjectRequest { store_id: "s".to_string(), key: "k1".to_string() };

		let err = client.get_object(&req).await.unwrap_err();
		assert!(
			matches!(
				&err,
				VssError::VSSVersionMismatchError {
					version_served: None,
					version_expected,
				} if version_expected == "0"
			),
			"status {status}: got {err:?}"
		);
		assert_eq!(hits.load(Ordering::SeqCst), 1, "status {status} should not retry");
	}
}

#[tokio::test]
async fn transient_status_with_wrong_protocol_version_fails_as_version_mismatch_without_retry() {
	for status in [429_u16, 503] {
		let (base_url, hits) = spawn_scripted_server(vec![
			http_response(status, "vss-protocol-version: 1\r\n", b""),
			ok_get_object_response("k1"),
		]);
		let client = VssClient::new(base_url, ldk_style_retry_policy(3));
		let req = GetObjectRequest { store_id: "s".to_string(), key: "k1".to_string() };

		let err = client.get_object(&req).await.unwrap_err();
		assert!(
			matches!(
				&err,
				VssError::VSSVersionMismatchError {
					version_served: Some(served),
					version_expected,
				} if served == "1" && version_expected == "0"
			),
			"status {status}: got {err:?}"
		);
		assert_eq!(
			hits.load(Ordering::SeqCst),
			1,
			"status {status} with wrong version should not retry"
		);
	}
}
