#[cfg(test)]
mod http_limit_tests {
	use async_trait::async_trait;
	use mockito::{self, Matcher};
	use prost::Message;
	use std::collections::HashMap;
	use std::sync::atomic::{AtomicUsize, Ordering};
	use std::sync::Arc;
	use std::time::Duration;
	use vss_client_ng::client::VssClient;
	use vss_client_ng::error::VssError;
	use vss_client_ng::headers::{VssHeaderProvider, VssHeaderProviderError};
	use vss_client_ng::types::{GetObjectRequest, GetObjectResponse, KeyValue};
	use vss_client_ng::util::retry::{ExponentialBackoffRetryPolicy, RetryPolicy};

	fn retry_policy() -> impl RetryPolicy<E = VssError> {
		ExponentialBackoffRetryPolicy::new(Duration::from_millis(1)).with_max_attempts(3)
	}

	fn client() -> VssClient<impl RetryPolicy<E = VssError>> {
		VssClient::new(mockito::server_url(), retry_policy())
	}

	fn mock_response(status: usize, body: Vec<u8>) -> mockito::Mock {
		mockito::mock("POST", Matcher::Any)
			.with_status(status)
			.with_header("vss-protocol-version", "0")
			.with_body(body)
	}

	fn object_of_len(len: usize) -> GetObjectResponse {
		let value = KeyValue { key: "k1".to_string(), value: vec![1; len], ..Default::default() };
		GetObjectResponse { value: Some(value) }
	}

	fn assert_too_large<T: std::fmt::Debug>(
		result: Result<T, VssError>, expected_status: i32, expected_limit: usize,
	) {
		assert!(
			matches!(
				result,
				Err(VssError::ResponseBodyTooLarge { status, limit })
					if status == expected_status && limit == expected_limit
			),
			"{result:?}"
		);
	}

	#[tokio::test]
	async fn test_large_error_body_is_capped_at_64_kib_and_not_retried() {
		let mock = mock_response(500, vec![0; 128 * 1024]).expect(1).create();

		let result = client().get_object(&GetObjectRequest::default()).await;

		assert_too_large(result, 500, 64 * 1024);
		mock.assert();
	}

	#[tokio::test]
	async fn test_large_success_body_is_accepted() {
		let response = object_of_len(128 * 1024);
		let mock = mock_response(200, response.encode_to_vec()).expect(1).create();

		let result = client().get_object(&GetObjectRequest::default()).await;

		assert_eq!(result.unwrap(), response);
		mock.assert();
	}

	#[tokio::test]
	async fn test_success_body_over_the_default_limit_is_rejected() {
		let mock = mock_response(200, vec![0; 16 * 1024 * 1024 + 1]).expect(1).create();

		let result = client().get_object(&GetObjectRequest::default()).await;

		assert_too_large(result, 200, 16 * 1024 * 1024);
		mock.assert();
	}

	#[tokio::test]
	async fn test_success_body_over_a_custom_limit_is_rejected() {
		let mock = mock_response(200, object_of_len(2048).encode_to_vec()).expect(1).create();
		let client = client().with_max_response_body_size(1024);

		let result = client.get_object(&GetObjectRequest::default()).await;

		assert_too_large(result, 200, 1024);
		mock.assert();
	}

	#[tokio::test]
	async fn test_custom_limit_below_64_kib_keeps_the_error_status() {
		let mock = mock_response(500, vec![0; 2048]).expect(1).create();
		let client = client().with_max_response_body_size(1024);

		let result = client.get_object(&GetObjectRequest::default()).await;

		assert_too_large(result, 500, 1024);
		mock.assert();
	}

	/// Sends `token-N`, where N counts the earlier calls.
	#[derive(Default)]
	struct RotatingToken {
		calls: AtomicUsize,
		invalidations: AtomicUsize,
	}

	#[async_trait]
	impl VssHeaderProvider for RotatingToken {
		async fn get_headers(
			&self, _request: &[u8],
		) -> Result<HashMap<String, String>, VssHeaderProviderError> {
			let token = format!("token-{}", self.calls.fetch_add(1, Ordering::SeqCst));
			Ok(HashMap::from([("authorization".to_string(), token)]))
		}

		fn invalidate_cache(&self) {
			self.invalidations.fetch_add(1, Ordering::SeqCst);
		}
	}

	fn mock_token(token: &str, status: usize, body: Vec<u8>) -> mockito::Mock {
		mock_response(status, body).match_header("authorization", token).expect(1).create()
	}

	fn auth_refusal(message: &str) -> Vec<u8> {
		let code = vss_client_ng::types::ErrorCode::AuthException.into();
		vss_client_ng::types::ErrorResponse { error_code: code, message: message.to_string() }
			.encode_to_vec()
	}

	#[tokio::test]
	async fn test_auth_error_resigns_once_and_succeeds() {
		let response = object_of_len(1);
		let stale = mock_token("token-0", 401, auth_refusal("first"));
		let fresh = mock_token("token-1", 200, response.encode_to_vec());
		let provider = Arc::new(RotatingToken::default());
		let client = VssClient::new_with_headers(
			mockito::server_url(),
			retry_policy(),
			Arc::clone(&provider) as Arc<dyn VssHeaderProvider>,
		);

		let result = client.get_object(&GetObjectRequest::default()).await;

		assert_eq!(result.unwrap(), response);
		assert_eq!(provider.invalidations.load(Ordering::SeqCst), 1);
		stale.assert();
		fresh.assert();
	}

	#[tokio::test]
	async fn test_second_auth_error_is_returned_without_retries() {
		let first = mock_token("token-0", 401, auth_refusal("first"));
		let second = mock_token("token-1", 401, auth_refusal("second"));
		let provider = Arc::new(RotatingToken::default());
		let client = VssClient::new_with_headers(
			mockito::server_url(),
			retry_policy(),
			Arc::clone(&provider) as Arc<dyn VssHeaderProvider>,
		);

		let result = client.get_object(&GetObjectRequest::default()).await;

		assert!(matches!(&result, Err(VssError::AuthError(m)) if m == "second"), "{result:?}");
		assert_eq!(provider.invalidations.load(Ordering::SeqCst), 1);
		first.assert();
		second.assert();
	}

	#[tokio::test]
	async fn test_one_resign_per_rpc_across_retries() {
		let code = vss_client_ng::types::ErrorCode::InternalServerException.into();
		let server_error =
			vss_client_ng::types::ErrorResponse { error_code: code, message: "down".to_string() };
		let first = mock_token("token-0", 401, auth_refusal("first"));
		let resigned = mock_token("token-1", 500, server_error.encode_to_vec());
		let retried = mock_token("token-2", 401, auth_refusal("third"));
		let provider = Arc::new(RotatingToken::default());
		let client = VssClient::new_with_headers(
			mockito::server_url(),
			retry_policy(),
			Arc::clone(&provider) as Arc<dyn VssHeaderProvider>,
		);

		let result = client.get_object(&GetObjectRequest::default()).await;

		assert!(matches!(&result, Err(VssError::AuthError(m)) if m == "third"), "{result:?}");
		assert_eq!(provider.calls.load(Ordering::SeqCst), 3);
		assert_eq!(provider.invalidations.load(Ordering::SeqCst), 1);
		first.assert();
		resigned.assert();
		retried.assert();
	}
}
