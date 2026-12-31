use crate::types::{ErrorCode, ErrorResponse};
use prost::{DecodeError, Message};
use std::error::Error;
use std::fmt::{Display, Formatter};

const MAX_ERROR_MESSAGE_LEN: usize = 1024;

/// When there is an error while writing to VSS storage, the response contains a relevant error code.
/// A mapping from a VSS server error codes. Refer to [`ErrorResponse`] docs for more
/// information regarding each error code and corresponding use-cases.
#[derive(Debug)]
pub enum VssError {
	/// Please refer to [`ErrorCode::NoSuchKeyException`].
	NoSuchKeyError(String),

	/// Please refer to [`ErrorCode::InvalidRequestException`].
	InvalidRequestError(String),

	/// Please refer to [`ErrorCode::ConflictException`].
	ConflictError(String),

	/// Please refer to [`ErrorCode::AuthException`].
	AuthError(String),

	/// Please refer to [`ErrorCode::LeaseHeldException`].
	LeaseHeldError(String),

	/// Please refer to [`ErrorCode::LeaseEpochMismatchException`].
	LeaseEpochMismatchError(String),

	/// Please refer to [`ErrorCode::InternalServerException`]. Also returned for headerless
	/// HTTP 429, 500, 502, 503, and 504 responses.
	InternalServerError(String),

	/// A response body exceeded the client's limit and was discarded.
	ResponseBodyTooLarge {
		/// The HTTP status of the response. Any 2xx status is reported as 200.
		status: i32,
		/// The limit that was exceeded, in bytes.
		limit: usize,
	},

	/// There is an unknown error, it could be a client-side bug, unrecognized error-code, network error
	/// or something else.
	InternalError(String),

	/// The VSS server and client speak different versions of the VSS protocol
	VSSVersionMismatchError {
		/// The VSS protocol version served
		version_served: Option<String>,
		/// The VSS protocol version expected
		version_expected: String,
	},
}

impl VssError {
	/// Create new instance of `VssError`
	pub fn new(status_code: i32, payload: Vec<u8>) -> VssError {
		let decoded = ErrorResponse::decode(&payload[..]).map(|mut error_response| {
			truncate_on_char_boundary(&mut error_response.message, MAX_ERROR_MESSAGE_LEN);
			error_response
		});
		match decoded {
			// vss-server answers an unknown route with a 400 and a plain-text body.
			Ok(error_response)
				if status_code == 400 && error_response.error_code() == ErrorCode::Unknown =>
			{
				invalid_request(error_response.message, &payload)
			},
			Err(_) if status_code == 400 => invalid_request(String::new(), &payload),
			Ok(error_response) => VssError::from(error_response),
			Err(e) => {
				let message = format!(
					"Unable to decode ErrorResponse from server, HttpStatusCode: {}, DecodeErr: {}",
					status_code, e
				);
				VssError::InternalError(message)
			},
		}
	}
}

fn invalid_request(decoded_message: String, payload: &[u8]) -> VssError {
	let mut message = if decoded_message.is_empty() {
		String::from_utf8_lossy(payload).into_owned()
	} else {
		decoded_message
	};
	truncate_on_char_boundary(&mut message, MAX_ERROR_MESSAGE_LEN);
	VssError::InvalidRequestError(message)
}

fn truncate_on_char_boundary(text: &mut String, max_len: usize) {
	if text.len() > max_len {
		let end = (0..=max_len).rev().find(|&i| text.is_char_boundary(i)).unwrap_or(0);
		text.truncate(end);
	}
	// prost reuses the buffer across duplicate fields, so a short message can own a large one.
	text.shrink_to_fit();
}

impl Display for VssError {
	fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
		match self {
			VssError::NoSuchKeyError(message) => {
				write!(f, "Requested key does not exist: {}", message)
			},
			VssError::InvalidRequestError(message) => {
				write!(f, "Request sent to VSS Storage was invalid: {}", message)
			},
			VssError::ConflictError(message) => {
				write!(f, "Potential version conflict in write operation: {}", message)
			},
			VssError::AuthError(message) => {
				write!(f, "Authentication or Authorization failure: {}", message)
			},
			VssError::LeaseHeldError(message) => {
				write!(f, "Lease is held or its state changed: {}", message)
			},
			VssError::LeaseEpochMismatchError(message) => {
				write!(f, "Lease epoch, owner, or state no longer matches: {}", message)
			},
			VssError::InternalServerError(message) => {
				write!(f, "InternalServerError: {}", message)
			},
			VssError::VSSVersionMismatchError {
				version_served: Some(served),
				version_expected,
			} => {
				write!(
					f,
					"The VSS server and client speak different versions of the \
					VSS protocol, the server serves version {}, client expects \
					{}",
					served, version_expected,
				)
			},
			VssError::VSSVersionMismatchError { version_served: None, version_expected: _ } => {
				write!(f, "The server did not set the `vss-protocol-version` header")
			},
			VssError::ResponseBodyTooLarge { status, limit } => {
				write!(f, "Body of response with status {} exceeded {} bytes", status, limit)
			},
			VssError::InternalError(message) => {
				write!(f, "InternalError: {}", message)
			},
		}
	}
}

impl Error for VssError {}

impl From<ErrorResponse> for VssError {
	fn from(error_response: ErrorResponse) -> Self {
		match error_response.error_code() {
			ErrorCode::NoSuchKeyException => VssError::NoSuchKeyError(error_response.message),
			ErrorCode::InvalidRequestException => {
				VssError::InvalidRequestError(error_response.message)
			},
			ErrorCode::ConflictException => VssError::ConflictError(error_response.message),
			ErrorCode::AuthException => VssError::AuthError(error_response.message),
			ErrorCode::InternalServerException => {
				VssError::InternalServerError(error_response.message)
			},
			ErrorCode::LeaseHeldException => VssError::LeaseHeldError(error_response.message),
			ErrorCode::LeaseEpochMismatchException => {
				VssError::LeaseEpochMismatchError(error_response.message)
			},
			_ => VssError::InternalError(format!(
				"VSS responded with an unknown error code: {}, message: {}",
				error_response.error_code, error_response.message
			)),
		}
	}
}

impl From<DecodeError> for VssError {
	fn from(err: DecodeError) -> Self {
		VssError::InternalError(err.to_string())
	}
}

impl From<bitreq::Error> for VssError {
	fn from(err: bitreq::Error) -> Self {
		match err {
			bitreq::Error::ErrorBodyOverflow { status, limit } => {
				VssError::ResponseBodyTooLarge { status, limit }
			},
			err => VssError::InternalError(err.to_string()),
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::types::ErrorCode;

	fn truncated(message: String) -> String {
		let response = ErrorResponse { error_code: ErrorCode::ConflictException.into(), message };
		match VssError::new(409, response.encode_to_vec()) {
			VssError::ConflictError(message) => message,
			other => panic!("{other:?}"),
		}
	}

	#[test]
	fn unknown_code_is_an_invalid_request_only_on_400() {
		let payload = ErrorResponse { error_code: 0, message: "m".to_string() }.encode_to_vec();
		let bad_request = VssError::new(400, payload.clone());
		assert!(
			matches!(&bad_request, VssError::InvalidRequestError(m) if m == "m"),
			"{bad_request:?}"
		);
		let conflict = VssError::new(409, payload);
		assert!(matches!(conflict, VssError::InternalError(_)), "{conflict:?}");
	}

	#[test]
	fn error_message_is_capped_at_1_kib() {
		assert_eq!(truncated("a".repeat(1024)), "a".repeat(1024));
		assert_eq!(truncated("a".repeat(1025)), "a".repeat(1024));
	}

	#[test]
	fn capped_error_message_releases_its_buffer() {
		assert!(truncated("a".repeat(60 * 1024)).capacity() <= 1024);
	}

	#[test]
	fn duplicate_message_field_releases_the_longer_buffer() {
		let long = ErrorResponse {
			error_code: ErrorCode::ConflictException.into(),
			message: "a".repeat(60 * 1024),
		};
		let short = ErrorResponse { error_code: 0, message: "b".to_string() };
		let payload = [long.encode_to_vec(), short.encode_to_vec()].concat();
		match VssError::new(409, payload) {
			VssError::ConflictError(message) => {
				assert_eq!(message, "b");
				assert!(message.capacity() <= 1024);
			},
			other => panic!("{other:?}"),
		}
	}

	#[test]
	fn error_message_is_cut_before_a_split_character() {
		for wide in ["\u{e9}", "\u{20ac}", "\u{1f600}"] {
			let prefix = "a".repeat(1023);
			assert_eq!(truncated(format!("{prefix}{wide}tail")), prefix);
		}
	}
}
