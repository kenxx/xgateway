//! HTTP envelopes and captured-view error translation.
use super::super::{persistence::ApiError, views::ViewError};
use axum::{
    http::{HeaderValue, StatusCode, header::RETRY_AFTER},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
pub(super) fn fail(error: ApiError, id: &str) -> Response {
    let status =
        StatusCode::from_u16(error.http_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let retry_after = snapshot_quota_retry_after(&error);
    let mut response = (status,axum::Json(json!({"error":{"code":error.code,"message":error.message,"details":error.details,"request_id":id}}))).into_response();
    if let Some(value) =
        retry_after.and_then(|seconds| HeaderValue::from_str(&seconds.to_string()).ok())
    {
        response.headers_mut().insert(RETRY_AFTER, value);
    }
    response
}
pub(super) fn snapshot_quota_retry_after(error: &ApiError) -> Option<u64> {
    if error.http_status == 429 && error.code == "resource_limit" {
        error.details.get("retry_after_seconds")?.as_u64()
    } else {
        None
    }
}
pub(super) fn response(value: Value, status: StatusCode) -> Response {
    (status, axum::Json(value)).into_response()
}
pub(super) fn view_error(error: ViewError) -> ApiError {
    ApiError::new(error.code, error.message, error.status).with_details(error.details)
}

pub(super) fn invalid(message: &str) -> ApiError {
    ApiError::new("invalid_argument", message, 400)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quota_error_has_retry_after_and_other_limits_do_not() {
        let quota = ApiError::new("resource_limit", "principal snapshot quota exhausted", 429)
            .with_details(json!({"retry_after_seconds": 2}));
        assert_eq!(fail(quota, "req-test").headers()[RETRY_AFTER], "2");
        let budget = ApiError::new("resource_limit", "snapshot memory budget exhausted", 429);
        assert!(!fail(budget, "req-test").headers().contains_key(RETRY_AFTER));
    }
}
