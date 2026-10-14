//! HTTP envelopes and captured-view error translation.
use super::super::{persistence::ApiError, views::ViewError};
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
pub(super) fn fail(error: ApiError, id: &str) -> Response {
    let status =
        StatusCode::from_u16(error.http_status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status,axum::Json(json!({"error":{"code":error.code,"message":error.message,"details":error.details,"request_id":id}}))).into_response()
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
