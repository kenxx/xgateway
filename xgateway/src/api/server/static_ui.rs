//! Public, bounded UI assets. API paths never pass through this file service.
use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::OpenOptionsExt,
    },
    path::{Component, Path, PathBuf},
};

const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

pub(super) fn security_headers(headers: &mut HeaderMap) {
    for (name, value) in [
        ("content-security-policy", CSP),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-resource-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=()",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
}

pub(super) async fn serve(directory: PathBuf, path: String, method: Method) -> Response {
    let head = method == Method::HEAD;
    let Some(relative) = resource(&path) else {
        return plain(StatusCode::NOT_FOUND, "Not found", head);
    };
    if method != Method::GET && !head {
        let mut result = plain(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed", false);
        result
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return result;
    }
    let Some(content_type) = mime(&relative) else {
        return plain(StatusCode::NOT_FOUND, "Not found", head);
    };
    let immutable = hashed_asset(&relative);
    let loaded = tokio::task::spawn_blocking(move || load(&directory, &relative, head)).await;
    let Ok(Ok((bytes, length))) = loaded else {
        // Missing builds, denied files and storage failures do not reveal paths.
        return plain(StatusCode::NOT_FOUND, "Not found", head);
    };
    let mut response = Body::from(bytes).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(length) = HeaderValue::from_str(&length.to_string()) {
        headers.insert(header::CONTENT_LENGTH, length);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if immutable {
            "public, max-age=31536000, immutable"
        } else {
            "no-store"
        }),
    );
    response
}

fn plain(status: StatusCode, message: &'static str, head: bool) -> Response {
    let mut response = (status, if head { "" } else { message }).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_static(match message {
            "Method not allowed" => "18",
            _ => "9",
        }),
    );
    response
}

fn resource(path: &str) -> Option<PathBuf> {
    let relative = match path {
        "/" | "/index.html" => "index.html",
        "/favicon.svg" => "favicon.svg",
        "/favicon.ico" => "favicon.ico",
        _ => path
            .strip_prefix("/assets/")
            .filter(|part| !part.is_empty())
            .map(|_| &path[1..])?,
    };
    let path = Path::new(relative);
    if path
        .components()
        .any(|part| !matches!(part, Component::Normal(_)))
        || relative.contains('\\')
        || relative
            .split('/')
            .any(|part| part.is_empty() || part.starts_with('.'))
    {
        return None;
    }
    Some(path.to_owned())
}

fn mime(path: &Path) -> Option<&'static str> {
    if path == Path::new("index.html") {
        return Some("text/html; charset=utf-8");
    }
    Some(match path.extension()?.to_str()? {
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        _ => return None,
    })
}

fn hashed_asset(path: &Path) -> bool {
    path.starts_with("assets")
        && path
            .file_stem()
            .and_then(|name| name.to_str())
            .and_then(|name| name.rsplit_once('-').map(|(_, hash)| hash))
            .is_some_and(|hash| {
                hash.len() >= 8
                    && hash
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            })
}

fn load(directory: &Path, relative: &Path, head: bool) -> io::Result<(Vec<u8>, u64)> {
    if std::fs::symlink_metadata(directory)?
        .file_type()
        .is_symlink()
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    // Pin a canonical directory descriptor, then walk every child with openat
    // and O_NOFOLLOW. A rename/symlink swap cannot escape the pinned root.
    let root = std::fs::canonicalize(directory)?;
    let mut descriptor = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&root)?;
    let mut components = relative.components().peekable();
    while let Some(Component::Normal(name)) = components.next() {
        let name = CString::new(name.as_encoded_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let flags = libc::O_RDONLY
            | libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | libc::O_NONBLOCK
            | if components.peek().is_some() {
                libc::O_DIRECTORY
            } else {
                0
            };
        // Each file descriptor remains alive throughout the next openat call;
        // the last descriptor is converted exactly once to an owned File.
        let opened = unsafe { libc::openat(descriptor.as_raw_fd(), name.as_ptr(), flags) };
        if opened < 0 {
            return Err(io::Error::last_os_error());
        }
        descriptor = unsafe { File::from_raw_fd(opened) };
    }
    let metadata = descriptor.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    if head {
        return Ok((Vec::new(), metadata.len()));
    }
    let mut bytes = Vec::new();
    descriptor
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let length = bytes.len() as u64;
    Ok((bytes, length))
}
