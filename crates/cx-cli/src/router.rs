use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use bytes::Bytes;
use cx_crypto::EphemeralCa;
use cx_protocol::{
    ConnectMeta, RequestMeta, ResponseMeta, RouteDecision, RoutingPolicy, read_frame,
};
use cx_tunnel::QuicTunnelClient;
use http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto as hyper_auto;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::sni::{PeekedProtocol, PrefixedStream, inspect_first_bytes};

/// Rewrite presented local virtual keys into the active session's ephemeral virtual keys
/// across Authorization (Bearer / token / Basic / raw) and custom header slots (e.g. X-API-Key).
pub fn translate_virtual_key_headers(
    headers: &mut [(String, Vec<u8>)],
    vk_map: &BTreeMap<String, String>,
) {
    if vk_map.is_empty() {
        return;
    }
    for (name, val) in headers {
        let Ok(val_str) = std::str::from_utf8(val) else {
            continue;
        };
        let trimmed = val_str.trim();
        const AWS_SIGV4_SCHEME: &str = "AWS4-HMAC-SHA256 ";
        if name.eq_ignore_ascii_case("authorization")
            && trimmed.len() >= AWS_SIGV4_SCHEME.len()
            && trimmed.is_char_boundary(AWS_SIGV4_SCHEME.len())
            && trimmed[..AWS_SIGV4_SCHEME.len()].eq_ignore_ascii_case(AWS_SIGV4_SCHEME)
        {
            const CRED_TOKEN: &str = "Credential=";
            if let Some(pos) = trimmed.find(CRED_TOKEN) {
                let vk_start = pos + CRED_TOKEN.len();
                let after = &trimmed[vk_start..];
                if let Some(slash) = after.find('/')
                    && let Some(new_vk) = vk_map.get(&after[..slash])
                {
                    *val = format!("{}{}{}", &trimmed[..vk_start], new_vk, &after[slash..])
                        .into_bytes();
                }
            }
            continue;
        }
        if name.eq_ignore_ascii_case("authorization")
            && let Some(b64) = trimmed
                .strip_prefix("Basic ")
                .or_else(|| trimmed.strip_prefix("basic "))
        {
            let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
                continue;
            };
            let Ok(pair) = String::from_utf8(decoded) else {
                continue;
            };
            let Some((user, pass)) = pair.split_once(':') else {
                continue;
            };
            if let Some(new_vk) = vk_map.get(pass) {
                let encoded = base64::engine::general_purpose::STANDARD
                    .encode(format!("{user}:{new_vk}").as_bytes());
                *val = format!("Basic {encoded}").into_bytes();
            } else if pass.is_empty()
                && let Some(new_vk) = vk_map.get(user)
            {
                let encoded = base64::engine::general_purpose::STANDARD
                    .encode(format!("{new_vk}:").as_bytes());
                *val = format!("Basic {encoded}").into_bytes();
            }
            continue;
        }

        if let Some(new_vk) = vk_map.get(trimmed) {
            *val = new_vk.as_bytes().to_vec();
        } else if let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace)
            && let Some(new_vk) = vk_map.get(rest.trim())
        {
            *val = format!("{scheme} {new_vk}").into_bytes();
        }
    }
}

/// Rewrite a presented local virtual key inside URL path segments or query parameters into the
/// active session's ephemeral virtual key. Supports path-prefix tokens (`/bot<vk>/sendMessage`,
/// `/file/bot<vk>/...`), AWS SigV4 presigned URLs (`X-Amz-Credential=<vk>%2F<date>%2F...`),
/// and plain query-parameter tokens (`?t=<vk>`).
pub fn translate_virtual_key_query(
    path_and_query: &str,
    vk_map: &BTreeMap<String, String>,
) -> String {
    if vk_map.is_empty() {
        return path_and_query.to_string();
    }
    let (before_frag, fragment) = match path_and_query.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (path_and_query, None),
    };
    let (path, query) = match before_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (before_frag, None),
    };

    let mut changed = false;

    // 1. Rewrite virtual keys embedded in URL path segments (e.g. `/bot<vk>/getMe`).
    let mut path_segments: Vec<String> = Vec::new();
    for seg in path.split('/') {
        if let Some(new_vk) = vk_map.get(seg) {
            path_segments.push(new_vk.clone());
            changed = true;
            continue;
        }
        // Match `<alpha-prefix><vk>` (e.g. `bot100000000:cx_tg_...`), including percent-encoded `:`.
        let mut replaced_seg = None;
        let alpha_end = seg
            .bytes()
            .take_while(|b| b.is_ascii_alphabetic())
            .count();
        if alpha_end > 0 && alpha_end < seg.len() {
            let prefix = &seg[..alpha_end];
            let candidate_raw = &seg[alpha_end..];
            if let Some(new_vk) = vk_map.get(candidate_raw) {
                replaced_seg = Some(format!("{prefix}{new_vk}"));
            } else if candidate_raw.contains('%') {
                let unescaped = candidate_raw.replace("%3A", ":").replace("%3a", ":");
                if let Some(new_vk) = vk_map.get(&unescaped) {
                    replaced_seg = Some(format!("{prefix}{new_vk}"));
                }
            }
        }
        if let Some(rep) = replaced_seg {
            path_segments.push(rep);
            changed = true;
        } else {
            path_segments.push(seg.to_string());
        }
    }
    let new_path = if changed {
        path_segments.join("/")
    } else {
        path.to_string()
    };

    // 2. Rewrite virtual keys inside URL query parameters.
    let mut query_changed = false;
    let new_query = query.map(|q| {
        let mut out_segments = Vec::new();
        for segment in q.split('&') {
            if let Some((raw_key, raw_val)) = segment.split_once('=') {
                if raw_key == "X-Amz-Credential" {
                    let end = ["%2F", "%2f", "/"]
                        .iter()
                        .filter_map(|t| raw_val.find(t))
                        .min();
                    if let Some(end) = end {
                        let presented = &raw_val[..end];
                        if let Some(new_vk) = vk_map.get(presented) {
                            out_segments.push(format!("{raw_key}={new_vk}{}", &raw_val[end..]));
                            query_changed = true;
                            continue;
                        }
                    }
                } else if let Some(new_vk) = vk_map.get(raw_val) {
                    out_segments.push(format!("{raw_key}={new_vk}"));
                    query_changed = true;
                    continue;
                }
            }
            out_segments.push(segment.to_string());
        }
        out_segments.join("&")
    });

    if !changed && !query_changed {
        return path_and_query.to_string();
    }
    let mut rebuilt = new_path;
    if let Some(q) = new_query {
        rebuilt.push('?');
        rebuilt.push_str(&q);
    }
    if let Some(frag) = fragment {
        rebuilt.push('#');
        rebuilt.push_str(frag);
    }
    rebuilt
}

/// Unified 3-Tier Router shared by both Rootless NetNS (`smoltcp`) and `--mode proxy` fallback.
#[derive(Clone)]
pub struct TrafficRouter {
    pub policy: RoutingPolicy,
    pub profile: String,
    pub ca: Arc<EphemeralCa>,
    pub tunnel: QuicTunnelClient,
    /// Optional host -> "ip:port" direct dial override for Tier 3 integration tests.
    pub direct_overrides: Arc<BTreeMap<String, String>>,
}

impl TrafficRouter {
    /// Entry point for transparent TCP streams coming out of `smoltcp` (Approach 2).
    pub async fn handle_transparent_tcp<S>(
        self: Arc<Self>,
        mut stream: S,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        dns_domain: Option<String>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Non-destructively peek first packet with short timeout (so server-speaks-first protocols don't stall)
        let mut peek_buf = vec![0u8; 4096];
        let peeked_len = match tokio::time::timeout(
            Duration::from_millis(200),
            stream.read(&mut peek_buf),
        )
        .await
        {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return,
            Err(_) => 0,
        };
        peek_buf.truncate(peeked_len);

        let proto = inspect_first_bytes(&peek_buf);
        let (tls_sni, http_host, is_tls) = match &proto {
            PeekedProtocol::Tls { sni } => (sni.clone(), None, true),
            PeekedProtocol::PlainHttp { host } => (None, host.clone(), false),
            PeekedProtocol::Unknown => (None, None, false),
        };

        // Security cross-check: reject SNI spoofing / domain fronting if Fake-IP domain != TLS SNI!
        if let (Some(d), Some(s)) = (&dns_domain, &tls_sni) {
            if !d.eq_ignore_ascii_case(s) {
                warn!(
                    dns_domain = %d,
                    sni_domain = %s,
                    dst_ip = %dst_ip,
                    "blocked connection: TLS SNI does not match Fake-IP DNS domain"
                );
                return;
            }
        }

        let target_host = dns_domain
            .or(tls_sni)
            .or(http_host)
            .unwrap_or_else(|| dst_ip.to_string());

        let prefixed = PrefixedStream::new(Bytes::from(peek_buf), stream);
        self.dispatch_stream(prefixed, target_host, dst_port, is_tls)
            .await;
    }

    /// Shared 3-tier dispatcher used by both transparent NetNS and CONNECT fallback.
    pub async fn dispatch_stream<S>(
        self: Arc<Self>,
        mut stream: S,
        target_host: String,
        target_port: u16,
        is_tls: bool,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let decision = self.policy.resolve(&target_host, target_port);
        debug!(
            host = %target_host,
            port = target_port,
            decision = ?decision,
            is_tls,
            "routing connection"
        );

        match decision {
            RouteDecision::Deny => {
                warn!(host = %target_host, port = target_port, "connection denied by routing policy");
            }
            RouteDecision::Inject | RouteDecision::ServerHttpPassthrough => {
                if is_tls {
                    if let Err(e) = self
                        .serve_mitm_tls(stream, target_host.clone(), target_port)
                        .await
                    {
                        debug!(host = %target_host, error = %e, "MITM TLS session ended");
                    }
                } else if let Err(e) = self
                    .serve_plain_http(stream, target_host.clone(), target_port)
                    .await
                {
                    debug!(host = %target_host, error = %e, "plain HTTP session ended");
                }
            }
            RouteDecision::ServerTunnel => {
                // Tier 2a: NO TLS termination; forward raw ciphertext via QUIC Stream 0x02
                let meta = ConnectMeta {
                    host: target_host.clone(),
                    port: target_port,
                    profile_hint: Some(self.profile.clone()),
                };
                match self.tunnel.open_l4_stream(&meta).await {
                    Ok((mut q_send, mut q_recv)) => {
                        debug!(host = %target_host, "L4 server_tunnel stream opened; relaying bytes");
                        let (mut c_r, mut c_w) = tokio::io::split(stream);
                        let c2s = tokio::io::copy(&mut c_r, &mut q_send);
                        let s2c = tokio::io::copy(&mut q_recv, &mut c_w);
                        let (r1, r2) = tokio::join!(c2s, s2c);
                        debug!(host = %target_host, c2s = ?r1, s2c = ?r2, "L4 server_tunnel relay ended");
                        let _ = q_send.finish();
                    }
                    Err(e) => {
                        warn!(host = %target_host, error = %e, "L4 server_tunnel failed");
                    }
                }
            }
            RouteDecision::ClientPassthrough => {
                // Tier 3: NO TLS termination, NO cx-server; direct Host NetNS TCP dial!
                let dial_target = self
                    .direct_overrides
                    .get(&target_host.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_else(|| format!("{target_host}:{target_port}"));

                match TcpStream::connect(&dial_target).await {
                    Ok(mut upstream) => {
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                    }
                    Err(e) => {
                        debug!(target = %dial_target, error = %e, "Tier 3 client_passthrough dial failed");
                    }
                }
            }
        }
    }

    async fn serve_mitm_tls<S>(
        self: Arc<Self>,
        stream: S,
        target_host: String,
        target_port: u16,
    ) -> anyhow::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let tls_cfg = self.ca.server_config_for_host(&target_host)?;
        let acceptor = TlsAcceptor::from(tls_cfg);
        let tls_stream = acceptor.accept(stream).await?;

        let router = Arc::clone(&self);
        let host = target_host.clone();
        let svc = service_fn(move |req: Request<Incoming>| {
            let router = Arc::clone(&router);
            let host = host.clone();
            async move {
                Ok::<_, std::convert::Infallible>(
                    router
                        .forward_http_via_quic(req, "https", &host, target_port)
                        .await,
                )
            }
        });

        let io = TokioIo::new(tls_stream);
        hyper_auto::Builder::new(TokioExecutor::new())
            .serve_connection(io, svc)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(())
    }

    async fn serve_plain_http<S>(
        self: Arc<Self>,
        stream: S,
        target_host: String,
        target_port: u16,
    ) -> anyhow::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let router = Arc::clone(&self);
        let host = target_host.clone();
        let svc = service_fn(move |req: Request<Incoming>| {
            let router = Arc::clone(&router);
            let host = host.clone();
            async move {
                Ok::<_, std::convert::Infallible>(
                    router
                        .forward_http_via_quic(req, "http", &host, target_port)
                        .await,
                )
            }
        });

        let io = TokioIo::new(stream);
        hyper::server::conn::http1::Builder::new()
            .serve_connection(io, svc)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(())
    }

    pub async fn forward_http_via_quic(
        &self,
        req: Request<Incoming>,
        scheme: &str,
        host: &str,
        port: u16,
    ) -> Response<Full<Bytes>> {
        let method = req.method().as_str().to_string();
        let path_and_query = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());

        let mut headers = Vec::new();
        for (k, v) in req.headers() {
            headers.push((k.as_str().to_string(), v.as_bytes().to_vec()));
        }

        let body_bytes = match req.into_body().collect().await {
            Ok(c) => c.to_bytes(),
            Err(e) => {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("failed reading client request body: {e}"),
                );
            }
        };

        let meta = RequestMeta {
            request_id: Uuid::new_v4().to_string(),
            method,
            scheme: scheme.to_string(),
            host: host.to_string(),
            port,
            path_and_query,
            headers,
            profile_hint: Some(self.profile.clone()),
        };

        forward_meta_over_tunnel(&self.tunnel, &meta, &body_bytes).await
    }
}

pub(crate) async fn forward_meta_over_tunnel(
    tunnel: &QuicTunnelClient,
    meta: &RequestMeta,
    body_bytes: &[u8],
) -> Response<Full<Bytes>> {
    let (mut q_send, q_recv) = match tunnel.open_l7_stream(meta).await {
        Ok(pair) => pair,
        Err(e) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("failed opening QUIC L7 stream: {e}"),
            );
        }
    };

    if let Err(e) = q_send.write_all(body_bytes).await {
        return error_response(
            StatusCode::BAD_GATEWAY,
            &format!("failed writing body to QUIC stream: {e}"),
        );
    }
    let _ = q_send.finish();

    read_l7_response(q_recv).await
}

pub(crate) async fn read_l7_response(mut q_recv: quinn::RecvStream) -> Response<Full<Bytes>> {
    let resp_meta: ResponseMeta = match read_frame(&mut q_recv).await {
        Ok(m) => m,
        Err(e) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("failed reading ResponseMeta from cx-server: {e}"),
            );
        }
    };

    let resp_body = match q_recv.read_to_end(64 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("failed reading response body from cx-server: {e}"),
            );
        }
    };

    let status = StatusCode::from_u16(resp_meta.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut builder = Response::builder().status(status);
    for (k, v) in resp_meta.headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_bytes(&v),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    builder
        .body(Full::new(Bytes::from(resp_body)))
        .unwrap_or_else(|_| error_response(StatusCode::BAD_GATEWAY, "response build error"))
}

pub(crate) fn error_response(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(format!("cx gateway error: {msg}\n"))))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_bearer_token_basic_and_raw_virtual_keys() {
        let map = BTreeMap::from([
            ("gh_init".to_string(), "gh_rotated".to_string()),
            ("fj_init".to_string(), "fj_rotated".to_string()),
            ("oa_init".to_string(), "oa_rotated".to_string()),
        ]);

        let basic_pw = base64::engine::general_purpose::STANDARD.encode("x-access-token:fj_init");
        let basic_user = base64::engine::general_purpose::STANDARD.encode("fj_init:");
        let mut headers = vec![
            ("authorization".into(), b"Bearer gh_init".to_vec()),
            ("x-alt-token".into(), b"token gh_init".to_vec()),
            ("x-api-key".into(), b"oa_init".to_vec()),
            ("x-unchanged".into(), b"keep-me".to_vec()),
        ];
        translate_virtual_key_headers(&mut headers, &map);
        assert_eq!(headers[0].1, b"Bearer gh_rotated");
        assert_eq!(headers[1].1, b"token gh_rotated");
        assert_eq!(headers[2].1, b"oa_rotated");
        assert_eq!(headers[3].1, b"keep-me");

        let mut basic_headers = vec![
            ("Authorization".into(), format!("Basic {basic_pw}").into_bytes()),
        ];
        translate_virtual_key_headers(&mut basic_headers, &map);
        let expected_pw =
            format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("x-access-token:fj_rotated"));
        assert_eq!(basic_headers[0].1, expected_pw.as_bytes());

        let mut basic_user_headers = vec![
            ("Authorization".into(), format!("Basic {basic_user}").into_bytes()),
        ];
        translate_virtual_key_headers(&mut basic_user_headers, &map);
        let expected_user =
            format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("fj_rotated:"));
        assert_eq!(basic_user_headers[0].1, expected_user.as_bytes());
    }

    #[test]
    fn translates_aws_sigv4_authorization_credential() {
        let map = BTreeMap::from([("AKIAINIT".to_string(), "AKIAROT".to_string())]);
        let rest = "20240101/us-east-1/s3/aws4_request";

        for (scheme, sep) in [
            ("AWS4-HMAC-SHA256", ", "),
            ("AWS4-HMAC-SHA256", ","),
            ("aws4-hmac-sha256", ", "),
        ] {
            let orig = format!(
                "{scheme} Credential=AKIAINIT/{rest}{sep}SignedHeaders=host;x-amz-date{sep}Signature=abc123"
            );
            let want = format!(
                "{scheme} Credential=AKIAROT/{rest}{sep}SignedHeaders=host;x-amz-date{sep}Signature=abc123"
            );
            let mut headers = vec![("Authorization".to_string(), orig.into_bytes())];
            translate_virtual_key_headers(&mut headers, &map);
            assert_eq!(String::from_utf8(headers[0].1.clone()).unwrap(), want);
        }

        // Unknown key left untouched
        let unknown = format!("AWS4-HMAC-SHA256 Credential=OTHER/{rest}, Signature=x");
        let mut headers = vec![("authorization".to_string(), unknown.clone().into_bytes())];
        translate_virtual_key_headers(&mut headers, &map);
        assert_eq!(headers[0].1, unknown.as_bytes());
    }

    #[test]
    fn translates_aws_sigv4_presigned_query_credential() {
        let map = BTreeMap::from([("AKIAINIT".to_string(), "AKIAROT".to_string())]);
        for sep in ["%2F", "%2f", "/"] {
            let orig = format!(
                "/bucket/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAINIT{sep}20240101{sep}us-east-1{sep}s3{sep}aws4_request&X-Amz-Signature=abc"
            );
            let want = format!(
                "/bucket/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAROT{sep}20240101{sep}us-east-1{sep}s3{sep}aws4_request&X-Amz-Signature=abc"
            );
            assert_eq!(translate_virtual_key_query(&orig, &map), want);
        }
        let plain = "/bucket/key?list-type=2";
        assert_eq!(translate_virtual_key_query(plain, &map), plain);
        let unknown = "/b?X-Amz-Credential=OTHER%2F2024";
        assert_eq!(translate_virtual_key_query(unknown, &map), unknown);
        assert_eq!(
            translate_virtual_key_query("/b?X-Amz-Credential=AKIAINIT%2F1", &BTreeMap::new()),
            "/b?X-Amz-Credential=AKIAINIT%2F1"
        );
    }

    #[test]
    fn translates_plain_query_param_virtual_key() {
        let map = BTreeMap::from([("cx_vk_old".to_string(), "cx_vk_new".to_string())]);
        assert_eq!(
            translate_virtual_key_query(
                "/AccountManagement/FlexWebService/SendRequest?v=3&t=cx_vk_old&q=12345",
                &map
            ),
            "/AccountManagement/FlexWebService/SendRequest?v=3&t=cx_vk_new&q=12345"
        );
        assert_eq!(
            translate_virtual_key_query("/api?token=other", &map),
            "/api?token=other"
        );
    }

    #[test]
    fn translates_path_prefix_virtual_key() {
        let map = BTreeMap::from([(
            "100000000:cx_tg_oldkey".to_string(),
            "100000000:cx_tg_newkey".to_string(),
        )]);
        assert_eq!(
            translate_virtual_key_query("/bot100000000:cx_tg_oldkey/sendMessage?chat_id=1", &map),
            "/bot100000000:cx_tg_newkey/sendMessage?chat_id=1"
        );
        assert_eq!(
            translate_virtual_key_query(
                "/file/bot100000000%3Acx_tg_oldkey/photos/file_0.jpg",
                &map
            ),
            "/file/bot100000000:cx_tg_newkey/photos/file_0.jpg"
        );
        assert_eq!(
            translate_virtual_key_query("/bot999:other/getMe", &map),
            "/bot999:other/getMe"
        );
    }
}
