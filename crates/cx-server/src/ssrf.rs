use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ipnet::IpNet;
use thiserror::Error;
use tokio::net::{TcpStream, lookup_host};

#[derive(Debug, Error)]
pub enum SsrfError {
    #[error("DNS resolution failed for {0}:{1}: {2}")]
    Dns(String, u16, std::io::Error),
    #[error("no IP addresses resolved for {0}:{1}")]
    NoAddresses(String, u16),
    #[error("SSRF protection blocked dial to private/reserved IP {0}")]
    BlockedIp(IpAddr),
    #[error("upstream TCP connect failed: {0}")]
    Connect(std::io::Error),
}

#[derive(Debug, Clone)]
pub struct SsrfPolicy {
    pub block_private_ips: bool,
    pub allow_cidrs: Vec<IpNet>,
    /// Normalized trusted DNS hostnames whose currently resolved IPs are allowed when dialing
    /// through `block_private_ips = true` (e.g. Kubernetes split-horizon internal gateway Services).
    pub allow_dns_targets: Vec<String>,
    /// Optional test/dev dial overrides: hostname -> "ip:port".
    pub upstream_overrides: BTreeMap<String, String>,
}

pub fn normalize_allow_dns_targets(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let normalized = entry.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty()
            || !normalized
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_'))
        {
            return Err(format!(
                "invalid security.allow_private_dns_targets hostname `{entry}`"
            ));
        }
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

impl SsrfPolicy {
    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        if !self.block_private_ips {
            return true;
        }
        if self.allow_cidrs.iter().any(|net| net.contains(&ip)) {
            return true;
        }
        !is_private_or_reserved(ip)
    }
}

pub fn is_private_or_reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_v4_private_or_reserved(v4),
        IpAddr::V6(v6) => is_v6_private_or_reserved(v6),
    }
}

fn is_v4_private_or_reserved(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()                      // 127.0.0.0/8
        || ip.is_private()                // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()             // 169.254.0.0/16 (AWS/GCP/Azure metadata!)
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()            // 0.0.0.0
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 Fake-IP/benchmark
        || o[0] >= 240
}

fn is_v6_private_or_reserved(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_v4_private_or_reserved(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
}

/// Resolve DNS and validate EVERY resolved IP before dialing to prevent SSRF & DNS rebinding.
pub async fn ssrf_safe_connect(
    host: &str,
    port: u16,
    policy: &SsrfPolicy,
) -> Result<TcpStream, SsrfError> {
    let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(override_addr) = policy.upstream_overrides.get(&host_lc) {
        let sock: SocketAddr = override_addr
            .parse()
            .map_err(|_| SsrfError::NoAddresses(host.into(), port))?;
        return TcpStream::connect(sock).await.map_err(SsrfError::Connect);
    }

    let addrs: Vec<SocketAddr> = lookup_host((host_lc.as_str(), port))
        .await
        .map_err(|e| SsrfError::Dns(host_lc.clone(), port, e))?
        .collect();

    if addrs.is_empty() {
        return Err(SsrfError::NoAddresses(host_lc, port));
    }

    // Strict check: refuse if any returned IP is private/reserved unless it matches
    // an explicitly trusted internal DNS target's live resolution.
    let mut blocked_addrs: Vec<IpAddr> = addrs
        .iter()
        .map(SocketAddr::ip)
        .filter(|ip| !policy.is_ip_allowed(*ip))
        .collect();

    if !blocked_addrs.is_empty() && !policy.allow_dns_targets.is_empty() {
        let mut dynamically_allowed: Vec<IpAddr> = Vec::new();
        for target in &policy.allow_dns_targets {
            if let Ok(resolved) = lookup_host((target.as_str(), port)).await {
                for sock in resolved {
                    if !dynamically_allowed.contains(&sock.ip()) {
                        dynamically_allowed.push(sock.ip());
                    }
                }
            }
        }
        blocked_addrs.retain(|ip| !dynamically_allowed.contains(ip));
    }

    if let Some(&blocked_ip) = blocked_addrs.first() {
        return Err(SsrfError::BlockedIp(blocked_ip));
    }

    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(SsrfError::Connect(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "connect failed")
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_metadata_loopback_and_rfc1918() {
        let p = SsrfPolicy {
            block_private_ips: true,
            allow_cidrs: vec![],
            allow_dns_targets: vec![],
            upstream_overrides: BTreeMap::new(),
        };
        assert!(!p.is_ip_allowed("127.0.0.1".parse().unwrap()));
        assert!(!p.is_ip_allowed("169.254.169.254".parse().unwrap()));
        assert!(!p.is_ip_allowed("10.0.0.1".parse().unwrap()));
        assert!(!p.is_ip_allowed("192.168.1.5".parse().unwrap()));
        assert!(!p.is_ip_allowed("::1".parse().unwrap()));
        assert!(!p.is_ip_allowed("fc00::1".parse().unwrap()));
        assert!(p.is_ip_allowed("140.82.121.6".parse().unwrap())); // GitHub public IP
    }

    #[test]
    fn normalize_allow_dns_targets_validates_hostnames() {
        assert_eq!(
            normalize_allow_dns_targets(&[
                " Public-Internal.Envoy-Gateway-System.svc.cluster.local. ".into(),
                "public-internal.envoy-gateway-system.svc.cluster.local".into(),
            ])
            .unwrap(),
            vec!["public-internal.envoy-gateway-system.svc.cluster.local"]
        );
        assert!(normalize_allow_dns_targets(&["".into()]).is_err());
        assert!(normalize_allow_dns_targets(&["10.96.0.0/12".into()]).is_err());
        assert!(normalize_allow_dns_targets(&["svc.cluster.local:443".into()]).is_err());
    }

    #[tokio::test]
    async fn allows_private_ip_matching_trusted_dns_target_and_blocks_others() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let strict_policy = SsrfPolicy {
            block_private_ips: true,
            allow_cidrs: vec![],
            allow_dns_targets: vec![],
            upstream_overrides: BTreeMap::new(),
        };
        let err = ssrf_safe_connect("127.0.0.1", port, &strict_policy)
            .await
            .unwrap_err();
        assert!(matches!(err, SsrfError::BlockedIp(ip) if ip == "127.0.0.1".parse::<IpAddr>().unwrap()));

        let gateway_policy = SsrfPolicy {
            block_private_ips: true,
            allow_cidrs: vec![],
            allow_dns_targets: vec!["127.0.0.1".into()],
            upstream_overrides: BTreeMap::new(),
        };
        assert!(
            ssrf_safe_connect("127.0.0.1", port, &gateway_policy)
                .await
                .is_ok()
        );
        let blocked_other = ssrf_safe_connect("127.0.0.2", port, &gateway_policy)
            .await
            .unwrap_err();
        assert!(
            matches!(blocked_other, SsrfError::BlockedIp(ip) if ip == "127.0.0.2".parse::<IpAddr>().unwrap())
        );
    }
}
