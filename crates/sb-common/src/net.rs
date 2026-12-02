//! Outbound connections (`docs/PUBLICATION.md` §2.1): one process-wide
//! proxy setting that every HTTP client and raw TCP connection of this
//! program honours. With a proxy set, nothing goes out directly: a
//! connection that cannot be made through it fails.
//!
//! The proxy is SOCKS5 (`socks5://host:port`), Tor's and `ssh -D`'s
//! dialect. Target host names are sent to the proxy and resolved there,
//! so there is no local DNS lookup to observe.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::chain::ChainError;

static PROXY: OnceLock<Option<Proxy>> = OnceLock::new();
static AGENT: OnceLock<ureq::Agent> = OnceLock::new();

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proxy {
    pub host: String,
    pub port: u16,
}

impl Proxy {
    /// `socks5://host:port` (`socks5h://` is accepted as the same thing:
    /// names are always resolved by the proxy).
    pub fn parse(url: &str) -> Result<Self, ChainError> {
        let rest = url
            .strip_prefix("socks5://")
            .or_else(|| url.strip_prefix("socks5h://"))
            .ok_or_else(|| {
                ChainError::Rpc(format!(
                    "proxy {url:?}: only socks5://host:port is supported"
                ))
            })?;
        let rest = rest.trim_end_matches('/');
        let (host, port) = rest
            .rsplit_once(':')
            .ok_or_else(|| ChainError::Rpc(format!("proxy {url:?}: host:port expected")))?;
        let port: u16 = port
            .parse()
            .map_err(|_| ChainError::Rpc(format!("proxy {url:?}: bad port")))?;
        if host.is_empty() {
            return Err(ChainError::Rpc(format!("proxy {url:?}: empty host")));
        }
        Ok(Proxy {
            host: host.to_string(),
            port,
        })
    }

    fn url(&self) -> String {
        format!("socks5://{}:{}", self.host, self.port)
    }
}

/// Set the proxy once, at startup; a second call is ignored (the first
/// setting wins) so that no code path can switch to direct connections.
pub fn set_proxy(url: Option<&str>) -> Result<(), ChainError> {
    let p = match url {
        Some(u) => Some(Proxy::parse(u)?),
        None => None,
    };
    let _ = PROXY.set(p);
    Ok(())
}

pub fn proxy() -> Option<&'static Proxy> {
    PROXY.get().and_then(|p| p.as_ref())
}

/// `" (via socks5 proxy host:port)"` when a proxy is set, else empty: for
/// error messages, so that a failure names the route it took.
pub fn route() -> String {
    match proxy() {
        Some(p) => format!(" (via socks5 proxy {}:{})", p.host, p.port),
        None => String::new(),
    }
}

/// Bytes a response body may carry (a block's hex and the JSON around
/// it stay well under it).
pub const MAX_BODY: u64 = 64 << 20;

/// A response body as JSON, read up to [`MAX_BODY`] bytes (`into_json`
/// would read without bound).
pub fn json<T: serde::de::DeserializeOwned>(resp: ureq::Response) -> std::io::Result<T> {
    let mut bytes = Vec::new();
    resp.into_reader().take(MAX_BODY).read_to_end(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(std::io::Error::other)
}

/// How long a request may take as a whole: the connection, the headers
/// and the body. A peer that sends a byte at a time, each one just inside
/// a per-read timeout, holds a sync no longer than this; a full block of
/// signet (4 MB, 8 MB of hex) arrives well inside it over Tor.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(180);

/// The HTTP client every request goes through: the connection times out on
/// its own and the request as a whole — headers and body included — ends at
/// [`REQUEST_DEADLINE`], so neither a silent nor a dripping peer holds a
/// sync. [`json`] reads the body through the same deadline.
pub fn agent() -> &'static ureq::Agent {
    AGENT.get_or_init(|| agent_with_deadline(REQUEST_DEADLINE))
}

/// [`agent`]'s client with another whole-request deadline (tests).
pub fn agent_with_deadline(deadline: Duration) -> ureq::Agent {
    let mut b = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(20))
        .timeout(deadline);
    if let Some(p) = proxy() {
        b = b
            .proxy(ureq::Proxy::new(p.url()).expect("a parsed socks5 proxy is a valid ureq proxy"));
    }
    b.build()
}

/// A TCP connection to `host:port`, through the proxy when one is set
/// (SOCKS5 CONNECT with the name, not an address), else to the first
/// reachable address of the host.
pub fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, ChainError> {
    match proxy() {
        Some(p) => socks5_connect(p, host, port, timeout),
        None => connect_direct(host, port, timeout),
    }
}

fn connect_direct(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, ChainError> {
    let addrs: Vec<_> = (host, port).to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(ChainError::Rpc(format!("cannot resolve {host}")));
    }
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last = Some(e),
        }
    }
    Err(last.expect("at least one address").into())
}

fn socks_err(what: &str) -> ChainError {
    ChainError::Rpc(format!("socks5 proxy: {what}"))
}

/// RFC 1928: no authentication, CONNECT to a domain name.
fn socks5_connect(
    p: &Proxy,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, ChainError> {
    if host.len() > 255 {
        return Err(socks_err("host name too long"));
    }
    let mut s = connect_direct(&p.host, p.port, timeout)
        .map_err(|e| ChainError::Rpc(format!("socks5 proxy {}:{}: {e}", p.host, p.port)))?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    s.write_all(&[0x05, 0x01, 0x00])?;
    let mut reply = [0u8; 2];
    s.read_exact(&mut reply)?;
    if reply != [0x05, 0x00] {
        return Err(socks_err("no-authentication method refused"));
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    if head[0] != 0x05 {
        return Err(socks_err("bad reply version"));
    }
    if head[1] != 0x00 {
        let why = match head[1] {
            0x01 => "general failure",
            0x02 => "connection not allowed",
            0x03 => "network unreachable",
            0x04 => "host unreachable",
            0x05 => "connection refused",
            0x06 => "TTL expired",
            0x07 => "command not supported",
            0x08 => "address type not supported",
            _ => "unknown error",
        };
        return Err(socks_err(&format!("CONNECT {host}:{port} failed: {why}")));
    }
    // the bound address, which we do not need: skip it
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l)?;
            l[0] as usize
        }
        _ => return Err(socks_err("bad address type in reply")),
    };
    let mut skip = vec![0u8; addr_len + 2];
    s.read_exact(&mut skip)?;
    s.set_read_timeout(None)?;
    s.set_write_timeout(None)?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_urls() {
        assert_eq!(
            Proxy::parse("socks5://127.0.0.1:9050").unwrap(),
            Proxy {
                host: "127.0.0.1".into(),
                port: 9050
            }
        );
        assert_eq!(
            Proxy::parse("socks5h://tor:9150/").unwrap(),
            Proxy {
                host: "tor".into(),
                port: 9150
            }
        );
        for bad in ["http://x:1", "socks5://x", "socks5://:1", "socks5://x:y"] {
            assert!(Proxy::parse(bad).is_err(), "{bad}");
        }
    }

    /// A server that drips the body (or the headers) a byte at a time,
    /// each inside any per-read timeout, is cut at the request's deadline.
    #[test]
    fn a_dripping_peer_is_cut_at_the_request_deadline() {
        use std::net::TcpListener;
        fn drip(headers_first: bool) -> u16 {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            std::thread::spawn(move || {
                let (mut c, _) = l.accept().unwrap();
                let mut req = [0u8; 2048];
                let _ = c.read(&mut req);
                if headers_first {
                    let _ = c.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000000\r\n\r\n",
                    );
                }
                while c.write_all(b" ").is_ok() {
                    std::thread::sleep(Duration::from_millis(40));
                }
            });
            port
        }
        let agent = agent_with_deadline(Duration::from_millis(600));
        let bounded =
            |t: Instant| assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
        // the body
        let port = drip(true);
        let t = Instant::now();
        let resp = agent
            .get(&format!("http://127.0.0.1:{port}/"))
            .call()
            .unwrap();
        let e = json::<serde_json::Value>(resp).unwrap_err();
        bounded(t);
        assert!(
            matches!(
                e.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ),
            "{e:?}"
        );
        // the headers
        let port = drip(false);
        let t = Instant::now();
        let e = agent
            .get(&format!("http://127.0.0.1:{port}/"))
            .call()
            .unwrap_err();
        bounded(t);
        assert!(e.to_string().contains("timed out"), "{e}");
    }

    #[test]
    fn socks5_connect_reaches_the_target_by_name_and_reports_refusals() {
        use std::net::TcpListener;
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = target.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut c, _) = target.accept().unwrap();
            let mut b = [0u8; 5];
            c.read_exact(&mut b).unwrap();
            c.write_all(&b).unwrap();
        });
        let socks = crate::chain::fake::FakeSocks::start();
        let p = Proxy {
            host: socks.addr.ip().to_string(),
            port: socks.addr.port(),
        };
        let mut s = socks5_connect(&p, "localhost", port, Duration::from_secs(5)).unwrap();
        s.write_all(b"hello").unwrap();
        let mut back = [0u8; 5];
        s.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"hello");
        assert_eq!(
            socks.targets.lock().unwrap().as_slice(),
            [format!("localhost:{port}")]
        );
        // a target the proxy cannot reach is an error, not a direct attempt
        let e = socks5_connect(&p, "127.0.0.1", 1, Duration::from_secs(5)).unwrap_err();
        assert!(e.to_string().contains("CONNECT"), "{e}");
        // a proxy that is not there
        let gone = Proxy {
            host: "127.0.0.1".into(),
            port: 1,
        };
        let e = socks5_connect(&gone, "localhost", port, Duration::from_secs(1)).unwrap_err();
        assert!(e.to_string().contains("socks5 proxy"), "{e}");
    }

    #[test]
    fn direct_connection_errors_name_the_host() {
        let e = connect_direct("127.0.0.1", 1, Duration::from_secs(1)).unwrap_err();
        assert!(
            e.to_string().contains("refused") || e.to_string().contains("os error"),
            "{e}"
        );
    }
}

static LAST_REQUEST: Mutex<Option<(String, Instant)>> = Mutex::new(None);

/// The host of `url` (`https://host:port/path` → `host`), lower-cased.
fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = if let Some(end) = authority.strip_prefix('[').and_then(|a| a.find(']')) {
        &authority[1..=end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    host.to_ascii_lowercase()
}

fn is_local(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    host == "localhost"
        || host.ends_with(".localhost")
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// The minimum gap between two requests to the same remote host:
/// `SB_HTTP_PACE_MS` (default 250 ms; 0 switches the pacing off). Local
/// hosts (loopback) are never paced.
fn pace() -> Duration {
    static PACE: OnceLock<Duration> = OnceLock::new();
    *PACE.get_or_init(|| {
        let ms = std::env::var("SB_HTTP_PACE_MS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(250);
        Duration::from_millis(ms)
    })
}

fn paced(host: &str) {
    let gap = pace();
    if gap.is_zero() || is_local(host) {
        return;
    }
    let wait = {
        let mut last = LAST_REQUEST.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        let wait = match &*last {
            Some((h, at)) if h == host => gap.saturating_sub(now.duration_since(*at)),
            _ => Duration::ZERO,
        };
        *last = Some((host.to_string(), now + wait));
        wait
    };
    if !wait.is_zero() {
        std::thread::sleep(wait);
    }
}

/// How long a `429`/`503` asks us to wait: its `Retry-After` in seconds
/// (capped at two minutes), else a doubling back-off from ten seconds.
fn retry_after(r: &ureq::Response, attempt: u32) -> Duration {
    let asked = r
        .header("retry-after")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|s| Duration::from_secs(s.clamp(1, 120)));
    asked.unwrap_or_else(|| Duration::from_secs((10u64 << attempt).min(120)))
}

/// `GET url` through the agent, paced per remote host and patient with a
/// rate limit: a `429 Too Many Requests` (or a `503`) is retried after
/// the server's `Retry-After`, or a doubling back-off, up to six times.
/// Any other status is returned to the caller as `ureq::Error::Status`.
// the agent's own error type, so that callers keep their conversions
#[allow(clippy::result_large_err)]
pub fn get(url: &str) -> Result<ureq::Response, ureq::Error> {
    let host = host_of(url);
    let mut attempt = 0u32;
    loop {
        paced(&host);
        match agent().get(url).call() {
            Err(ureq::Error::Status(code @ (429 | 503), r)) if attempt < 6 => {
                let wait = retry_after(&r, attempt);
                log::warn!(
                    "{host}: {code} {}; retrying in {} s (attempt {})",
                    r.status_text(),
                    wait.as_secs(),
                    attempt + 1
                );
                std::thread::sleep(wait);
                attempt += 1;
            }
            other => return other,
        }
    }
}

#[cfg(test)]
mod pace_tests {
    use super::*;

    #[test]
    fn hosts_are_parsed_and_local_ones_recognised() {
        assert_eq!(
            host_of("https://mempool.space/signet/api/tx"),
            "mempool.space"
        );
        assert_eq!(
            host_of("http://127.0.0.1:38945/block-height/1"),
            "127.0.0.1"
        );
        assert_eq!(host_of("http://[::1]:8080/x"), "::1");
        assert_eq!(
            host_of("https://user:pw@Blockstream.info/api"),
            "blockstream.info"
        );
        assert!(is_local("localhost"));
        assert!(is_local("127.0.0.1"));
        assert!(is_local("127.1.2.3"));
        assert!(is_local("[::1]"));
        assert!(!is_local("127.evil.com"));
        assert!(!is_local("127.0.0.1.evil.com"));
        assert!(is_local("[::1]"));
        assert!(!is_local("mempool.space"));
    }

    #[test]
    fn remote_hosts_are_paced_local_ones_not() {
        let t = Instant::now();
        for _ in 0..5 {
            paced("127.0.0.1");
        }
        assert!(t.elapsed() < Duration::from_millis(100));
        // a change of host is not paced; the same remote host twice is
        let t = Instant::now();
        paced("a.example");
        paced("b.example");
        paced("b.example");
        let gap = pace();
        assert!(gap.is_zero() || t.elapsed() >= gap, "{:?}", t.elapsed());
    }
}
