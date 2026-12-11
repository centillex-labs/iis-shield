//! iis-shield: a TCP proxy for Windows that sits in front of IIS and drops
//! connections carrying the NemesIIS exploit (CVE-2026-142748) or opening
//! HTTP/2, which IIS2Bleed (CVE-2026-145705) needs. The detection is in
//! shield.rs, which has no platform code.
//!
//! One thread accepts. Each connection then belongs to one worker thread,
//! which has its own I/O completion port, so connection state is never
//! shared and needs no locks. All socket I/O is overlapped: a worker only
//! ever waits in GetQueuedCompletionStatusEx.
//!
//! Each direction of a connection has one buffer and alternates between a
//! receive and the sends that drain it, so a slow reader holds back its
//! sender instead of filling memory.

mod shield;

#[cfg(windows)]
mod proxy;

const USAGE: &str = "\
usage: iis-shield --listen ADDR --upstream ADDR[,ADDR...] [options]

  -l, --listen ADDR        address to accept on, e.g. 0.0.0.0:80
  -u, --upstream ADDR      where IIS listens, e.g. 127.0.0.1:8080; several are
                           used in turn
  -t, --threads N          worker threads (default: one per processor)
      --idle-timeout SEC   close connections silent for this long (default:
                           0 = never)
      --shield-tls MODE    connections that start TLS: pass (default; they
                           cannot be inspected), no-h2 (refuse a client that
                           offers HTTP/2; browsers will not retry without it)
                           or deny
      --shield-strict      also refuse every cookieless-session URL,
                           /(S(...))/, not only over-long ones
      --log FILE           append one JSON line per refused connection
                           (default: standard error)
      --shield-ban SEC     the ban length written in that line (default: 3600)

Refused: a request line or path-carrying header that has a segment of three
or more dots, a curly or fullwidth quote in the path, a U+2028/U+2029 line
separator, a backslash traversal, a WinSxS path, or an over-long cookieless
URL (NemesIIS); and cleartext HTTP/2. Only plain HTTP can be read. For an
HTTPS site, end TLS in front of this proxy, or turn HTTP/2 and HTTP/3 off in
HTTP.sys (EnableHttp2Tls, EnableHttp2Cleartext, EnableHttp3 = 0, and restart).";

pub struct Config {
    pub listen: std::net::SocketAddr,
    pub upstreams: Vec<std::net::SocketAddr>,
    pub threads: usize,
    pub idle_timeout: u32,
    pub policy: shield::Policy,
    pub log: Option<std::sync::Mutex<std::fs::File>>,
    pub ban: u32,
}

fn die(msg: &str) -> ! {
    eprintln!("iis-shield: {msg}");
    std::process::exit(2);
}

fn main() {
    use std::net::ToSocketAddrs;
    let mut listen = None;
    let mut upstreams = Vec::new();
    let mut cfg = Config {
        listen: ([0, 0, 0, 0], 0).into(),
        upstreams: Vec::new(),
        threads: std::thread::available_parallelism().map_or(1, |n| n.get()),
        idle_timeout: 0,
        policy: shield::Policy { tls: shield::Tls::Pass, strict: false },
        log: None,
        ban: 3600,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| die(&format!("{arg} needs a value")));
        let num = |v: String| v.parse::<u32>().unwrap_or_else(|_| die(&format!("{arg}: '{v}' is not a number")));
        match arg.as_str() {
            "-l" | "--listen" => listen = Some(value()),
            "-u" | "--upstream" => upstreams.extend(value().split(',').map(str::to_string)),
            "-t" | "--threads" => cfg.threads = num(value()).max(1) as usize,
            "--idle-timeout" => cfg.idle_timeout = num(value()),
            "--shield-strict" => cfg.policy.strict = true,
            "--shield-tls" => {
                cfg.policy.tls = match value().as_str() {
                    "pass" => shield::Tls::Pass,
                    "no-h2" => shield::Tls::NoH2,
                    "deny" => shield::Tls::Deny,
                    other => die(&format!("--shield-tls: '{other}' is not pass, no-h2 or deny")),
                }
            }
            "--shield-ban" => cfg.ban = num(value()),
            "--log" => {
                let path = value();
                let file = std::fs::OpenOptions::new().append(true).create(true).open(&path).unwrap_or_else(|e| die(&format!("--log {path}: {e}")));
                cfg.log = Some(std::sync::Mutex::new(file));
            }
            "-h" | "--help" => return println!("{USAGE}"),
            _ => die(&format!("unknown argument '{arg}'")),
        }
    }
    let resolve = |spec: &str| spec.to_socket_addrs().ok().and_then(|mut it| it.next()).unwrap_or_else(|| die(&format!("cannot resolve '{spec}'")));
    cfg.listen = resolve(&listen.unwrap_or_else(|| die("--listen is required")));
    cfg.upstreams = upstreams.iter().map(|s| resolve(s)).collect();
    if cfg.upstreams.is_empty() {
        die("--upstream is required");
    }
    #[cfg(windows)]
    proxy::run(cfg);
    #[cfg(not(windows))]
    die("iis-shield runs on Windows only");
}
