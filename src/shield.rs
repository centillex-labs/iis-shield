//! shield: a stopgap filter for two Microsoft IIS flaws fixed on 8 December
//! 2026, for the days before a server can be patched and restarted.
//!
//! * NemesIIS (CVE-2026-142748): one unauthenticated request runs code in
//!   classic ASP.NET. The request path carries a cookieless-session segment
//!   such as `/(X(A))/`, segments of three or more dots that ASP.NET's old
//!   path code takes for a parent directory, a path longer than 259
//!   characters, and Visual Basic source closed with a curly or fullwidth
//!   quote and a U+2028 line separator; it ends in a WinSxS copy of an
//!   ASP.NET page.
//! * IIS2Bleed (CVE-2026-145705): HTTP.sys reads past a cached file when it
//!   answers a multi-range request over HTTP/2 or HTTP/3. HTTP/1.1 uses
//!   other code and is not affected, so the defence is to let nothing but
//!   HTTP/1.x reach the server.
//!
//! A `Shield` watches the bytes one client sends, before they are forwarded.
//! It has no I/O and no platform code; proxy.rs feeds it.
//!
//! It deliberately does not follow HTTP framing. Every line the client sends
//! is looked at, wherever it falls, so there is no parser for an attacker to
//! put out of step with the server's. The price is that a request body which
//! contains a line shaped like an exploit request is refused too.
//!
//! What it cannot see: anything inside TLS. For an HTTPS site, either end TLS
//! in front of the shield (offering only `http/1.1`, which also settles
//! IIS2Bleed), or accept that only the ClientHello can be judged.

/// The longest line kept for inspection. HTTP.sys refuses a request line
/// over 16 KB unless its limits were raised, and they cannot exceed 64 KB.
pub const MAX_LINE: usize = 66 << 10;

/// What to do with a connection that opens with a TLS ClientHello.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Tls {
    /// Forward it unseen.
    Pass,
    /// Refuse a ClientHello that offers HTTP/2. A client that offers both
    /// does not retry without it, so this suits HTTP/1.1-only clients.
    NoH2,
    /// Refuse all TLS.
    Deny,
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub tls: Tls,
    /// Refuse every cookieless-session path (`/(S(...))/`), not only long
    /// ones. Breaks applications that keep sessions in the URL.
    pub strict: bool,
}

#[derive(PartialEq)]
enum Mode {
    Start,
    Hello,
    Opaque,
    Http,
}

pub struct Shield {
    policy: Policy,
    mode: Mode,
    /// The unfinished line, or the ClientHello so far.
    line: Vec<u8>,
    /// The front of `line` was dropped to keep it within MAX_LINE.
    long: bool,
}

impl Shield {
    pub fn new(policy: Policy) -> Shield {
        Shield { policy, mode: Mode::Start, line: Vec::new(), long: false }
    }

    /// Ready for another connection, keeping the buffer.
    #[allow(dead_code)]
    pub fn reset(&mut self, policy: Policy) {
        self.policy = policy;
        self.mode = Mode::Start;
        self.line.clear();
        self.long = false;
    }

    /// Look at the next bytes from the client. A reason means: forward none
    /// of `data` and drop the connection. Earlier bytes may have gone on, but
    /// never a whole request line, so the server has nothing to act on.
    pub fn feed(&mut self, data: &[u8]) -> Option<&'static str> {
        if self.mode == Mode::Start {
            let first = *data.first()?;
            self.mode = match (first, self.policy.tls) {
                (0x16, Tls::Pass) => Mode::Opaque,
                (0x16, Tls::Deny) => return Some("tls"),
                (0x16, Tls::NoH2) => Mode::Hello,
                _ => Mode::Http,
            };
        }
        match self.mode {
            Mode::Opaque | Mode::Start => None,
            Mode::Hello => {
                self.line.extend_from_slice(data);
                match offers_h2(&self.line) {
                    Some(true) => Some("tls-h2"),
                    Some(false) => {
                        self.mode = Mode::Opaque;
                        self.line = Vec::new();
                        None
                    }
                    None if self.line.len() > MAX_LINE => Some("tls-hello"),
                    None => None,
                }
            }
            Mode::Http => {
                let mut rest = data;
                while let Some(i) = rest.iter().position(|&b| b == b'\n') {
                    let hit = if self.line.is_empty() && !self.long {
                        check_line(&rest[..i], false, self.policy.strict)
                    } else {
                        self.keep(&rest[..i]);
                        let hit = check_line(&self.line, self.long, self.policy.strict);
                        self.line.clear();
                        self.long = false;
                        hit
                    };
                    if hit.is_some() {
                        return hit;
                    }
                    rest = &rest[i + 1..];
                }
                self.keep(rest);
                None
            }
        }
    }

    /// Append to the unfinished line, keeping only its last MAX_LINE bytes.
    fn keep(&mut self, part: &[u8]) {
        if part.len() >= MAX_LINE {
            self.long = true;
            self.line.clear();
            self.line.extend_from_slice(&part[part.len() - MAX_LINE..]);
            return;
        }
        let over = (self.line.len() + part.len()).saturating_sub(MAX_LINE);
        if over > 0 {
            self.long = true;
            self.line.drain(..over);
        }
        self.line.extend_from_slice(part);
    }
}

/// Does this TLS ClientHello offer HTTP/2? None: not all of it is here yet.
/// Anything that is not a well-formed ClientHello counts as offering it.
fn offers_h2(data: &[u8]) -> Option<bool> {
    // Gather the handshake bytes out of the records.
    let mut hs: Vec<u8> = Vec::new();
    let mut at = 0;
    loop {
        if hs.len() >= 4 {
            let want = 4 + ((hs[1] as usize) << 16 | (hs[2] as usize) << 8 | hs[3] as usize);
            if hs[0] != 1 {
                return Some(true);
            }
            if hs.len() >= want {
                hs.truncate(want);
                break;
            }
        }
        let head = data.get(at..at + 5)?;
        if head[0] != 0x16 || head[1] != 3 {
            return Some(true);
        }
        let len = (head[3] as usize) << 8 | head[4] as usize;
        hs.extend_from_slice(data.get(at + 5..at + 5 + len)?);
        at += 5 + len;
    }
    fn walk(hs: &[u8]) -> Option<bool> {
        let mut p = 4 + 2 + 32;
        p += 1 + *hs.get(p)? as usize; // session id
        p += 2 + ((*hs.get(p)? as usize) << 8 | *hs.get(p + 1)? as usize); // cipher suites
        p += 1 + *hs.get(p)? as usize; // compression methods
        if p == hs.len() {
            return Some(false); // no extensions
        }
        let end = p + 2 + ((*hs.get(p)? as usize) << 8 | *hs.get(p + 1)? as usize);
        p += 2;
        let ext = hs.get(..end)?;
        while p < end {
            let kind = (*ext.get(p)? as usize) << 8 | *ext.get(p + 1)? as usize;
            let len = (*ext.get(p + 2)? as usize) << 8 | *ext.get(p + 3)? as usize;
            let body = ext.get(p + 4..p + 4 + len)?;
            p += 4 + len;
            if kind != 16 {
                continue;
            }
            let mut q = 2;
            while q < body.len() {
                let n = body[q] as usize;
                let name = body.get(q + 1..q + 1 + n)?;
                // "h2", and the drafts "h2-14", "h2c": anything but HTTP/1.
                if name.starts_with(b"h2") || name.starts_with(b"h3") || name.starts_with(b"spdy") {
                    return Some(true);
                }
                q += 1 + n;
            }
        }
        Some(false)
    }
    Some(walk(&hs).unwrap_or(true))
}

fn check_line(line: &[u8], truncated: bool, strict: bool) -> Option<&'static str> {
    let mut line = line;
    while let [rest @ .., b'\r'] = line {
        line = rest;
    }
    // Cleartext HTTP/2 opens with this in place of a request line.
    if line.ends_with(b"PRI * HTTP/2.0") {
        return Some("h2c");
    }
    if line.len() >= 10 && line[..10].eq_ignore_ascii_case(b"x-nemesiis") {
        return Some("nemesiis-header");
    }
    let n = line.len();
    let versioned = n >= 8 && &line[n - 8..n - 3] == b"HTTP/" && line[n - 3].is_ascii_digit() && line[n - 2] == b'.' && line[n - 1].is_ascii_digit();
    let tokens: Vec<&[u8]> = line.split(|&b| b == b' ' || b == b'\t').filter(|t| !t.is_empty()).collect();
    let last = tokens.len().wrapping_sub(1);
    // Only the request target is judged, found from the end of the line: a
    // request can sit right behind the body of the one before, so the front
    // of the line may be anything, and must not be mistaken for a URL.
    if versioned {
        // The front of a very long line is gone. That is harmless when it
        // was a body, but not when the cut runs through the target itself.
        if truncated && tokens.len() < 3 {
            return Some("line-too-long");
        }
        return tokens.get(last.wrapping_sub(1)).and_then(|t| nemesiis(t, strict));
    }
    // "GET /x" with no version is an HTTP/0.9 request, which HTTP.sys serves.
    if tokens.len() >= 2 && tokens[last - 1].ends_with(b"GET") && matches!(tokens[last][0], b'/' | b'\\') {
        return nemesiis(tokens[last], strict);
    }
    // Headers that some modules take the path from.
    let named = |name: &[u8]| line.len() > name.len() && line[..name.len()].eq_ignore_ascii_case(name);
    if named(b"x-original-url:") || named(b"x-rewrite-url:") {
        return line.split(|&b| b == b' ' || b == b'\t' || b == b':').find_map(|t| nemesiis(t, strict));
    }
    None
}

fn hex(b: u32) -> Option<u32> {
    char::from_u32(b).and_then(|c| c.to_digit(16))
}

/// Where Windows-1252 puts the quotation marks; other bytes stand for
/// themselves. HTTP.sys falls back to the ANSI code page for a URL that is
/// not valid UTF-8, so `%94` can become a closing curly quote.
fn ansi(b: u8) -> u32 {
    match b {
        0x84 => 0x201e,
        0x91 => 0x2018,
        0x92 => 0x2019,
        0x93 => 0x201c,
        0x94 => 0x201d,
        _ => b as u32,
    }
}

/// One round of URL decoding: %XX (as UTF-8, else ANSI) and %uXXXX.
fn decode_round(input: &[u32], raw: bool, out: &mut Vec<u32>) -> bool {
    fn flush(run: &mut Vec<u8>, out: &mut Vec<u32>) {
        let mut i = 0;
        while i < run.len() {
            // An overlong two-byte form of an ASCII character.
            if matches!(run[i], 0xc0 | 0xc1) && run.get(i + 1).is_some_and(|b| b & 0xc0 == 0x80) {
                out.push(((run[i] as u32 & 0x1f) << 6) | (run[i + 1] as u32 & 0x3f));
                i += 2;
                continue;
            }
            let n = match run[i] {
                0..0x80 => 1,
                0xc2..0xe0 => 2,
                0xe0..0xf0 => 3,
                0xf0..0xf5 => 4,
                _ => 0,
            };
            match run.get(i..i + n).filter(|_| n > 0).and_then(|s| std::str::from_utf8(s).ok()).and_then(|s| s.chars().next()) {
                Some(c) => {
                    out.push(c as u32);
                    i += n;
                }
                None => {
                    out.push(ansi(run[i]));
                    i += 1;
                }
            }
        }
        run.clear();
    }
    let mut run: Vec<u8> = Vec::new();
    let mut changed = false;
    let mut i = 0;
    while i < input.len() {
        let c = input[i];
        let at = |k: usize| input.get(i + k).copied().and_then(hex);
        if c == b'%' as u32 {
            if let (Some(a), Some(b)) = (at(1), at(2)) {
                run.push((a << 4 | b) as u8);
                changed = true;
                i += 3;
                continue;
            }
            if matches!(input.get(i + 1), Some(&u) if u == b'u' as u32 || u == b'U' as u32)
                && let (Some(a), Some(b), Some(c), Some(d)) = (at(2), at(3), at(4), at(5))
            {
                flush(&mut run, out);
                out.push(a << 12 | b << 8 | c << 4 | d);
                changed = true;
                i += 6;
                continue;
            }
        }
        if raw && c >= 0x80 {
            run.push(c as u8);
        } else {
            flush(&mut run, out);
            out.push(c);
        }
        i += 1;
    }
    flush(&mut run, out);
    changed
}

/// A token as the server may come to read it: decoded up to three times,
/// ASCII letters in lower case.
fn decode(token: &[u8]) -> String {
    let mut cur: Vec<u32> = token.iter().map(|&b| b as u32).collect();
    for round in 0..3 {
        let mut next = Vec::with_capacity(cur.len());
        let changed = decode_round(&cur, round == 0, &mut next);
        cur = next;
        if !changed {
            break;
        }
    }
    cur.iter().map(|&c| char::from_u32(c).unwrap_or('\u{fffd}').to_ascii_lowercase()).collect()
}

/// Characters Visual Basic accepts as a string delimiter.
const QUOTES: [char; 4] = ['"', '\u{201c}', '\u{201d}', '\u{ff02}'];

/// Does this token of a request line (or of a header carrying a path) look
/// like a NemesIIS request?
fn nemesiis(token: &[u8], strict: bool) -> Option<&'static str> {
    let s = decode(token);
    // Visual Basic ends a statement at these.
    if s.contains(['\u{2028}', '\u{2029}']) {
        return Some("nemesiis-line-separator");
    }
    let path = s.split('?').next().unwrap_or("");
    if path.contains(&QUOTES[1..]) || path.contains(['\r', '\n']) {
        return Some("nemesiis-quote");
    }
    // A quote, then `,digits)`: the close of the #ExternalSource pragma the
    // file name is written into.
    for (i, _) in s.match_indices(QUOTES) {
        let after = s[i..].chars().skip(1).skip_while(|c| *c == ' ');
        let mut after = after.peekable();
        if after.next() == Some(',') {
            let mut digits = 0;
            while after.peek().is_some_and(|c| c.is_ascii_digit() || *c == ' ') {
                digits += 1;
                after.next();
            }
            if digits > 0 && after.next() == Some(')') {
                return Some("nemesiis-pragma");
            }
        }
    }
    // A segment of three or more dots: a name to IIS, a parent directory to
    // ASP.NET's old path code. Windows ignores spaces around it.
    if s.split(['/', '\\', '?', '#']).skip(1).any(|seg| {
        let seg = seg.trim_matches(' ');
        seg.len() >= 3 && seg.bytes().all(|b| b == b'.')
    }) {
        return Some("nemesiis-dots");
    }
    if ["\\..\\", "\\../", "/..\\", "..?\\", "..?/.."].iter().any(|t| s.contains(t)) {
        return Some("nemesiis-traversal");
    }
    let forward = s.replace('\\', "/");
    if forward.contains("/windows/winsxs") || s.contains("aspnet_webadmin") {
        return Some("nemesiis-winsxs");
    }
    if ["#externalsource", "shared sub new", "shared+sub+new", "httpcontext.current"].iter().any(|t| s.contains(t)) {
        return Some("nemesiis-code");
    }
    // `/(X(A))/`: ASP.NET's cookieless identifiers, a letter between two
    // opening brackets at the start of a segment.
    let cookieless = forward.match_indices("/(").any(|(i, _)| {
        let b = forward.as_bytes();
        b.get(i + 2).is_some_and(|c| c.is_ascii_alphabetic()) && b.get(i + 3) == Some(&b'(')
    });
    if cookieless && (strict || token.len() > 259) {
        return Some("nemesiis-cookieless");
    }
    None
}

/// The log line for a refused connection. It is a "ban" event: a log
/// follower can drop the sender at the firewall for `ttl` seconds.
pub fn event(out: &mut Vec<u8>, t_ms: u64, ip: Option<std::net::IpAddr>, why: &str, ttl: u32) {
    use std::io::Write;
    let _ = match ip {
        Some(ip) => {
            let ip = match ip {
                std::net::IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, std::net::IpAddr::V4),
                v4 => v4,
            };
            let bits = if ip.is_ipv4() { 32 } else { 128 };
            writeln!(out, "{{\"t\":{t_ms},\"ev\":\"ban\",\"net\":\"{ip}/{bits}\",\"ip\":\"{ip}\",\"why\":\"{why}\",\"ttl\":{ttl}}}")
        }
        None => writeln!(out, "{{\"t\":{t_ms},\"ev\":\"shield\",\"why\":\"{why}\"}}"),
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAX: Policy = Policy { tls: Tls::Pass, strict: false };

    fn verdict(policy: Policy, data: &[u8]) -> Option<&'static str> {
        // Whole, and cut at every point: the verdict may not depend on how
        // TCP happened to split the bytes.
        let whole = Shield::new(policy).feed(data);
        for cut in 1..data.len() {
            let mut s = Shield::new(policy);
            let got = s.feed(&data[..cut]).or_else(|| s.feed(&data[cut..]));
            assert_eq!(got, whole, "cut at {cut} of {:?}", String::from_utf8_lossy(data));
        }
        whole
    }

    fn get(target: &str) -> Option<&'static str> {
        verdict(LAX, format!("GET {target} HTTP/1.1\r\nHost: www.example.com\r\n\r\n").as_bytes())
    }

    #[test]
    fn ordinary_traffic_passes() {
        for target in [
            "/",
            "/default.aspx?id=7&name=%E0%B8%AA%E0%B8%A7%E0%B8%B1%E0%B8%AA%E0%B8%94%E0%B8%B5",
            "/a/../b/./c.aspx",
            "/search?q=%E2%80%9Cquoted%E2%80%9D+text",
            "/(S(lit3py55t21z5v55vlm25s55))/orders/default.aspx",
            "/files/report..final.pdf",
            "/api/items?path=C:%5Cdata%5Cfile.txt&note=wait...",
            "/ScriptResource.axd?d=pZ8sJ2&t=ffffffffc7a8e318",
            "/WebResource.axd?d=abc%2B%2F%3D",
        ] {
            assert_eq!(get(target), None, "{target}");
        }
        let post = b"POST /upload.aspx HTTP/1.1\r\nHost: a\r\nContent-Length: 40\r\nReferer: https://a/x?y=(1)\r\n\r\nline one\r\nGET is a word, ... so are dots\r\n";
        assert_eq!(verdict(LAX, post), None);
        // Two requests on one connection, the second right behind a body
        // that has no line ending of its own.
        let two = b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabcGET /b HTTP/1.1\r\nHost: a\r\n\r\n";
        assert_eq!(verdict(LAX, two), None);
    }

    #[test]
    fn nemesiis_requests_are_refused() {
        let long = "/(X(A))/".to_string() + &"a".repeat(260);
        for (target, why) in [
            // The published shape: cookieless segment, code, dot segments.
            ("/(X(A))/:%E2%80%9D,1)%E2%80%A8Shared+Sub+New/.../.../.../Windows/WinSxS/x/default.aspx", "nemesiis-line-separator"),
            ("/a/.../b", "nemesiis-dots"),
            ("/a/..../b", "nemesiis-dots"),
            ("/a/%2e%2e%2e/b", "nemesiis-dots"),
            ("/a/%252e%252e%252e/b", "nemesiis-dots"),
            ("/a/%u002e%u002e%u002e/b", "nemesiis-dots"),
            ("/a/%c0%ae%c0%ae%c0%ae/b", "nemesiis-dots"),
            ("/a/...%20/b", "nemesiis-dots"),
            ("/a%5C...%5Cb", "nemesiis-dots"),
            ("/a/...", "nemesiis-dots"),
            ("/x%E2%80%9D/y", "nemesiis-quote"),
            ("/x%EF%BC%82/y", "nemesiis-quote"),
            ("/x%u201d/y", "nemesiis-quote"),
            ("/x%94/y", "nemesiis-quote"),
            ("/x%E2%80%A9y", "nemesiis-line-separator"),
            ("/x?a=%u2028", "nemesiis-line-separator"),
            ("/:%22,1)x", "nemesiis-pragma"),
            ("/x?y=%E2%80%9D,%2012)", "nemesiis-pragma"),
            ("/a..?%5C..%5C..%5Cx", "nemesiis-traversal"),
            ("/a?x=%5c..%5c..%5cweb.config", "nemesiis-traversal"),
            ("/x/Windows/WinSxS/y/default.aspx", "nemesiis-winsxs"),
            ("/x?p=%5CWINDOWS%5CWinSxS%5Cy", "nemesiis-winsxs"),
            ("/x/x86_netfx4-ASPNET_WebAdmin_b03f5f7f11d50a3a/default.aspx", "nemesiis-winsxs"),
            ("/x?c=HttpContext.Current.Response", "nemesiis-code"),
            (long.as_str(), "nemesiis-cookieless"),
        ] {
            assert_eq!(get(target), Some(why), "{target}");
        }
        // Raw UTF-8, as a client that does not escape would send it.
        assert_eq!(get("/x\u{201d}/y"), Some("nemesiis-quote"));
        // Other methods, an absolute target, HTTP/1.0 and HTTP/0.9.
        assert_eq!(verdict(LAX, b"POST /a/.../b HTTP/1.0\r\n\r\n"), Some("nemesiis-dots"));
        assert_eq!(verdict(LAX, b"GET http://a/b/.../c HTTP/1.1\r\n\r\n"), Some("nemesiis-dots"));
        assert_eq!(verdict(LAX, b"GET /a/.../b\r\n"), Some("nemesiis-dots"));
        assert_eq!(verdict(LAX, b"GET /a/.../b HTTP/1.1\n\n"), Some("nemesiis-dots"));
        // Behind an earlier request, with and without a line ending between.
        let second = b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabcGET /b/.../c HTTP/1.1\r\nHost: a\r\n\r\n";
        assert_eq!(verdict(LAX, second), Some("nemesiis-dots"));
        // Headers that some modules read the path from, and the PoC's own.
        assert_eq!(verdict(LAX, b"GET / HTTP/1.1\r\nX-Original-URL: /a/.../b\r\n\r\n"), Some("nemesiis-dots"));
        assert_eq!(verdict(LAX, b"GET / HTTP/1.1\r\nX-NemesIIS: whoami\r\n\r\n"), Some("nemesiis-header"));
        // Cookieless sessions: allowed while short, unless strict.
        let strict = Policy { tls: Tls::Pass, strict: true };
        assert_eq!(verdict(strict, b"GET /(S(abc))/a.aspx HTTP/1.1\r\n\r\n"), Some("nemesiis-cookieless"));
        assert_eq!(verdict(strict, b"GET /%28x%28A))/a.aspx HTTP/1.1\r\n\r\n"), Some("nemesiis-cookieless"));
    }

    #[test]
    fn binary_bodies_pass() {
        // An upload of arbitrary bytes, in odd-sized pieces: nothing in it
        // may be taken for a request, and a request behind it is still seen.
        let mut x = 0x9e3779b97f4a7c15u64;
        let body: Vec<u8> = (0..8 << 20)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        let mut s = Shield::new(LAX);
        assert_eq!(s.feed(b"POST /upload HTTP/1.1\r\nContent-Length: 8388608\r\n\r\n"), None);
        assert_eq!(body.chunks(1447).find_map(|c| s.feed(c)), None);
        assert_eq!(s.feed(b"GET /a HTTP/1.1\r\n\r\n"), None);
        assert_eq!(s.feed(b"\x94\x93 /\x94 GET /a/.../b HTTP/1.1\r\n\r\n"), Some("nemesiis-dots"));
        // Text that merely mentions such things is not a request either.
        assert_eq!(verdict(LAX, b"POST /a HTTP/1.1\r\n\r\nsee /a/.../b and C:\\Windows\\WinSxS\r\nnote: /x/.../y\r\n"), None);
    }

    #[test]
    fn long_lines() {
        // A request line too long to keep is refused, not waved through.
        let mut req = b"GET /".to_vec();
        req.resize(MAX_LINE + 100, b'a');
        req.extend_from_slice(b" HTTP/1.1\r\n\r\n");
        let mut s = Shield::new(LAX);
        assert_eq!(req.chunks(4096).find_map(|c| s.feed(c)), Some("line-too-long"));
        // A long body with no line ending is not, and what follows is seen.
        let mut req = b"POST /a HTTP/1.1\r\nContent-Length: 200000\r\n\r\n".to_vec();
        req.resize(req.len() + 200000, 0xfe);
        let mut s = Shield::new(LAX);
        assert_eq!(req.chunks(4096).find_map(|c| s.feed(c)), None);
        assert_eq!(s.feed(b"GET /ok HTTP/1.1\r\n\r\n"), None);
        let mut s = Shield::new(LAX);
        assert_eq!(req.chunks(4096).find_map(|c| s.feed(c)), None);
        assert_eq!(s.feed(b"GET /a/.../b HTTP/1.1\r\n\r\n"), Some("nemesiis-dots"));
        let mut s = Shield::new(LAX);
        assert_eq!(req.chunks(4096).find_map(|c| s.feed(c)), None);
        assert_eq!(s.feed(b"\r\nGET /a/.../b HTTP/1.1\r\n\r\n"), Some("nemesiis-dots"));
    }

    fn hello(alpn: &[&str], split_records: bool) -> Vec<u8> {
        let mut ext = Vec::new();
        ext.extend_from_slice(&[0, 0, 0, 6, 0, 4, 0, 0, 1, b'a']); // server name
        if !alpn.is_empty() {
            let list: Vec<u8> = alpn.iter().flat_map(|p| [&[p.len() as u8][..], p.as_bytes()].concat()).collect();
            ext.extend_from_slice(&[0, 16, 0, list.len() as u8 + 2, 0, list.len() as u8]);
            ext.extend_from_slice(&list);
        }
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.extend_from_slice(&[4, 1, 2, 3, 4]); // session id
        body.extend_from_slice(&[0, 2, 0x13, 1, 1, 0]); // suites, compression
        body.extend_from_slice(&[(ext.len() >> 8) as u8, ext.len() as u8]);
        body.extend_from_slice(&ext);
        let mut hs = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend_from_slice(&body);
        let parts: Vec<&[u8]> = if split_records { hs.chunks(20).collect() } else { vec![&hs] };
        parts.iter().flat_map(|p| [&[0x16, 3, 1, 0, p.len() as u8][..], p].concat()).collect()
    }

    #[test]
    fn http2() {
        // Cleartext HTTP/2 is always refused.
        assert_eq!(verdict(LAX, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), Some("h2c"));
        let no_h2 = Policy { tls: Tls::NoH2, strict: false };
        for split in [false, true] {
            assert_eq!(verdict(no_h2, &hello(&["h2", "http/1.1"], split)), Some("tls-h2"));
            assert_eq!(verdict(no_h2, &hello(&["http/1.1"], split)), None);
            assert_eq!(verdict(no_h2, &hello(&[], split)), None);
            assert_eq!(verdict(LAX, &hello(&["h2", "http/1.1"], split)), None);
        }
        assert_eq!(Shield::new(Policy { tls: Tls::Deny, strict: false }).feed(&hello(&["http/1.1"], false)), Some("tls"));
        // Once past the hello, the rest is ciphertext and is left alone.
        let mut s = Shield::new(no_h2);
        assert_eq!(s.feed(&hello(&["http/1.1"], false)), None);
        assert_eq!(s.feed(b"GET /a/.../b HTTP/1.1\r\n\r\n"), None);
        // Not a ClientHello at all.
        assert_eq!(Shield::new(no_h2).feed(&[0x16, 3, 1, 0, 4, 2, 0, 0, 0]), Some("tls-h2"));
    }

    #[test]
    fn events() {
        let mut out = Vec::new();
        event(&mut out, 5, "198.51.100.7".parse().ok(), "nemesiis-dots", 3600);
        event(&mut out, 6, "::ffff:198.51.100.8".parse().ok(), "h2c", 60);
        event(&mut out, 7, "2001:db8::1".parse().ok(), "h2c", 60);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\"t\":5,\"ev\":\"ban\",\"net\":\"198.51.100.7/32\",\"ip\":\"198.51.100.7\",\"why\":\"nemesiis-dots\",\"ttl\":3600}\n\
             {\"t\":6,\"ev\":\"ban\",\"net\":\"198.51.100.8/32\",\"ip\":\"198.51.100.8\",\"why\":\"h2c\",\"ttl\":60}\n\
             {\"t\":7,\"ev\":\"ban\",\"net\":\"2001:db8::1/128\",\"ip\":\"2001:db8::1\",\"why\":\"h2c\",\"ttl\":60}\n"
        );
    }
}
