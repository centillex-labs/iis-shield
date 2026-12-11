//! The proxy itself: Winsock overlapped I/O on completion ports.

use crate::shield::{self, Shield};
use crate::Config;
use std::ffi::c_void;
use std::net::{IpAddr, SocketAddr};
use std::os::windows::io::IntoRawSocket;
use std::ptr::{null, null_mut};
use std::sync::Arc;

type Socket = usize;
type Handle = *mut c_void;

const INVALID_SOCKET: Socket = !0;
const INVALID_HANDLE: Handle = !0usize as Handle;
const WSA_IO_PENDING: i32 = 997;
const WAIT_TIMEOUT: u32 = 258;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
const SOCK_STREAM: i32 = 1;
const IPPROTO_TCP: i32 = 6;
const TCP_NODELAY: i32 = 1;
const SOL_SOCKET: i32 = 0xffff;
const SO_LINGER: i32 = 0x0080;
const SO_UPDATE_CONNECT_CONTEXT: i32 = 0x7010;
const SD_SEND: i32 = 1;
const WSA_FLAG_OVERLAPPED: u32 = 1;
const SIO_GET_EXTENSION_FUNCTION_POINTER: u32 = 0xc800_0006;
/// WSAID_CONNECTEX
const CONNECTEX: [u8; 16] = [0xb9, 0x07, 0xa2, 0x25, 0xf3, 0xdd, 0x60, 0x46, 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e];

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u64,
    event: Handle,
}

#[repr(C)]
struct Entry {
    key: usize,
    overlapped: *mut Overlapped,
    /// The operation's NTSTATUS; 0 is success.
    internal: usize,
    bytes: u32,
}

#[repr(C)]
struct WsaBuf {
    len: u32,
    buf: *mut u8,
}

type ConnectEx = unsafe extern "system" fn(Socket, *const u8, i32, *const c_void, u32, *mut u32, *mut Overlapped) -> i32;

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSASocketW(af: i32, kind: i32, protocol: i32, info: *const c_void, group: u32, flags: u32) -> Socket;
    fn WSAIoctl(s: Socket, code: u32, inbuf: *const c_void, inlen: u32, outbuf: *mut c_void, outlen: u32, returned: *mut u32, ov: *mut Overlapped, routine: *const c_void) -> i32;
    fn WSARecv(s: Socket, bufs: *mut WsaBuf, count: u32, received: *mut u32, flags: *mut u32, ov: *mut Overlapped, routine: *const c_void) -> i32;
    fn WSASend(s: Socket, bufs: *const WsaBuf, count: u32, sent: *mut u32, flags: u32, ov: *mut Overlapped, routine: *const c_void) -> i32;
    fn WSAGetLastError() -> i32;
    fn bind(s: Socket, name: *const u8, len: i32) -> i32;
    fn setsockopt(s: Socket, level: i32, name: i32, value: *const u8, len: i32) -> i32;
    fn shutdown(s: Socket, how: i32) -> i32;
    fn closesocket(s: Socket) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateIoCompletionPort(file: Handle, port: Handle, key: usize, threads: u32) -> Handle;
    fn GetQueuedCompletionStatusEx(port: Handle, entries: *mut Entry, count: u32, removed: *mut u32, timeout_ms: u32, alertable: i32) -> i32;
    fn PostQueuedCompletionStatus(port: Handle, bytes: u32, key: usize, ov: *mut Overlapped) -> i32;
    fn GetLastError() -> u32;
}

/// A sockaddr_in or sockaddr_in6 as Winsock lays them out.
fn sockaddr(addr: &SocketAddr) -> ([u8; 28], i32) {
    let mut out = [0u8; 28];
    out[2..4].copy_from_slice(&addr.port().to_be_bytes());
    match addr {
        SocketAddr::V4(a) => {
            out[..2].copy_from_slice(&AF_INET.to_ne_bytes());
            out[4..8].copy_from_slice(&a.ip().octets());
            (out, 16)
        }
        SocketAddr::V6(a) => {
            out[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
            out[8..24].copy_from_slice(&a.ip().octets());
            out[24..28].copy_from_slice(&a.scope_id().to_ne_bytes());
            (out, 28)
        }
    }
}

const BUF_SIZE: usize = 64 << 10;

/// Operations, which are also indexes into `Conn::ops`. A receive on side d
/// (0: client, 1: upstream) is RECV + d; the send of what side d sent is
/// SEND + d.
const RECV: usize = 0;
const SEND: usize = 2;
const CONNECT: usize = 4;

/// Completion key of a connection handed over by the accepting thread; the
/// overlapped pointer is then a `Box<Accepted>`.
const KEY_ACCEPTED: usize = 1;

struct Accepted {
    socket: Socket,
    peer: SocketAddr,
    upstream: SocketAddr,
}

/// One pending operation. The kernel gives back the address of `ov`, which
/// is also the address of this struct.
#[repr(C)]
struct Op {
    ov: Overlapped,
    conn: *mut Conn,
    kind: usize,
}

struct Conn {
    /// [client, upstream]
    socks: [Socket; 2],
    ops: [Op; 5],
    /// What side d sent, on its way to the other side.
    bufs: [Box<[u8]>; 2],
    len: [usize; 2],
    off: [usize; 2],
    eof: [bool; 2],
    /// Operations the kernel still holds. The connection is freed only when
    /// this is zero.
    pending: u32,
    closing: bool,
    last_active: u32,
    slot: usize,
    shield: Shield,
    peer: IpAddr,
}

struct Worker {
    port: Handle,
    cfg: Arc<Config>,
    connect_ex: ConnectEx,
    conns: Vec<*mut Conn>,
    free: Vec<usize>,
    tick: u32,
}

impl Worker {
    fn adopt(&mut self, a: Accepted) {
        let family = if a.upstream.is_ipv4() { AF_INET } else { AF_INET6 };
        let upstream = unsafe { WSASocketW(family as i32, SOCK_STREAM, IPPROTO_TCP, null(), 0, WSA_FLAG_OVERLAPPED) };
        // ConnectEx wants the socket bound first.
        let any: SocketAddr = if a.upstream.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
        let (local, local_len) = sockaddr(&any);
        let ready = upstream != INVALID_SOCKET
            && unsafe { bind(upstream, local.as_ptr(), local_len) } == 0
            && !unsafe { CreateIoCompletionPort(a.socket as Handle, self.port, 0, 0) }.is_null()
            && !unsafe { CreateIoCompletionPort(upstream as Handle, self.port, 0, 0) }.is_null();
        if !ready {
            eprintln!("iis-shield: upstream socket: error {}", unsafe { WSAGetLastError() });
            unsafe {
                closesocket(a.socket);
                if upstream != INVALID_SOCKET {
                    closesocket(upstream);
                }
            }
            return;
        }
        let slot = self.free.pop().unwrap_or_else(|| {
            self.conns.push(null_mut());
            self.conns.len() - 1
        });
        let op = |kind| Op { ov: Overlapped { internal: 0, internal_high: 0, offset: 0, event: null_mut() }, conn: null_mut(), kind };
        let c = Box::into_raw(Box::new(Conn {
            socks: [a.socket, upstream],
            ops: [op(0), op(1), op(2), op(3), op(4)],
            bufs: [vec![0; BUF_SIZE].into_boxed_slice(), vec![0; BUF_SIZE].into_boxed_slice()],
            len: [0; 2],
            off: [0; 2],
            eof: [false; 2],
            pending: 0,
            closing: false,
            last_active: self.tick,
            slot,
            shield: Shield::new(self.cfg.policy),
            peer: a.peer.ip(),
        }));
        self.conns[slot] = c;
        let conn = unsafe { &mut *c };
        for op in &mut conn.ops {
            op.conn = c;
        }
        let (name, len) = sockaddr(&a.upstream);
        let ok = unsafe { (self.connect_ex)(upstream, name.as_ptr(), len, null(), 0, null_mut(), &mut conn.ops[CONNECT].ov) };
        self.started(c, ok != 0);
    }

    /// Account for an operation just issued: it completes through the port
    /// whether it finished at once or is pending. Anything else is an error.
    fn started(&mut self, c: *mut Conn, ok: bool) -> bool {
        let issued = ok || unsafe { WSAGetLastError() } == WSA_IO_PENDING;
        if issued {
            unsafe { (*c).pending += 1 };
        } else {
            // Frees the connection if nothing else is pending.
            self.abort(c, false);
        }
        issued
    }

    fn recv(&mut self, c: *mut Conn, d: usize) -> bool {
        let conn = unsafe { &mut *c };
        conn.ops[RECV + d].ov = Overlapped { internal: 0, internal_high: 0, offset: 0, event: null_mut() };
        let mut buf = WsaBuf { len: BUF_SIZE as u32, buf: conn.bufs[d].as_mut_ptr() };
        let mut flags = 0u32;
        let rc = unsafe { WSARecv(conn.socks[d], &mut buf, 1, null_mut(), &mut flags, &mut conn.ops[RECV + d].ov, null()) };
        self.started(c, rc == 0)
    }

    /// Send what is left of side d's buffer to the other side.
    fn send(&mut self, c: *mut Conn, d: usize) {
        let conn = unsafe { &mut *c };
        conn.ops[SEND + d].ov = Overlapped { internal: 0, internal_high: 0, offset: 0, event: null_mut() };
        let buf = WsaBuf { len: (conn.len[d] - conn.off[d]) as u32, buf: unsafe { conn.bufs[d].as_mut_ptr().add(conn.off[d]) } };
        let rc = unsafe { WSASend(conn.socks[1 - d], &buf, 1, null_mut(), 0, &mut conn.ops[SEND + d].ov, null()) };
        self.started(c, rc == 0);
    }

    /// Close both sockets, with a reset when `reset`. Operations still
    /// pending then complete with an error, and the last one frees the
    /// connection.
    fn abort(&mut self, c: *mut Conn, reset: bool) {
        let conn = unsafe { &mut *c };
        if !conn.closing {
            conn.closing = true;
            for s in conn.socks {
                if reset {
                    // struct linger { u_short l_onoff = 1; u_short l_linger = 0; }
                    let linger = [1u16, 0u16];
                    unsafe { setsockopt(s, SOL_SOCKET, SO_LINGER, linger.as_ptr().cast(), 4) };
                }
                unsafe { closesocket(s) };
            }
        }
        if conn.pending == 0 {
            self.conns[conn.slot] = null_mut();
            self.free.push(conn.slot);
            drop(unsafe { Box::from_raw(c) });
        }
    }

    fn refused(&self, peer: IpAddr, why: &str) {
        use std::io::Write;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
        let mut line = Vec::new();
        shield::event(&mut line, now, Some(peer), why, self.cfg.ban);
        match &self.cfg.log {
            Some(file) => drop(file.lock().map(|mut f| f.write_all(&line))),
            None => drop(std::io::stderr().write_all(&line)),
        }
    }

    fn completed(&mut self, op: *mut Op, ok: bool, bytes: usize) {
        let (c, kind) = unsafe { ((*op).conn, (*op).kind) };
        let conn = unsafe { &mut *c };
        conn.pending -= 1;
        if conn.closing || !ok {
            return self.abort(c, false);
        }
        conn.last_active = self.tick;
        match kind {
            CONNECT => {
                unsafe {
                    setsockopt(conn.socks[1], SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, null(), 0);
                    let one = 1i32;
                    for s in conn.socks {
                        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (&one as *const i32).cast(), 4);
                    }
                }
                if self.recv(c, 0) {
                    self.recv(c, 1);
                }
            }
            k if k < SEND => {
                let d = k - RECV;
                if bytes == 0 {
                    // End of stream from side d: pass it on, and finish once
                    // both sides have ended.
                    conn.eof[d] = true;
                    unsafe { shutdown(conn.socks[1 - d], SD_SEND) };
                    if conn.eof[1 - d] {
                        self.abort(c, false);
                    }
                    return;
                }
                if d == 0 && let Some(why) = conn.shield.feed(&conn.bufs[0][..bytes]) {
                    let peer = conn.peer;
                    self.refused(peer, why);
                    return self.abort(c, true);
                }
                conn.len[d] = bytes;
                conn.off[d] = 0;
                self.send(c, d);
            }
            k => {
                let d = k - SEND;
                conn.off[d] += bytes;
                if conn.off[d] < conn.len[d] {
                    self.send(c, d);
                } else {
                    self.recv(c, d);
                }
            }
        }
    }

    fn run(&mut self) {
        let mut entries: Vec<Entry> = (0..256).map(|_| Entry { key: 0, overlapped: null_mut(), internal: 0, bytes: 0 }).collect();
        let mut last_tick = std::time::Instant::now();
        loop {
            let mut n = 0u32;
            let ok = unsafe { GetQueuedCompletionStatusEx(self.port, entries.as_mut_ptr(), entries.len() as u32, &mut n, 1000, 0) };
            if ok == 0 {
                n = 0;
                let err = unsafe { GetLastError() };
                if err != WAIT_TIMEOUT {
                    eprintln!("iis-shield: completion port: error {err}");
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
            for e in &entries[..n as usize] {
                if e.key == KEY_ACCEPTED {
                    let accepted = unsafe { Box::from_raw(e.overlapped as *mut Accepted) };
                    self.adopt(*accepted);
                } else if !e.overlapped.is_null() {
                    self.completed(e.overlapped as *mut Op, e.internal == 0, e.bytes as usize);
                }
            }
            if last_tick.elapsed().as_secs() >= 1 {
                last_tick = std::time::Instant::now();
                self.tick += 1;
                let limit = self.cfg.idle_timeout;
                if limit > 0 {
                    for i in 0..self.conns.len() {
                        let c = self.conns[i];
                        if !c.is_null() && unsafe { !(*c).closing && self.tick - (*c).last_active > limit } {
                            self.abort(c, false);
                        }
                    }
                }
            }
        }
    }
}

struct Port(Handle);
unsafe impl Send for Port {}

pub fn run(cfg: Config) {
    let listener = std::net::TcpListener::bind(cfg.listen).unwrap_or_else(|e| crate::die(&format!("listen on {}: {e}", cfg.listen)));
    // ConnectEx is not exported by name; Winsock hands out its address.
    let connect_ex = unsafe {
        let s = WSASocketW(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP, null(), 0, WSA_FLAG_OVERLAPPED);
        let mut f: Option<ConnectEx> = None;
        let mut returned = 0u32;
        let rc = WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, CONNECTEX.as_ptr().cast(), 16, (&mut f as *mut Option<ConnectEx>).cast(), 8, &mut returned, null_mut(), null());
        closesocket(s);
        f.filter(|_| rc == 0).unwrap_or_else(|| crate::die("this system has no ConnectEx"))
    };
    let cfg = Arc::new(cfg);
    let ports: Vec<Port> = (0..cfg.threads)
        .map(|_| {
            let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE, null_mut(), 0, 1) };
            if port.is_null() {
                crate::die("cannot create a completion port");
            }
            let (cfg, mine) = (cfg.clone(), Port(port));
            std::thread::spawn(move || {
                let mine = mine;
                Worker { port: mine.0, cfg, connect_ex, conns: Vec::new(), free: Vec::new(), tick: 0 }.run()
            });
            Port(port)
        })
        .collect();
    eprintln!("iis-shield: {} -> {:?}, {} worker(s), tls {:?}{}", cfg.listen, cfg.upstreams, cfg.threads, cfg.policy.tls, if cfg.policy.strict { ", strict" } else { "" });
    let mut turn = 0usize;
    loop {
        match listener.accept() {
            Ok((stream, peer)) => {
                let accepted = Box::new(Accepted { socket: stream.into_raw_socket() as Socket, peer, upstream: cfg.upstreams[turn % cfg.upstreams.len()] });
                let raw = Box::into_raw(accepted);
                if unsafe { PostQueuedCompletionStatus(ports[turn % ports.len()].0, 0, KEY_ACCEPTED, raw.cast()) } == 0 {
                    let accepted = unsafe { Box::from_raw(raw) };
                    unsafe { closesocket(accepted.socket) };
                }
                turn = turn.wrapping_add(1);
            }
            Err(e) => {
                eprintln!("iis-shield: accept: {e}");
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }
}
