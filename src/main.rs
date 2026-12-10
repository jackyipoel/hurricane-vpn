//! HURRICANE VPN core engine.
//!
//! A fast SOCKS5 proxy written in Rust. Two modes, same binary:
//!   * CLIENT mode (default): listens locally (127.0.0.1:1080) for the
//!     HURRICANE VPN browser extension and chains every connection to a
//!     remote HURRICANE server (--upstream). Your traffic exits from the
//!     server's IP address, exactly like a VPN for browser traffic.
//!   * SERVER mode: run it on any VPS with --listen 0.0.0.0:1080 --auth
//!     user:pass and it becomes your own private VPN exit node.
//!
//! With --key <password> on BOTH ends, the client<->server link is wrapped
//! in XChaCha20-Poly1305 authenticated encryption (session keys derived
//! from the password plus fresh random salts per connection), so the
//! tunnel itself is private even on untrusted networks.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

// ---------------------------------------------------------------- config

#[derive(Clone, Default)]
struct Config {
    listen: String,
    upstream: Option<String>,
    upstream_user: Option<String>,
    upstream_pass: Option<String>,
    auth: Option<(String, String)>,
    key: Option<String>,
}

fn parse_args() -> Config {
    let mut cfg = Config {
        listen: "127.0.0.1:1080".to_string(),
        ..Default::default()
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let next = |i: &mut usize| -> String {
            *i += 1;
            args.get(*i).cloned().unwrap_or_default()
        };
        match args[i].as_str() {
            "--listen" => cfg.listen = next(&mut i),
            "--upstream" => cfg.upstream = Some(next(&mut i)),
            "--upstream-user" => cfg.upstream_user = Some(next(&mut i)),
            "--upstream-pass" => cfg.upstream_pass = Some(next(&mut i)),
            "--key" => cfg.key = Some(next(&mut i)),
            "--auth" => {
                let v = next(&mut i);
                if let Some((u, p)) = v.split_once(':') {
                    cfg.auth = Some((u.to_string(), p.to_string()));
                }
            }
            "--help" | "-h" => {
                println!(
                    "HURRICANE VPN core 0.2.0\n\n\
                     USAGE:\n  hurricane-vpn [OPTIONS]\n\n\
                     OPTIONS:\n  \
                     --listen <addr>        Listen address (default 127.0.0.1:1080)\n  \
                     --upstream <host:port> Remote HURRICANE server to chain to (client mode)\n  \
                     --upstream-user <user> Username for the remote server\n  \
                     --upstream-pass <pass> Password for the remote server\n  \
                     --auth <user:pass>     Require this login from clients (server mode)\n  \
                     --key <password>       Encrypt client<->server link (set the SAME key on both ends)\n  \
                     --help                 Show this help\n\n\
                     EXAMPLES:\n  \
                     Client:  hurricane-vpn --upstream vpn.example.com:1080 --upstream-user jack --upstream-pass secret --key kuncipribadi\n  \
                     Server:  hurricane-vpn --listen 0.0.0.0:1080 --auth jack:secret --key kuncipribadi"
                );
                std::process::exit(0);
            }
            other => eprintln!("[hurricane] unknown argument: {other} (try --help)"),
        }
        i += 1;
    }
    cfg
}

// ---------------------------------------------------------------- streams

/// A duplex byte stream that can be split into read/write halves for relaying.
trait Duplex: Read + Write + Send {
    fn split(self: Box<Self>) -> io::Result<(Box<dyn Read + Send>, Box<dyn Write + Send>)>;
}

impl Duplex for TcpStream {
    fn split(self: Box<Self>) -> io::Result<(Box<dyn Read + Send>, Box<dyn Write + Send>)> {
        let read_half = self.try_clone()?;
        Ok((Box::new(read_half), self as Box<dyn Write + Send>))
    }
}

/// Encrypted framing layer: [u32 BE length][XChaCha20-Poly1305 ciphertext]
/// Nonce = 16 zero bytes || u64 BE frame counter (unique per direction/key).
struct EncWriter {
    inner: TcpStream,
    cipher: XChaCha20Poly1305,
    counter: u64,
}

impl Write for EncWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // Encrypt in chunks so frames stay bounded.
        for chunk in buf.chunks(16 * 1024) {
            let mut nonce = [0u8; 24];
            nonce[16..].copy_from_slice(&self.counter.to_be_bytes());
            self.counter += 1;
            let ct = self
                .cipher
                .encrypt(XNonce::from_slice(&nonce), chunk)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "encrypt failed"))?;
            self.inner.write_all(&(ct.len() as u32).to_be_bytes())?;
            self.inner.write_all(&ct)?;
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct EncReader {
    inner: TcpStream,
    cipher: XChaCha20Poly1305,
    counter: u64,
    plain: Vec<u8>,
    pos: usize,
}

impl Read for EncReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.plain.len() {
            // Read one frame.
            let mut len_buf = [0u8; 4];
            match self.inner.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(e),
            }
            let len = u32::from_be_bytes(len_buf) as usize;
            if len > 1024 * 1024 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
            }
            let mut ct = vec![0u8; len];
            self.inner.read_exact(&mut ct)?;
            let mut nonce = [0u8; 24];
            nonce[16..].copy_from_slice(&self.counter.to_be_bytes());
            self.counter += 1;
            self.plain = self.cipher.decrypt(XNonce::from_slice(&nonce), ct.as_slice()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "decrypt failed (wrong --key?)")
            })?;
            self.pos = 0;
            if self.plain.is_empty() {
                return self.read(out);
            }
        }
        let n = std::cmp::min(out.len(), self.plain.len() - self.pos);
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

struct EncStream {
    reader: EncReader,
    writer: EncWriter,
}

impl Read for EncStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reader.read(buf)
    }
}
impl Write for EncStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}
impl Duplex for EncStream {
    fn split(self: Box<Self>) -> io::Result<(Box<dyn Read + Send>, Box<dyn Write + Send>)> {
        Ok((Box::new(self.reader), Box::new(self.writer)))
    }
}

fn derive_key(password: &str, salt_c: &[u8], salt_s: &[u8], label: &str) -> XChaCha20Poly1305 {
    let mut h = Sha256::new();
    h.update(b"hurricane-vpn-v2:");
    h.update(password.as_bytes());
    h.update(salt_c);
    h.update(salt_s);
    h.update(label.as_bytes());
    XChaCha20Poly1305::new(Key::from_slice(&h.finalize()))
}

/// Wrap a TCP stream in the encrypted layer. `is_client` picks key directions.
fn wrap_encrypted(mut stream: TcpStream, password: &str, is_client: bool) -> io::Result<EncStream> {
    let mut my_salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut my_salt);
    stream.write_all(&my_salt)?;
    let mut peer_salt = [0u8; 16];
    stream.read_exact(&mut peer_salt)?;
    let (salt_c, salt_s) = if is_client {
        (my_salt, peer_salt)
    } else {
        (peer_salt, my_salt)
    };
    let c2s = derive_key(password, &salt_c, &salt_s, "c2s");
    let s2c = derive_key(password, &salt_c, &salt_s, "s2c");
    let (write_cipher, read_cipher) = if is_client { (c2s, s2c) } else { (s2c, c2s) };
    Ok(EncStream {
        reader: EncReader {
            inner: stream.try_clone()?,
            cipher: read_cipher,
            counter: 0,
            plain: Vec::new(),
            pos: 0,
        },
        writer: EncWriter {
            inner: stream,
            cipher: write_cipher,
            counter: 0,
        },
    })
}

// ---------------------------------------------------------------- socks5

fn read_exact<R: Read>(stream: &mut R, n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

struct Target {
    host: String,
    port: u16,
    raw: Vec<u8>,
}

fn read_target<R: Read>(stream: &mut R) -> io::Result<Target> {
    let atyp = read_exact(stream, 1)?[0];
    let (host, mut raw) = match atyp {
        0x01 => {
            let b = read_exact(stream, 4)?;
            (
                format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
                vec![atyp, b[0], b[1], b[2], b[3]],
            )
        }
        0x03 => {
            let len = read_exact(stream, 1)?[0] as usize;
            let b = read_exact(stream, len)?;
            let host = String::from_utf8_lossy(&b).into_owned();
            let mut raw = vec![atyp, len as u8];
            raw.extend_from_slice(&b);
            (host, raw)
        }
        0x04 => {
            let b = read_exact(stream, 16)?;
            let mut parts = Vec::new();
            for i in (0..16).step_by(2) {
                parts.push(format!("{:x}", ((b[i] as u16) << 8) | b[i + 1] as u16));
            }
            let mut raw = vec![atyp];
            raw.extend_from_slice(&b);
            (parts.join(":"), raw)
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported address type")),
    };
    let p = read_exact(stream, 2)?;
    let port = ((p[0] as u16) << 8) | p[1] as u16;
    raw.extend_from_slice(&p);
    Ok(Target { host, port, raw })
}

fn handle_client(mut client: Box<dyn Duplex>, cfg: &Config) -> io::Result<()> {
    // ---- Greeting ----
    let head = read_exact(&mut client, 2)?;
    if head[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not SOCKS5"));
    }
    let methods = read_exact(&mut client, head[1] as usize)?;
    if cfg.auth.is_some() {
        if !methods.contains(&0x02) {
            client.write_all(&[0x05, 0xFF])?;
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "login required"));
        }
        client.write_all(&[0x05, 0x02])?;
        let ver = read_exact(&mut client, 1)?[0];
        if ver != 0x01 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad auth version"));
        }
        let ulen = read_exact(&mut client, 1)?[0] as usize;
        let user = String::from_utf8_lossy(&read_exact(&mut client, ulen)?).into_owned();
        let plen = read_exact(&mut client, 1)?[0] as usize;
        let pass = String::from_utf8_lossy(&read_exact(&mut client, plen)?).into_owned();
        let (want_u, want_p) = cfg.auth.as_ref().unwrap();
        if &user != want_u || &pass != want_p {
            client.write_all(&[0x01, 0x01])?;
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "wrong login"));
        }
        client.write_all(&[0x01, 0x00])?;
    } else {
        client.write_all(&[0x05, 0x00])?;
    }

    // ---- Request ----
    let req = read_exact(&mut client, 3)?;
    if req[1] != 0x01 {
        client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
        return Err(io::Error::new(io::ErrorKind::Unsupported, "only CONNECT supported"));
    }
    let target = read_target(&mut client)?;
    println!("[hurricane] CONNECT {}:{}", target.host, target.port);

    let remote = match &cfg.upstream {
        Some(up) => connect_via_upstream(up, cfg, &target),
        None => connect_direct(&target).map(|s| Box::new(s) as Box<dyn Duplex>),
    };
    let remote = match remote {
        Ok(r) => r,
        Err(e) => {
            client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
            return Err(e);
        }
    };
    client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
    relay(client, remote);
    Ok(())
}

fn connect_direct(target: &Target) -> io::Result<TcpStream> {
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "no address");
    for addr in (target.host.as_str(), target.port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(15)) {
            Ok(s) => {
                s.set_nodelay(true).ok();
                return Ok(s);
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn connect_via_upstream(upstream: &str, cfg: &Config, target: &Target) -> io::Result<Box<dyn Duplex>> {
    let tcp = TcpStream::connect(upstream)?;
    tcp.set_nodelay(true).ok();
    tcp.set_read_timeout(Some(Duration::from_secs(20))).ok();
    // Optional encryption layer first, SOCKS5 runs inside it.
    let mut up: Box<dyn Duplex> = match &cfg.key {
        Some(password) => Box::new(wrap_encrypted(tcp, password, true)?),
        None => Box::new(tcp),
    };
    if cfg.upstream_user.is_some() {
        up.write_all(&[0x05, 0x02, 0x00, 0x02])?;
    } else {
        up.write_all(&[0x05, 0x01, 0x00])?;
    }
    let resp = read_exact(&mut up, 2)?;
    if resp[0] != 0x05 || resp[1] == 0xFF {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "upstream refused auth"));
    }
    if resp[1] == 0x02 {
        let user = cfg.upstream_user.as_deref().unwrap_or("");
        let pass = cfg.upstream_pass.as_deref().unwrap_or("");
        let mut msg = vec![0x01, user.len() as u8];
        msg.extend_from_slice(user.as_bytes());
        msg.push(pass.len() as u8);
        msg.extend_from_slice(pass.as_bytes());
        up.write_all(&msg)?;
        let auth_resp = read_exact(&mut up, 2)?;
        if auth_resp[1] != 0x00 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "upstream login failed"));
        }
    }
    let mut req = vec![0x05, 0x01, 0x00];
    req.extend_from_slice(&target.raw);
    up.write_all(&req)?;
    let head = read_exact(&mut up, 3)?;
    if head[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("upstream connect failed (rep={})", head[1]),
        ));
    }
    let _ = read_target(&mut up)?;
    Ok(up)
}

fn relay(a: Box<dyn Duplex>, b: Box<dyn Duplex>) {
    let (mut a_read, mut a_write) = match a.split() {
        Ok(x) => x,
        Err(_) => return,
    };
    let (mut b_read, mut b_write) = match b.split() {
        Ok(x) => x,
        Err(_) => return,
    };
    let t = thread::spawn(move || {
        let _ = io::copy(&mut a_read, &mut b_write);
        let _ = b_write.flush();
    });
    let _ = io::copy(&mut b_read, &mut a_write);
    let _ = a_write.flush();
    let _ = t.join();
}

// ---------------------------------------------------------------- main

fn main() -> io::Result<()> {
    let cfg = Arc::new(parse_args());
    let listener = TcpListener::bind(&cfg.listen)?;
    println!("==================================================");
    println!("  HURRICANE VPN core 0.2.0 (Rust)");
    println!("  Listening on {}", cfg.listen);
    match &cfg.upstream {
        Some(up) => println!("  Mode: CLIENT -> upstream server {up}"),
        None if cfg.auth.is_some() => println!("  Mode: SERVER (login required)"),
        None => println!("  Mode: LOCAL proxy (no upstream, IP unchanged)"),
    }
    if cfg.key.is_some() {
        println!("  Encryption: ON (XChaCha20-Poly1305)");
    }
    println!("==================================================");
    for stream in listener.incoming() {
        match stream {
            Ok(tcp) => {
                tcp.set_nodelay(true).ok();
                let cfg = Arc::clone(&cfg);
                thread::spawn(move || {
                    // In server mode with --key, clients must speak the
                    // encrypted layer first. In client/local mode the
                    // browser extension speaks plain SOCKS5 locally.
                    let client: io::Result<Box<dyn Duplex>> =
                        if cfg.upstream.is_none() {
                            match &cfg.key {
                                Some(password) => {
                                    wrap_encrypted(tcp, password, false)
                                        .map(|s| Box::new(s) as Box<dyn Duplex>)
                                }
                                None => Ok(Box::new(tcp) as Box<dyn Duplex>),
                            }
                        } else {
                            Ok(Box::new(tcp) as Box<dyn Duplex>)
                        };
                    match client {
                        Ok(c) => {
                            if let Err(e) = handle_client(c, &cfg) {
                                eprintln!("[hurricane] connection closed: {e}");
                            }
                        }
                        Err(e) => eprintln!("[hurricane] handshake failed: {e}"),
                    }
                });
            }
            Err(e) => eprintln!("[hurricane] accept error: {e}"),
        }
    }
    Ok(())
}
