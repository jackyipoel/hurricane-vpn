//! HURRICANE VPN core engine.
//!
//! A fast, dependency-free SOCKS5 proxy written in pure Rust (std only).
//! Two modes, same binary:
//!   * CLIENT mode (default): listens locally (127.0.0.1:1080) for the
//!     HURRICANE VPN browser extension and chains every connection to a
//!     remote HURRICANE server (--upstream). Your traffic exits from the
//!     server's IP address, exactly like a VPN for browser traffic.
//!   * SERVER mode: run it on any VPS with --listen 0.0.0.0:1080 --auth
//!     user:pass and it becomes your own private VPN exit node.
//!
//! Without --upstream it acts as a plain local SOCKS5 proxy (no IP change).

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Clone, Default)]
struct Config {
    listen: String,
    upstream: Option<String>,
    upstream_user: Option<String>,
    upstream_pass: Option<String>,
    auth: Option<(String, String)>,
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
            "--auth" => {
                let v = next(&mut i);
                if let Some((u, p)) = v.split_once(':') {
                    cfg.auth = Some((u.to_string(), p.to_string()));
                }
            }
            "--help" | "-h" => {
                println!(
                    "HURRICANE VPN core 0.1.0\n\n\
                     USAGE:\n  hurricane-vpn [OPTIONS]\n\n\
                     OPTIONS:\n  \
                     --listen <addr>        Listen address (default 127.0.0.1:1080)\n  \
                     --upstream <host:port> Remote HURRICANE server to chain to (client mode)\n  \
                     --upstream-user <user> Username for the remote server\n  \
                     --upstream-pass <pass> Password for the remote server\n  \
                     --auth <user:pass>     Require this login from clients (server mode)\n  \
                     --help                 Show this help\n\n\
                     EXAMPLES:\n  \
                     Client:  hurricane-vpn --upstream vpn.example.com:1080 --upstream-user jack --upstream-pass secret\n  \
                     Server:  hurricane-vpn --listen 0.0.0.0:1080 --auth jack:secret"
                );
                std::process::exit(0);
            }
            other => eprintln!("[hurricane] unknown argument: {other} (try --help)"),
        }
        i += 1;
    }
    cfg
}

fn main() -> io::Result<()> {
    let cfg = Arc::new(parse_args());
    let listener = TcpListener::bind(&cfg.listen)?;
    println!("==================================================");
    println!("  HURRICANE VPN core 0.1.0 (Rust)");
    println!("  Listening on {}", cfg.listen);
    match &cfg.upstream {
        Some(up) => println!("  Mode: CLIENT -> upstream server {up}"),
        None if cfg.auth.is_some() => println!("  Mode: SERVER (login required)"),
        None => println!("  Mode: LOCAL proxy (no upstream, IP unchanged)"),
    }
    println!("==================================================");
    for stream in listener.incoming() {
        match stream {
            Ok(client) => {
                let cfg = Arc::clone(&cfg);
                thread::spawn(move || {
                    if let Err(e) = handle_client(client, &cfg) {
                        eprintln!("[hurricane] connection closed: {e}");
                    }
                });
            }
            Err(e) => eprintln!("[hurricane] accept error: {e}"),
        }
    }
    Ok(())
}

/// Read exactly n bytes.
fn read_exact(stream: &mut TcpStream, n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

/// Target parsed from a SOCKS5 request. `raw` keeps the original
/// ATYP+ADDR+PORT bytes so they can be forwarded to an upstream verbatim
/// (domain names stay unresolved locally -> no DNS leak).
struct Target {
    host: String,
    port: u16,
    raw: Vec<u8>,
}

fn read_target(stream: &mut TcpStream) -> io::Result<Target> {
    let atyp = read_exact(stream, 1)?[0];
    let (host, mut raw) = match atyp {
        0x01 => {
            let b = read_exact(stream, 4)?;
            (format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]), vec![atyp, b[0], b[1], b[2], b[3]])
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

fn handle_client(mut client: TcpStream, cfg: &Config) -> io::Result<()> {
    client.set_nodelay(true).ok();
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
        // Username/password sub-negotiation (RFC 1929)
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
    let req = read_exact(&mut client, 3)?; // VER, CMD, RSV
    if req[1] != 0x01 {
        // Only CONNECT is supported.
        client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])?;
        return Err(io::Error::new(io::ErrorKind::Unsupported, "only CONNECT supported"));
    }
    let target = read_target(&mut client)?;
    println!("[hurricane] CONNECT {}:{}", target.host, target.port);

    // ---- Connect (direct or via upstream server) ----
    let remote = match &cfg.upstream {
        Some(up) => connect_via_upstream(up, cfg, &target),
        None => connect_direct(&target),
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

fn connect_via_upstream(upstream: &str, cfg: &Config, target: &Target) -> io::Result<TcpStream> {
    let mut up = TcpStream::connect(upstream)?;
    up.set_nodelay(true).ok();
    up.set_read_timeout(Some(Duration::from_secs(20))).ok();
    // Greeting: offer no-auth, plus user/pass when we have credentials.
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
    // CONNECT request with the original target bytes (domain unresolved).
    let mut req = vec![0x05, 0x01, 0x00];
    req.extend_from_slice(&target.raw);
    up.write_all(&req)?;
    let head = read_exact(&mut up, 3)?; // VER, REP, RSV
    if head[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("upstream connect failed (rep={})", head[1]),
        ));
    }
    // Skip the bound-address part of the reply.
    let _ = read_target(&mut up)?;
    up.set_read_timeout(None).ok();
    Ok(up)
}

/// Copy bytes both ways until either side closes.
fn relay(a: TcpStream, b: TcpStream) {
    let a_read = match a.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let b_read = match b.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let t = thread::spawn(move || {
        let mut from = a_read;
        let mut to = b;
        let _ = io::copy(&mut from, &mut to);
        let _ = to.shutdown(Shutdown::Write);
    });
    let mut from = b_read;
    let mut to = a;
    let _ = io::copy(&mut from, &mut to);
    let _ = to.shutdown(Shutdown::Write);
    let _ = t.join();
}
