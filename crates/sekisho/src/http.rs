//! A small HTTP/1.1 server for local JSON services: one request per connection, with a time limit for the whole request.

use anyhow::{Context, Result, ensure};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::io::{Error, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const MAX_HEAD: usize = 32_768;
const MAX_BODY: usize = 5_000_000;
const MAX_CONNECTIONS: usize = 64;
const TIME: Duration = Duration::from_secs(10);

pub struct Request {
    pub method: String,
    pub path: String,
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: String,
}

impl Response {
    pub fn new(status: u16, content_type: &'static str, body: impl Into<String>) -> Self {
        Self { status, content_type, headers: Vec::new(), body: body.into() }
    }

    pub fn json(body: impl ToString) -> Self {
        Self::new(200, "application/json", body.to_string())
    }
}

pub type Tls = Arc<rustls::ServerConfig>;

pub fn tls(certificate: &Path, key: &Path) -> Result<Tls> {
    let chain = CertificateDer::pem_file_iter(certificate).and_then(Iterator::collect::<Result<Vec<_>, _>>);
    let chain = chain.map_err(|e| anyhow::anyhow!("cannot read {}: {e}", certificate.display()))?;
    ensure!(!chain.is_empty(), "{} holds no certificate", certificate.display());
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| anyhow::anyhow!("cannot read {}: {e}", key.display()))?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .context("the certificate and the key do not fit")?;
    Ok(Arc::new(config))
}

/// Beyond this machine only with TLS: requests are signed, but their content would be readable.
pub fn bind(address: SocketAddr, tls: bool) -> Result<TcpListener> {
    ensure!(tls || address.ip().is_loopback(), "{address} is reachable from other machines, which needs --tls-cert and --tls-key");
    TcpListener::bind(address).with_context(|| format!("cannot listen on {address}"))
}

/// Serves until the program ends.
pub fn serve(listener: &TcpListener, tls: Option<Tls>, handler: impl Fn(Request) -> Response + Send + Sync + 'static) {
    let (handler, open) = (Arc::new(handler), Arc::new(AtomicUsize::new(0)));
    for stream in listener.incoming().flatten() {
        if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
            open.fetch_sub(1, Ordering::SeqCst);
            continue; // a client that gets no answer must refuse the action
        }
        let (handler, open, tls) = (handler.clone(), open.clone(), tls.clone());
        std::thread::spawn(move || {
            struct Done(Arc<AtomicUsize>);
            impl Drop for Done {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            let _done = Done(open);
            let _ = one(stream, tls, &*handler); // the client has gone; nothing to do
        });
    }
}

pub fn one(stream: TcpStream, tls: Option<Tls>, handler: &dyn Fn(Request) -> Response) -> std::io::Result<()> {
    let mut stream = Timed { stream, end: Instant::now() + TIME };
    match tls {
        None => exchange(&mut stream, handler),
        Some(config) => {
            let session = rustls::ServerConnection::new(config).map_err(Error::other)?;
            let mut secure = rustls::StreamOwned::new(session, stream);
            exchange(&mut secure, handler)?;
            secure.conn.send_close_notify();
            secure.flush()
        }
    }
}

/// Every read and write counts against one deadline, so a client that sends a byte now and then does not hold a thread.
struct Timed {
    stream: TcpStream,
    end: Instant,
}

impl Timed {
    fn left(&self) -> std::io::Result<Duration> {
        Some(self.end.saturating_duration_since(Instant::now())).filter(|d| !d.is_zero()).ok_or_else(|| std::io::ErrorKind::TimedOut.into())
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        // Not the shared deadline: the handler may have taken longer than the client had for its request.
        self.stream.set_write_timeout(Some(TIME))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

fn exchange(stream: &mut (impl Read + Write), handler: &dyn Fn(Request) -> Response) -> std::io::Result<()> {
    let answer = match read(stream)? {
        Ok(request) => handler(request),
        Err(status) => Response::new(status, "text/plain", ""),
    };
    let mut head =
        format!("HTTP/1.1 {} -\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n", answer.status, answer.content_type, answer.body.len());
    for (name, value) in &answer.headers {
        head += &format!("{name}: {}\r\n", value.replace(['\r', '\n'], " "));
    }
    stream.write_all((head + "\r\n" + &answer.body).as_bytes())?;
    stream.flush()
}

/// The inner error is a status for the client.
fn read(stream: &mut (impl Read + Write)) -> std::io::Result<Result<Request, u16>> {
    let (mut data, mut chunk) = (Vec::new(), [0u8; 8192]);
    let split = loop {
        if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        if data.len() > MAX_HEAD {
            return Ok(Err(431));
        }
        match stream.read(&mut chunk)? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => data.extend_from_slice(&chunk[..n]),
        }
    };
    let mut body = data.split_off(split + 4);
    let Ok(head) = std::str::from_utf8(&data[..split]) else { return Ok(Err(400)) };
    let mut lines = head.split("\r\n");
    let [method, path, "HTTP/1.1" | "HTTP/1.0"] = lines.next().unwrap_or_default().split(' ').collect::<Vec<_>>()[..] else { return Ok(Err(400)) };
    let headers: Option<Vec<_>> = lines.map(|line| line.split_once(':').map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string()))).collect();
    let Some(headers) = headers else { return Ok(Err(400)) };
    let mut request = Request { method: method.into(), path: path.into(), headers, body: Vec::new() };
    if request.header("transfer-encoding").is_some() {
        return Ok(Err(411));
    }
    let lengths: Vec<_> = request.headers.iter().filter(|(k, _)| k == "content-length").collect();
    let length = match lengths[..] {
        [] => 0,
        [(_, one)] if !one.is_empty() && one.bytes().all(|b| b.is_ascii_digit()) => one.parse().unwrap_or(usize::MAX),
        _ => return Ok(Err(400)),
    };
    if length > MAX_BODY {
        return Ok(Err(413));
    }
    if request.header("expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    }
    while body.len() < length {
        match stream.read(&mut chunk)? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(length);
    request.body = body;
    Ok(Ok(request))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Shutdown;

    #[test]
    fn requests_are_read_whole_or_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || serve(&listener, None, |r| Response::json(format!("{} {} {}", r.method, r.path, String::from_utf8_lossy(&r.body)))));
        let send = |text: &str| {
            let mut s = TcpStream::connect(address).unwrap();
            s.write_all(text.as_bytes()).unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut answer = String::new();
            let _ = s.read_to_string(&mut answer);
            answer
        };
        assert!(send("POST /a HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi").ends_with("\r\n\r\nPOST /a hi"));
        assert!(send("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhi").is_empty(), "half a body is not a request");
        for (bad, status) in [
            ("POST / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nhi", 400),
            ("POST / HTTP/1.1\r\nContent-Length: +2\r\n\r\nhi", 400),
            ("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 411),
            ("POST / HTTP/1.1\r\nContent-Length: 99999999999\r\n\r\n", 413),
            ("nonsense\r\n\r\n", 400),
        ] {
            assert!(send(bad).starts_with(&format!("HTTP/1.1 {status} ")), "{bad}");
        }
        assert!(bind("0.0.0.0:0".parse().unwrap(), false).is_err());
    }

    #[test]
    fn a_slow_client_runs_out_of_time() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut stream = Timed { stream: listener.accept().unwrap().0, end: Instant::now() + Duration::from_millis(300) };
        let feeder = std::thread::spawn(move || {
            while client.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let begun = Instant::now();
        assert!(read(&mut stream).is_err() && begun.elapsed() < Duration::from_secs(3));
        drop(stream);
        feeder.join().unwrap();
    }
}
