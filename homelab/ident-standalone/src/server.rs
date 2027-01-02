use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime};

use http::{Request, Response, StatusCode};
use ident_base::UnixTime;
use ident_host::Event;
use ident_tls::rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::wire::{ReadError, read_request, write_response};

pub trait Answers: Send {
    fn handle(&mut self, request: &Request<Vec<u8>>, now: UnixTime) -> Response<Vec<u8>>;

    fn rest(&mut self) {}
}

const READ_TIMEOUT: Duration = Duration::from_secs(10);

#[expect(
    clippy::disallowed_methods,
    reason = "this host is a shell: it is where the OS clock is read"
)]
pub fn now() -> UnixTime {
    UnixTime::from(SystemTime::now())
}

fn log(sink: &Mutex<impl Write>, line: &str) {
    let _ = writeln!(
        sink.lock().unwrap_or_else(PoisonError::into_inner),
        "{line}"
    );
}

pub(crate) fn bare(status: StatusCode) -> Response<Vec<u8>> {
    let mut response = Response::new(Vec::new());
    *response.status_mut() = status;
    response
}

trait Finish: Read + Write {
    fn finish(&mut self) {}
}

impl Finish for TcpStream {}

impl Finish for StreamOwned<ServerConnection, TcpStream> {
    fn finish(&mut self) {
        self.conn.send_close_notify();
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut self.sock) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = self.sock.flush();
    }
}

fn connection(
    mut stream: impl Finish,
    host: &Mutex<impl Answers>,
    sink: &Mutex<impl Write>,
) -> io::Result<()> {
    let response = match read_request(&mut stream) {
        Ok(request) => {
            let mut host = host.lock().unwrap_or_else(PoisonError::into_inner);
            host.handle(&request, now())
        }
        Err(ReadError::Closed) => return Ok(()),
        Err(ReadError::Io(e)) => {
            log(sink, &format!("read: {e}"));
            return Ok(());
        }
        Err(ReadError::HeadTooLarge) => bare(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE),
        Err(ReadError::BodyTooLarge) => bare(StatusCode::PAYLOAD_TOO_LARGE),
        Err(ReadError::Unsupported) => bare(StatusCode::NOT_IMPLEMENTED),
        Err(ReadError::Malformed) => bare(StatusCode::BAD_REQUEST),
    };
    let event = Event::unserved(response.status().as_u16());
    log(sink, &event.line());
    let written = write_response(&mut stream, &response);
    stream.finish();
    drop(stream);
    host.lock().unwrap_or_else(PoisonError::into_inner).rest();
    written
}

pub fn serve<W: Write + Send>(
    listener: &TcpListener,
    host: &Mutex<impl Answers>,
    sink: &Mutex<W>,
) -> io::Result<()> {
    let never = AtomicBool::new(false);
    serve_until(listener, host, sink, &never)
}

/// Serves HTTPS connections using `ident-tls` until interrupted.
pub fn serve_tls<W: Write + Send>(
    listener: &TcpListener,
    tls: Arc<ServerConfig>,
    host: &Mutex<impl Answers>,
    sink: &Mutex<W>,
) -> io::Result<()> {
    let never = AtomicBool::new(false);
    serve_tls_until(listener, tls, host, sink, &never)
}

/// Serves incoming connections until `stop` is observed `true` after an accept.
pub fn serve_until<W: Write + Send>(
    listener: &TcpListener,
    host: &Mutex<impl Answers>,
    sink: &Mutex<W>,
    stop: &AtomicBool,
) -> io::Result<()> {
    thread::scope(|scope| {
        for stream in listener.incoming() {
            let stream = stream?;
            if stop.load(Ordering::Acquire) {
                break;
            }
            scope.spawn(move || {
                let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
                if let Err(e) = connection(stream, host, sink) {
                    log(sink, &format!("connection: {e}"));
                }
            });
        }
        Ok(())
    })
}

/// Serves incoming HTTPS connections until `stop` is observed `true` after an accept.
pub fn serve_tls_until<W: Write + Send>(
    listener: &TcpListener,
    tls: Arc<ServerConfig>,
    host: &Mutex<impl Answers>,
    sink: &Mutex<W>,
    stop: &AtomicBool,
) -> io::Result<()> {
    thread::scope(|scope| {
        for stream in listener.incoming() {
            let stream = stream?;
            if stop.load(Ordering::Acquire) {
                break;
            }
            let tls = Arc::clone(&tls);
            scope.spawn(move || {
                let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
                let _ = stream.set_write_timeout(Some(READ_TIMEOUT));
                match ident_tls::accept_tls(stream, tls) {
                    Ok(tls_stream) => {
                        if let Err(e) = connection(tls_stream, host, sink) {
                            log(sink, &format!("connection: {e}"));
                        }
                    }
                    Err(e) => {
                        log(sink, &format!("tls: {e}"));
                    }
                }
            });
        }
        Ok(())
    })
}
