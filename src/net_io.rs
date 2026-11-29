use std::io::{self, IoSlice, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Abstract stream/connected-datagram connection equivalent to Go's `net.Conn`.
///
/// Crucially, `set_read_deadline` and `close` take `&self` and can be called concurrently
/// while another thread is blocked in `read`, immediately waking the blocked reader on both
/// macOS and Linux.
pub trait TransportConn: Send + Sync {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn write(&self, buf: &[u8]) -> io::Result<usize>;
    fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let total: usize = bufs.iter().map(|b| b.len()).sum();
        let mut flat = Vec::with_capacity(total);
        for b in bufs {
            flat.extend_from_slice(b);
        }
        self.write(&flat)
    }
    fn supports_vectored_writes(&self) -> bool {
        false
    }
    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()>;
    fn close(&self) -> io::Result<()>;
    fn local_addr(&self) -> Option<SocketAddr>;
    fn remote_addr(&self) -> Option<SocketAddr>;
}

/// Abstract unconnected datagram socket equivalent to Go's `net.PacketConn`.
pub trait TransportPacketConn: Send + Sync {
    fn read_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
    fn write_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize>;
    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()>;
    fn close(&self) -> io::Result<()>;
    fn local_addr(&self) -> io::Result<SocketAddr>;
}

/// Abstract stream listener equivalent to Go's `net.Listener`.
pub trait TransportListener: Send + Sync {
    fn accept(&self) -> io::Result<(Arc<dyn TransportConn>, SocketAddr)>;
    fn close(&self) -> io::Result<()>;
    fn local_addr(&self) -> io::Result<SocketAddr>;
}

/// Self-pipe wakeup primitive so concurrent `set_read_deadline` and `close` calls immediately
/// interrupt any in-flight `libc::poll` on macOS, Linux, and BSDs.
struct WakePipe {
    read_fd: RawFd,
    write_fd: RawFd,
}

impl WakePipe {
    fn new() -> io::Result<Self> {
        let mut fds = [0i32; 2];
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        set_nonblocking_and_cloexec(fds[0])?;
        set_nonblocking_and_cloexec(fds[1])?;
        Ok(Self {
            read_fd: fds[0],
            write_fd: fds[1],
        })
    }

    fn wake(&self) {
        let byte = [1u8];
        let _ = unsafe { libc::write(self.write_fd, byte.as_ptr().cast(), 1) };
    }

    fn drain(&self) {
        let mut buf = [0u8; 64];
        loop {
            let n = unsafe { libc::read(self.read_fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
        }
    }
}

impl Drop for WakePipe {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.read_fd);
            libc::close(self.write_fd);
        }
    }
}

fn set_nonblocking_and_cloexec(fd: RawFd) -> io::Result<()> {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd_flags = libc::fcntl(fd, libc::F_GETFD);
        if fd_flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
        }
    }
    Ok(())
}

pub fn net_closed_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "use of closed network connection",
    )
}

struct PollState {
    wake: WakePipe,
    closed: AtomicBool,
    read_deadline: Mutex<Option<Instant>>,
}

impl PollState {
    fn new() -> io::Result<Self> {
        Ok(Self {
            wake: WakePipe::new()?,
            closed: AtomicBool::new(false),
            read_deadline: Mutex::new(None),
        })
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) {
        *self.read_deadline.lock().unwrap() = deadline;
        self.wake.wake();
    }

    fn mark_closed(&self) -> bool {
        let was_closed = self.closed.swap(true, Ordering::SeqCst);
        self.wake.wake();
        was_closed
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn wait_readable(&self, fd: RawFd) -> io::Result<()> {
        loop {
            if self.is_closed() {
                return Err(net_closed_error());
            }
            let deadline = *self.read_deadline.lock().unwrap();
            let timeout_ms: libc::c_int = match deadline {
                None => -1,
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
                    }
                    let millis = dl.duration_since(now).as_millis();
                    millis.clamp(1, i32::MAX as u128) as libc::c_int
                }
            };
            let mut pfds = [
                libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.wake.read_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if pfds[1].revents != 0 {
                self.wake.drain();
            }
            if self.is_closed() {
                return Err(net_closed_error());
            }
            if rc == 0 {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
            }
            if pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)
                != 0
            {
                return Ok(());
            }
        }
    }

    fn wait_writable(&self, fd: RawFd) -> io::Result<()> {
        loop {
            if self.is_closed() {
                return Err(net_closed_error());
            }
            let mut pfds = [
                libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.wake.read_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if pfds[1].revents != 0 {
                self.wake.drain();
            }
            if self.is_closed() {
                return Err(net_closed_error());
            }
            if pfds[0].revents & (libc::POLLOUT | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)
                != 0
            {
                return Ok(());
            }
        }
    }
}

/// Non-blocking interruptible TCP `TransportConn` wrapper around `std::net::TcpStream`.
pub struct TcpTransportConn {
    stream: TcpStream,
    poll: PollState,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
}

impl TcpTransportConn {
    pub fn new(stream: TcpStream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        let _ = stream.set_nodelay(true);
        let local = stream.local_addr().ok();
        let remote = stream.peer_addr().ok();
        Ok(Self {
            stream,
            poll: PollState::new()?,
            local,
            remote,
        })
    }

    pub fn connect_timeout(addr: SocketAddr, timeout: std::time::Duration) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(&addr, timeout)?;
        Self::new(stream)
    }
}

impl TransportConn for TcpTransportConn {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.poll.is_closed() {
                return Err(net_closed_error());
            }
            if let Some(dl) = *self.poll.read_deadline.lock().unwrap()
                && Instant::now() >= dl
            {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
            }
            match (&self.stream).read(buf) {
                Ok(n) => {
                    if n == 0 && self.poll.is_closed() {
                        return Err(net_closed_error());
                    }
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.poll.wait_readable(self.stream.as_raw_fd())?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        let mut written = 0;
        while written < buf.len() {
            if self.poll.is_closed() {
                return Err(net_closed_error());
            }
            match (&self.stream).write(&buf[written..]) {
                Ok(0) => {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero bytes"));
                }
                Ok(n) => written += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.poll.wait_writable(self.stream.as_raw_fd())?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(written)
    }

    fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let total: usize = bufs.iter().map(|b| b.len()).sum();
        if total == 0 {
            return Ok(0);
        }
        let mut slice_idx = 0usize;
        let mut byte_offset = 0usize;
        let mut total_written = 0usize;
        while total_written < total {
            if self.poll.is_closed() {
                return Err(net_closed_error());
            }
            while slice_idx < bufs.len() && byte_offset >= bufs[slice_idx].len() {
                slice_idx += 1;
                byte_offset = 0;
            }
            let mut active: Vec<IoSlice<'_>> = Vec::with_capacity(bufs.len() - slice_idx);
            if byte_offset > 0 {
                active.push(IoSlice::new(&bufs[slice_idx][byte_offset..]));
                for s in &bufs[slice_idx + 1..] {
                    active.push(*s);
                }
            } else {
                active.extend_from_slice(&bufs[slice_idx..]);
            }
            match (&self.stream).write_vectored(&active) {
                Ok(0) => {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero bytes"));
                }
                Ok(mut n) => {
                    total_written += n;
                    while n > 0 && slice_idx < bufs.len() {
                        let rem = bufs[slice_idx].len() - byte_offset;
                        if n < rem {
                            byte_offset += n;
                            n = 0;
                        } else {
                            n -= rem;
                            slice_idx += 1;
                            byte_offset = 0;
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.poll.wait_writable(self.stream.as_raw_fd())?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(total_written)
    }

    fn supports_vectored_writes(&self) -> bool {
        true
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.poll.set_read_deadline(deadline);
        Ok(())
    }

    fn close(&self) -> io::Result<()> {
        self.poll.mark_closed();
        let _ = self.stream.shutdown(Shutdown::Both);
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote
    }
}

/// Connected UDP `TransportConn` wrapper around `std::net::UdpSocket`.
pub struct ConnectedUdpTransportConn {
    socket: UdpSocket,
    poll: PollState,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
}

impl ConnectedUdpTransportConn {
    pub fn new(socket: UdpSocket) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let local = socket.local_addr().ok();
        let remote = socket.peer_addr().ok();
        Ok(Self {
            socket,
            poll: PollState::new()?,
            local,
            remote,
        })
    }

    pub fn connect(remote: SocketAddr) -> io::Result<Self> {
        let bind_addr: SocketAddr = if remote.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let socket = UdpSocket::bind(bind_addr)?;
        socket.connect(remote)?;
        Self::new(socket)
    }
}

impl TransportConn for ConnectedUdpTransportConn {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.poll.is_closed() {
                return Err(net_closed_error());
            }
            if let Some(dl) = *self.poll.read_deadline.lock().unwrap()
                && Instant::now() >= dl
            {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
            }
            match self.socket.recv(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.poll.wait_readable(self.socket.as_raw_fd())?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        loop {
            if self.poll.is_closed() {
                return Err(net_closed_error());
            }
            match self.socket.send(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.poll.wait_writable(self.socket.as_raw_fd())?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.poll.set_read_deadline(deadline);
        Ok(())
    }

    fn close(&self) -> io::Result<()> {
        self.poll.mark_closed();
        Ok(())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote
    }
}

/// Unconnected UDP `TransportPacketConn` wrapper around `std::net::UdpSocket`.
pub struct UdpTransportPacketConn {
    socket: UdpSocket,
    poll: PollState,
    local: SocketAddr,
}

impl UdpTransportPacketConn {
    pub fn new(socket: UdpSocket) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let local = socket.local_addr()?;
        Ok(Self {
            socket,
            poll: PollState::new()?,
            local,
        })
    }

    pub fn bind(addr: impl ToSocketAddrs) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        Self::new(socket)
    }
}

impl TransportPacketConn for UdpTransportPacketConn {
    fn read_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            if self.poll.is_closed() {
                return Err(net_closed_error());
            }
            if let Some(dl) = *self.poll.read_deadline.lock().unwrap()
                && Instant::now() >= dl
            {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
            }
            match self.socket.recv_from(buf) {
                Ok(res) => return Ok(res),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.poll.wait_readable(self.socket.as_raw_fd())?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn write_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        loop {
            if self.poll.is_closed() {
                return Err(net_closed_error());
            }
            match self.socket.send_to(buf, target) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.poll.wait_writable(self.socket.as_raw_fd())?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.poll.set_read_deadline(deadline);
        Ok(())
    }

    fn close(&self) -> io::Result<()> {
        self.poll.mark_closed();
        Ok(())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

/// Interruptible TCP `TransportListener` wrapper around `std::net::TcpListener`.
pub struct TcpTransportListener {
    listener: TcpListener,
    poll: PollState,
    local: SocketAddr,
}

impl TcpTransportListener {
    pub fn new(listener: TcpListener) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        let local = listener.local_addr()?;
        Ok(Self {
            listener,
            poll: PollState::new()?,
            local,
        })
    }

    pub fn bind(addr: impl ToSocketAddrs) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        Self::new(listener)
    }
}

impl TransportListener for TcpTransportListener {
    fn accept(&self) -> io::Result<(Arc<dyn TransportConn>, SocketAddr)> {
        loop {
            if self.poll.is_closed() {
                return Err(net_closed_error());
            }
            match self.listener.accept() {
                Ok((stream, peer)) => {
                    let conn = TcpTransportConn::new(stream)?;
                    return Ok((Arc::new(conn), peer));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.poll.wait_readable(self.listener.as_raw_fd())?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn close(&self) -> io::Result<()> {
        self.poll.mark_closed();
        Ok(())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}
