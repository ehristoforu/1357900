use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

#[cfg(unix)]
pub fn estimate_hop_distance(host: &str, port: u16, probe_timeout: Duration) -> Option<u8> {
    use std::os::fd::AsRawFd;

    use std::net::ToSocketAddrs;

    let addr = (host, port).to_socket_addrs().ok()?.find(|a| a.is_ipv4())?;
    for ttl in 1u32..=24 {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .ok()?;
        if socket.set_ttl(ttl).is_err() {
            return None;
        }
        let _ = socket.set_nonblocking(true);
        let target: socket2::SockAddr = addr.into();
        let connect_error = socket.connect(&target).err();
        let immediate = match connect_error {
            None => return Some(ttl as u8),
            Some(error) if error.kind() == std::io::ErrorKind::WouldBlock => false,
            Some(_) => true,
        };
        if !immediate {
            let deadline = Instant::now() + probe_timeout;
            let mut ready = false;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let millis = remaining.as_millis().min(i32::MAX as u128) as i32;
                let mut descriptor = libc::pollfd {
                    fd: socket.as_raw_fd(),
                    events: libc::POLLOUT | libc::POLLERR,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut descriptor, 1, millis) };
                if rc > 0 {
                    ready = true;
                    break;
                }
                if rc < 0
                    && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
                {
                    break;
                }
            }
            if !ready {
                continue;
            }
        }
        let error = socket.take_error().ok().flatten();
        match error {
            Some(error) if error.kind() == std::io::ErrorKind::TimedOut => continue,
            _ => return Some(ttl as u8),
        }
    }
    None
}

#[cfg(not(unix))]
pub fn estimate_hop_distance(_host: &str, _port: u16, _probe_timeout: Duration) -> Option<u8> {
    None
}
