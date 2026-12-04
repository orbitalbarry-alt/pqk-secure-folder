use std::io;
use std::mem::size_of;
use std::os::fd::AsFd;
use std::os::fd::AsRawFd;
use std::os::fd::BorrowedFd;
use std::sync::Arc;

use nix::errno::Errno;
use parking_lot::Mutex;

use crate::dev_fuse::DevFuse;
use crate::ll::fuse_abi::fuse_in_header;
use crate::passthrough::BackingId;

/// Shared FUSE channel state. On FUSE-T the fd is a SOCK_STREAM socket, so reads
/// and writes must be framed and serialized (see cberner/fuser#761).
#[derive(Debug)]
struct ChannelState {
    device: Arc<DevFuse>,
    /// True when the fd is a SOCK_STREAM (FUSE-T); false for /dev/fuse and SEQPACKET.
    is_stream: bool,
    /// Serializes framed stream I/O across receive/send threads.
    io_lock: Mutex<()>,
}

/// A raw communication channel to the FUSE kernel driver
#[derive(Debug, Clone)]
pub(crate) struct Channel(Arc<ChannelState>);

impl AsFd for Channel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.device.as_fd()
    }
}

impl Channel {
    /// Create a new communication channel to the kernel driver by mounting the
    /// given path. The kernel driver will delegate filesystem operations of
    /// the given path to the channel.
    pub(crate) fn new(device: Arc<DevFuse>) -> Self {
        let is_stream = is_sock_stream(device.as_raw_fd());
        if is_stream {
            log::debug!("FUSE channel is SOCK_STREAM; enabling framed I/O (FUSE-T)");
        }
        Self(Arc::new(ChannelState {
            device,
            is_stream,
            io_lock: Mutex::new(()),
        }))
    }

    /// Receives data up to the capacity of the given buffer (can block).
    fn receive(&self, buffer: &mut [u8]) -> nix::Result<usize> {
        #[cfg(fuser_macfuse_fskit)]
        if let Some(channel) = &self.0.device.mf_channel {
            return channel.receive(buffer);
        }
        if self.0.is_stream {
            let _guard = self.0.io_lock.lock();
            receive_framed(self.0.device.as_fd(), buffer)
        } else {
            nix::unistd::read(self.0.device.as_fd(), buffer)
        }
    }

    /// Receives data up to the capacity of the given buffer (can block),
    /// retrying on errors that are safe to retry (ENOENT, EINTR, EAGAIN).
    ///
    /// - ENOENT: Operation interrupted. According to FUSE, this is safe to retry.
    /// - EINTR: Interrupted system call, retry.
    /// - EAGAIN: Explicitly instructed to try again.
    pub(crate) fn receive_retrying(&self, buffer: &mut [u8]) -> nix::Result<usize> {
        loop {
            match self.receive(buffer) {
                Ok(size) => return Ok(size),
                Err(Errno::ENOENT | Errno::EINTR | Errno::EAGAIN) => continue,
                Err(err) => return Err(err),
            }
        }
    }

    /// Returns the FUSE device of this channel.
    pub(crate) fn device(&self) -> Arc<DevFuse> {
        self.0.device.clone()
    }

    /// Returns a sender object for this channel. The sender object can be
    /// used to send to the channel. Multiple sender objects can be used
    /// and they can safely be sent to other threads.
    pub(crate) fn sender(&self) -> ChannelSender {
        ChannelSender(self.0.clone())
    }

    /// Clone the FUSE device fd using FUSE_DEV_IOC_CLONE ioctl.
    ///
    /// This creates a new fd that can read FUSE requests independently,
    /// enabling true parallel request processing. The kernel distributes
    /// requests across all cloned fds.
    ///
    /// Requires Linux 4.5+. Returns an error on older kernels or non-Linux.
    #[cfg(target_os = "linux")]
    pub(crate) fn clone_fd(&self) -> io::Result<Channel> {
        use std::os::fd::AsRawFd;

        let new_dev = DevFuse::open()?;

        let mut source_fd = self.0.device.as_raw_fd() as u32;
        // SAFETY: fuse_dev_ioc_clone is a valid ioctl for /dev/fuse
        unsafe {
            crate::ll::ioctl::fuse_dev_ioc_clone(new_dev.as_raw_fd(), &mut source_fd)?;
        }

        Ok(Channel::new(Arc::new(new_dev)))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ChannelSender(Arc<ChannelState>);

impl ChannelSender {
    pub(crate) fn send(&self, bufs: &[io::IoSlice<'_>]) -> io::Result<()> {
        #[cfg(fuser_macfuse_fskit)]
        if let Some(channel) = &self.0.device.mf_channel {
            channel.send(bufs)?;
            return Ok(());
        }
        if self.0.is_stream {
            let _guard = self.0.io_lock.lock();
            return send_framed(self.0.device.as_fd(), bufs);
        }
        #[cfg(not(target_os = "netbsd"))]
        let rc = nix::sys::uio::writev(self.0.device.as_fd(), bufs)?;
        #[cfg(target_os = "netbsd")]
        let rc = retry_on_emsgsize(bufs, || nix::sys::uio::writev(self.0.device.as_fd(), bufs))?;
        // writev is atomic on character devices / SEQPACKET, so do not need to check
        // how many bytes are written (libfuse does not either).
        debug_assert_eq!(bufs.iter().map(|b| b.len()).sum::<usize>(), rc);
        Ok(())
    }

    pub(crate) fn open_backing(&self, fd: BorrowedFd<'_>) -> std::io::Result<BackingId> {
        BackingId::create(&self.0.device, fd)
    }

    pub(crate) unsafe fn wrap_backing(&self, id: u32) -> BackingId {
        unsafe { BackingId::wrap_raw(&self.0.device, id) }
    }
}

/// Detect SOCK_STREAM (FUSE-T). SEQPACKET (NetBSD) keeps message boundaries and must
/// not use framed I/O.
fn is_sock_stream(fd: std::os::unix::io::RawFd) -> bool {
    let mut sock_type: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: getsockopt with SO_TYPE; fails cleanly on non-sockets.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            &mut sock_type as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    rc == 0 && sock_type == libc::SOCK_STREAM
}

fn receive_framed(fd: BorrowedFd<'_>, buffer: &mut [u8]) -> nix::Result<usize> {
    let header_len = size_of::<fuse_in_header>();
    if buffer.len() < header_len {
        return Err(Errno::EINVAL);
    }
    read_exact(fd, &mut buffer[..header_len])?;
    let msg_len = u32::from_ne_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;
    if msg_len < header_len || msg_len > buffer.len() {
        return Err(Errno::EINVAL);
    }
    if msg_len > header_len {
        read_exact(fd, &mut buffer[header_len..msg_len])?;
    }
    Ok(msg_len)
}

fn read_exact(fd: BorrowedFd<'_>, mut buf: &mut [u8]) -> nix::Result<()> {
    while !buf.is_empty() {
        match nix::unistd::read(fd, buf) {
            Ok(0) => return Err(Errno::ENODEV), // clean unmount / peer closed
            Ok(n) => buf = &mut buf[n..],
            Err(Errno::EINTR | Errno::EAGAIN) => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn send_framed(fd: BorrowedFd<'_>, bufs: &[io::IoSlice<'_>]) -> io::Result<()> {
    let total: usize = bufs.iter().map(|b| b.len()).sum();
    let mut written = 0usize;
    // Flatten for partial-write tracking without mutating caller's slices.
    let flat: Vec<u8> = bufs.iter().flat_map(|b| b.iter().copied()).collect();
    while written < total {
        match nix::unistd::write(fd, &flat[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "FUSE stream write returned 0",
                ));
            }
            Ok(n) => written += n,
            Err(Errno::EINTR | Errno::EAGAIN) => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

/// On NetBSD the device is a `SOCK_SEQPACKET` socket to perfused. A send there fails with
/// `EMSGSIZE`, rather than blocking, while perfused has not read enough of the earlier replies
/// for this one to fit, and `poll(2)` reports the socket writable all the same. Dropping the
/// reply would hang its caller forever, so retry after a short sleep, as perfused does for its
/// own writes.
#[cfg(any(target_os = "netbsd", test))]
fn retry_on_emsgsize(
    bufs: &[io::IoSlice<'_>],
    mut write: impl FnMut() -> nix::Result<usize>,
) -> nix::Result<usize> {
    let mut retries: u32 = 0;
    loop {
        match write() {
            Err(Errno::EMSGSIZE) => {
                retries += 1;
                if retries == 1000 {
                    log::warn!(
                        "FUSE reply of {} bytes still does not fit in perfused's socket buffer \
                         after {retries} tries; retrying",
                        bufs.iter().map(|b| b.len()).sum::<usize>()
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod test {
    use std::io::IoSlice;

    use nix::errno::Errno;

    use super::retry_on_emsgsize;

    #[test]
    fn emsgsize_is_retried_until_the_reply_fits() {
        let bufs = [IoSlice::new(b"reply")];
        let mut calls = 0;
        let result = retry_on_emsgsize(&bufs, || {
            calls += 1;
            if calls <= 3 {
                Err(Errno::EMSGSIZE)
            } else {
                Ok(5)
            }
        });
        assert_eq!(result, Ok(5));
        assert_eq!(calls, 4);
    }

    #[test]
    fn other_errors_are_not_retried() {
        let bufs = [IoSlice::new(b"reply")];
        let mut calls = 0;
        let result = retry_on_emsgsize(&bufs, || {
            calls += 1;
            Err(Errno::ENOENT)
        });
        assert_eq!(result, Err(Errno::ENOENT));
        assert_eq!(calls, 1);
    }
}
