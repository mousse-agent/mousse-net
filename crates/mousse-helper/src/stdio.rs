//! The helper's own stdin and stdout as byte streams.
//!
//! A process that starts the helper can leave `O_NONBLOCK` set on the open
//! file description behind fds 0 and 1: on a Linux AppImage the launcher
//! runs `<App>.AppImage --net-helper pipe ...`, and the Electron process
//! there sets stdin non-blocking (Node's libuv) before it execs the
//! bundled helper. tokio reads and writes stdio with blocking calls on its
//! blocking pool, so a `read` with no data yet returns `EAGAIN`, which
//! ends the copy as an error: `pipe` exited in milliseconds and the caller
//! saw `tls handshake eof`. [`make_blocking`] clears the flag first, so
//! the helper never depends on what it inherited.

/// Clear `O_NONBLOCK` on stdin and stdout. Best effort: an fd that is
/// closed or not a file stays as it is. Nothing to do off Unix.
pub fn make_blocking() {
    #[cfg(unix)]
    {
        blocking(std::io::stdin());
        blocking(std::io::stdout());
    }
}

#[cfg(unix)]
fn blocking(fd: impl std::os::fd::AsFd) {
    use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
    if let Ok(flags) = fcntl_getfl(&fd) {
        if flags.contains(OFlags::NONBLOCK) {
            let _ = fcntl_setfl(&fd, flags - OFlags::NONBLOCK);
        }
    }
}
