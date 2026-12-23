//! The socket of a freedom UDP flow: plain, or under `finalmask.udp` as
//! Xray-core's freedom dials it through `FinalMask.DialUDP`.
use std::mem::MaybeUninit;
use std::task::{ready, Poll};
use std::{io, net::SocketAddr};

use bytes::Bytes;
use tokio::io::ReadBuf;

/// A freedom UDP flow's socket. Under masks it sends only to the flow's
/// destination, the address the masks were opened for, and takes replies
/// only from it.
#[derive(Debug)]
pub(crate) enum FreedomUdpSocket {
    Plain(tokio::net::UdpSocket),
    Masked(xray_transport::MaskedUdpSocket),
}

// Darwin's UDP send high-water mark can be as low as 9216 bytes. Only
// retry when that local limit explains EMSGSIZE. A path MTU error with
// an adequate buffer must still reach the caller.
#[cfg(any(target_vendor = "apple", all(test, target_os = "linux")))]
fn grow_udp_send_buffer(socket: &tokio::net::UdpSocket, len: usize) -> io::Result<bool> {
    let socket = socket2::SockRef::from(socket);
    if len > 65_527 || socket.send_buffer_size()? >= len {
        return Ok(false);
    }
    socket.set_send_buffer_size(64 * 1024)?;
    Ok(socket.send_buffer_size()? >= len)
}

impl FreedomUdpSocket {
    /// Sends `payload` to `target`, through the masks when there are any.
    pub(crate) async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Plain(socket) => {
                let result = socket.send_to(payload, target).await;
                #[cfg(target_vendor = "apple")]
                if matches!(&result, Err(e) if e.raw_os_error() == Some(libc::EMSGSIZE))
                    && grow_udp_send_buffer(socket, payload.len()).unwrap_or(false)
                {
                    return socket.send_to(payload, target).await;
                }
                result
            }
            Self::Masked(socket) if socket.peer() == target => {
                socket.send(payload).await.map(|()| payload.len())
            }
            Self::Masked(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a masked freedom flow sends only to its destination",
            )),
        }
    }

    /// Receives the next datagram with its sender, unmasked when there are
    /// masks. Cancel-safe, as a socket's receive is.
    pub(crate) async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Plain(socket) => socket.recv_from(buf).await,
            Self::Masked(socket) => socket.recv(buf).await,
        }
    }

    /// [`Self::recv_from`] into an allocation of the datagram's own size, cut
    /// at `MAX` bytes. A plain socket reads into the stack, so a flow that
    /// waits for its next datagram keeps no buffer. Masked sockets need
    /// initialized memory and share one scratch buffer per worker thread.
    pub(crate) async fn recv_datagram<const MAX: usize>(&self) -> io::Result<(Bytes, SocketAddr)> {
        match self {
            Self::Plain(socket) => {
                std::future::poll_fn(|cx| {
                    let mut storage = [MaybeUninit::<u8>::uninit(); MAX];
                    let mut buf = ReadBuf::uninit(&mut storage);
                    let source = ready!(socket.poll_recv_from(cx, &mut buf))?;
                    Poll::Ready(Ok((Bytes::copy_from_slice(buf.filled()), source)))
                })
                .await
            }
            Self::Masked(socket) => {
                thread_local! {
                    static BUFFER: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
                }
                std::future::poll_fn(|cx| {
                    // Return the buffer even on Pending, before the next
                    // await. A reentrant poll can obtain its own storage.
                    let mut buf = BUFFER.take();
                    buf.resize(MAX, 0);
                    let result = socket
                        .poll_recv(cx, &mut buf)
                        .map_ok(|(len, source)| (Bytes::copy_from_slice(&buf[..len]), source));
                    BUFFER.set(buf);
                    result
                })
                .await
            }
        }
    }
}

#[cfg(all(test, any(target_vendor = "apple", target_os = "linux")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_send_buffer_grows_only_when_it_limits_the_datagram() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let options = socket2::SockRef::from(&socket);
        options.set_send_buffer_size(4096).unwrap();
        let initial = options.send_buffer_size().unwrap();
        assert!(initial < 20_000);
        assert!(!grow_udp_send_buffer(&socket, 1200).unwrap());
        assert!(!grow_udp_send_buffer(&socket, 65_528).unwrap());
        assert_eq!(options.send_buffer_size().unwrap(), initial);
        assert!(grow_udp_send_buffer(&socket, 20_000).unwrap());
        let large = options.send_buffer_size().unwrap();
        assert!(large >= 20_000);
        assert!(!grow_udp_send_buffer(&socket, 20_000).unwrap());
        assert_eq!(options.send_buffer_size().unwrap(), large);
    }
}
