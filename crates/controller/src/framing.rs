//! Frames on the controller connection: a 4-byte little-endian length, then that many
//! bytes of JSON. A frame is at most [`MAX_FRAME_BYTES`] (core `IPC_MAX_FRAME_BYTES`). An
//! oversize, empty or truncated frame is a protocol violation and the connection closes.
//!
//! Every frame must arrive within [`FRAME_TIMEOUT`] of its first byte. The controller also
//! waits at most that long for the next request on an idle connection. Clients wait for
//! the first byte of an answer without a limit, because a long operation can run for hours,
//! and then apply the same per-frame limit.
//!
//! Frame buffers are [`Zeroizing`], because a request can hold a password.

use std::io;
use std::time::Duration;

use lockwell_core::layout::IPC_MAX_FRAME_BYTES;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout, timeout_at};
use zeroize::Zeroizing;

/// Largest frame payload, in bytes.
pub const MAX_FRAME_BYTES: usize = IPC_MAX_FRAME_BYTES;
/// Time allowed for 1 frame to arrive or be written.
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(30);

const HEADER_BYTES: usize = 4;

#[derive(Debug)]
pub enum FrameError {
    /// The peer closed the connection cleanly between frames.
    Closed,
    /// The length prefix is larger than [`MAX_FRAME_BYTES`]. Nothing after it is read.
    Oversize(u64),
    /// The length prefix is 0.
    Empty,
    /// The connection ended inside a frame.
    Truncated,
    /// The frame didn't arrive (or couldn't be written) in time.
    Timeout,
    /// The value couldn't be encoded as JSON.
    Encode,
    Io(io::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Closed => f.write_str("the connection was closed"),
            FrameError::Oversize(len) => write!(f, "a frame of {len} bytes is over the {MAX_FRAME_BYTES} byte limit"),
            FrameError::Empty => f.write_str("an empty frame was received"),
            FrameError::Truncated => f.write_str("the connection ended inside a frame"),
            FrameError::Timeout => f.write_str("a frame didn't arrive in time"),
            FrameError::Encode => f.write_str("a message couldn't be encoded"),
            FrameError::Io(e) => write!(f, "connection error: {:?}", e.kind()),
        }
    }
}

impl std::error::Error for FrameError {}

/// Read 1 frame and return its payload.
///
/// `first_byte_timeout` bounds the wait for the frame to start (`None` waits forever).
/// `frame_timeout` bounds the rest of the frame, counted from its first byte.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    first_byte_timeout: Option<Duration>,
    frame_timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let mut header = [0u8; HEADER_BYTES];
    let first = reader.read(&mut header[..1]);
    let n = match first_byte_timeout {
        Some(limit) => timeout(limit, first).await.map_err(|_| FrameError::Timeout)?,
        None => first.await,
    }
    .map_err(FrameError::Io)?;
    if n == 0 {
        return Err(FrameError::Closed);
    }
    let deadline = Instant::now() + frame_timeout;
    timeout_at(deadline, reader.read_exact(&mut header[1..])).await.map_err(|_| FrameError::Timeout)?.map_err(eof)?;
    let len = u32::from_le_bytes(header) as u64;
    if len == 0 {
        return Err(FrameError::Empty);
    }
    if len > MAX_FRAME_BYTES as u64 {
        return Err(FrameError::Oversize(len));
    }
    let mut payload = Zeroizing::new(vec![0u8; len as usize]);
    timeout_at(deadline, reader.read_exact(&mut payload[..])).await.map_err(|_| FrameError::Timeout)?.map_err(eof)?;
    Ok(payload)
}

fn eof(e: io::Error) -> FrameError {
    if e.kind() == io::ErrorKind::UnexpectedEof {
        FrameError::Truncated
    } else {
        FrameError::Io(e)
    }
}

/// Encode `value` as 1 complete frame (header and JSON). The buffer is reserved up front
/// and never grows: a value too large for 1 frame stops the encoding with
/// [`FrameError::Oversize`] before anything is written past the reserved space. So no
/// reallocation leaves an unwiped copy of a password behind, whatever the value's size, and
/// the buffer is wiped on drop.
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(HEADER_BYTES + MAX_FRAME_BYTES));
    encode_into(&mut buf, value)?;
    Ok(buf)
}

/// [`encode_frame`] into `buf`, which must be empty with room for the largest frame.
fn encode_into<T: Serialize>(buf: &mut Vec<u8>, value: &T) -> Result<(), FrameError> {
    debug_assert!(buf.is_empty() && buf.capacity() >= HEADER_BYTES + MAX_FRAME_BYTES);
    buf.extend_from_slice(&[0u8; HEADER_BYTES]);
    let mut writer = CappedWriter { buf, cap: HEADER_BYTES + MAX_FRAME_BYTES, overflow: false };
    let encoded = serde_json::to_writer(&mut writer, value);
    if writer.overflow {
        return Err(FrameError::Oversize(MAX_FRAME_BYTES as u64 + 1));
    }
    encoded.map_err(|_| FrameError::Encode)?;
    let len = buf.len() - HEADER_BYTES;
    buf[..HEADER_BYTES].copy_from_slice(&(len as u32).to_le_bytes());
    Ok(())
}

/// Appends to a buffer up to `cap` bytes and refuses anything past that, so the buffer
/// never reallocates.
struct CappedWriter<'a> {
    buf: &'a mut Vec<u8>,
    cap: usize,
    overflow: bool,
}

impl io::Write for CappedWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.cap - self.buf.len() {
            self.overflow = true;
            return Err(io::Error::other("the frame is over the size limit"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Write a frame made by [`encode_frame`] and flush it, within `limit`.
pub async fn write_encoded<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
    limit: Duration,
) -> Result<(), FrameError> {
    if frame.len() <= HEADER_BYTES || frame.len() - HEADER_BYTES > MAX_FRAME_BYTES {
        return Err(FrameError::Oversize(frame.len().saturating_sub(HEADER_BYTES) as u64));
    }
    timeout(limit, async {
        writer.write_all(frame).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| FrameError::Timeout)?
    .map_err(FrameError::Io)
}

/// Encode and write `value` as 1 frame.
pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
    limit: Duration,
) -> Result<(), FrameError> {
    let frame = encode_frame(value)?;
    write_encoded(writer, &frame, limit).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    const SHORT: Duration = Duration::from_millis(200);

    fn raw(len: u32, body: &[u8]) -> Vec<u8> {
        let mut v = len.to_le_bytes().to_vec();
        v.extend_from_slice(body);
        v
    }

    #[tokio::test]
    async fn round_trip() {
        let (mut a, mut b) = duplex(1024 * 1024);
        write_frame(&mut a, &serde_json::json!({"hello": "world"}), SHORT).await.unwrap();
        let payload = read_frame(&mut b, Some(SHORT), SHORT).await.unwrap();
        assert_eq!(&payload[..], br#"{"hello":"world"}"#);
    }

    #[tokio::test]
    async fn largest_frame_is_accepted() {
        let (mut a, mut b) = duplex(MAX_FRAME_BYTES * 2);
        let body = vec![b'x'; MAX_FRAME_BYTES];
        a.write_all(&raw(MAX_FRAME_BYTES as u32, &body)).await.unwrap();
        let payload = read_frame(&mut b, Some(SHORT), SHORT).await.unwrap();
        assert_eq!(payload.len(), MAX_FRAME_BYTES);
    }

    #[tokio::test]
    async fn oversize_length_is_refused_before_reading_the_body() {
        let (mut a, mut b) = duplex(1024);
        a.write_all(&raw(MAX_FRAME_BYTES as u32 + 1, b"")).await.unwrap();
        let err = read_frame(&mut b, Some(SHORT), SHORT).await.unwrap_err();
        assert!(matches!(err, FrameError::Oversize(n) if n == MAX_FRAME_BYTES as u64 + 1), "{err:?}");
        let (mut a, mut b) = duplex(1024);
        a.write_all(&u32::MAX.to_le_bytes()).await.unwrap();
        assert!(matches!(read_frame(&mut b, Some(SHORT), SHORT).await, Err(FrameError::Oversize(_))));
    }

    #[tokio::test]
    async fn empty_frame_is_refused() {
        let (mut a, mut b) = duplex(1024);
        a.write_all(&raw(0, b"")).await.unwrap();
        assert!(matches!(read_frame(&mut b, Some(SHORT), SHORT).await, Err(FrameError::Empty)));
    }

    #[tokio::test]
    async fn clean_close_and_truncation_are_told_apart() {
        let (a, mut b) = duplex(1024);
        drop(a);
        assert!(matches!(read_frame(&mut b, Some(SHORT), SHORT).await, Err(FrameError::Closed)));

        let (mut a, mut b) = duplex(1024);
        a.write_all(&[5, 0]).await.unwrap();
        drop(a);
        assert!(matches!(read_frame(&mut b, Some(SHORT), SHORT).await, Err(FrameError::Truncated)));

        let (mut a, mut b) = duplex(1024);
        a.write_all(&raw(10, b"abc")).await.unwrap();
        drop(a);
        assert!(matches!(read_frame(&mut b, Some(SHORT), SHORT).await, Err(FrameError::Truncated)));
    }

    #[tokio::test]
    async fn idle_and_slow_frames_time_out() {
        let (_a, mut b) = duplex(1024);
        assert!(matches!(read_frame(&mut b, Some(SHORT), SHORT).await, Err(FrameError::Timeout)));

        // The frame starts but the rest never comes.
        let (mut a, mut b) = duplex(1024);
        a.write_all(&raw(10, b"abc")).await.unwrap();
        assert!(matches!(read_frame(&mut b, None, SHORT).await, Err(FrameError::Timeout)));
    }

    #[tokio::test]
    async fn encoder_refuses_oversize_values() {
        let big = "x".repeat(MAX_FRAME_BYTES);
        assert!(matches!(encode_frame(&big), Err(FrameError::Oversize(_))));
        let (mut a, _b) = duplex(16);
        assert!(matches!(write_frame(&mut a, &big, SHORT).await, Err(FrameError::Oversize(_))));
        let frame = encode_frame(&"ok").unwrap();
        assert_eq!(&frame[..4], &4u32.to_le_bytes());
        assert_eq!(&frame[4..], br#""ok""#);
    }

    /// A value too large for 1 frame never makes the buffer grow: growing would free the old
    /// buffer, with the part of the request already in it (a password), without wiping it.
    #[test]
    fn an_oversize_value_never_grows_the_buffer() {
        #[derive(Serialize)]
        struct Request<'a> {
            password: &'a str,
            reminder: String,
        }
        for extra in [1, 1000, MAX_FRAME_BYTES] {
            let value =
                Request { password: "synthetic framing password", reminder: "r".repeat(MAX_FRAME_BYTES + extra) };
            let mut buf = Vec::with_capacity(HEADER_BYTES + MAX_FRAME_BYTES);
            let (start, capacity) = (buf.as_ptr(), buf.capacity());
            assert!(matches!(encode_into(&mut buf, &value), Err(FrameError::Oversize(_))), "{extra}");
            assert_eq!((buf.as_ptr(), buf.capacity()), (start, capacity), "the buffer was reallocated");
            assert!(buf.len() <= capacity);
        }
        // The largest value that fits still does, exactly.
        let fits = "z".repeat(MAX_FRAME_BYTES - 2);
        let frame = encode_frame(&fits).unwrap();
        assert_eq!(frame.len(), HEADER_BYTES + MAX_FRAME_BYTES);
        assert_eq!(&frame[..HEADER_BYTES], &(MAX_FRAME_BYTES as u32).to_le_bytes());
        assert!(matches!(encode_frame(&"z".repeat(MAX_FRAME_BYTES - 1)), Err(FrameError::Oversize(_))));
    }

    #[tokio::test]
    async fn stalled_reader_makes_the_write_time_out() {
        let (mut a, _b) = duplex(8);
        let value = "y".repeat(1000);
        assert!(matches!(write_frame(&mut a, &value, SHORT).await, Err(FrameError::Timeout)));
    }
}
