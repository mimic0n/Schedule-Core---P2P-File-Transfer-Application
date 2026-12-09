//! Bounded async framing codec for QUIC Control streams (SPEC §6.4, §7.2).
//!
//! Every frame length from an untrusted peer is validated against `MAX_CONTROL_FRAME`
//! **before** allocating any buffer.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use shared::limits::{MAX_CONTROL_FRAME, MAX_FILE_HEADER_FRAME, StreamKind};
use shared::wire::{
    ControlMsg, WireError, decode_control_payload, encode_control_frame, encode_file_header_frame,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::NetError;

/// Writes the 1-byte [`StreamKind`] discriminator at the start of a new bidirectional stream.
pub async fn write_stream_kind<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: StreamKind,
) -> Result<(), NetError> {
    writer
        .write_all(&[kind as u8])
        .await
        .map_err(|e| NetError::StreamIo(e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| NetError::StreamIo(e.to_string()))?;
    Ok(())
}

/// Reads and validates the 1-byte [`StreamKind`] discriminator from an incoming stream.
pub async fn read_stream_kind<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<StreamKind, NetError> {
    let mut byte = [0u8; 1];
    match reader.read_exact(&mut byte).await {
        Ok(_) => StreamKind::try_from(byte[0]).map_err(NetError::InvalidStreamKind),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(NetError::UnexpectedEof),
        Err(e) => Err(NetError::StreamIo(e.to_string())),
    }
}

/// Encodes, validates, and writes a length-prefixed [`ControlMsg`] frame.
pub async fn write_control_msg<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &ControlMsg,
) -> Result<(), NetError> {
    let frame = encode_control_frame(msg)?;
    writer
        .write_all(&frame)
        .await
        .map_err(|e| NetError::StreamIo(e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| NetError::StreamIo(e.to_string()))?;
    Ok(())
}

/// Reads, bounds-checks, decodes, and validates a single [`ControlMsg`] frame.
///
/// Returns `Ok(None)` on clean EOF right at a frame boundary.
/// Rejects any declared length exceeding `MAX_CONTROL_FRAME` before allocation.
pub async fn read_control_msg<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<ControlMsg>, NetError> {
    let mut len_buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        let n = reader
            .read(&mut len_buf[filled..])
            .await
            .map_err(|e| NetError::StreamIo(e.to_string()))?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(NetError::UnexpectedEof);
        }
        filled += n;
    }

    let declared_len = u32::from_be_bytes(len_buf) as usize;
    if declared_len > MAX_CONTROL_FRAME {
        return Err(NetError::Wire(WireError::FrameTooLarge {
            len: declared_len,
            max: MAX_CONTROL_FRAME,
        }));
    }

    let mut payload = vec![0u8; declared_len];
    match reader.read_exact(&mut payload).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(NetError::UnexpectedEof);
        }
        Err(e) => return Err(NetError::StreamIo(e.to_string())),
    }

    let msg = decode_control_payload(&payload)?;
    Ok(Some(msg))
}

/// Reads a single [`ControlMsg`] frame with a hard timeout (used during handshake/pairing).
pub async fn read_control_msg_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> Result<ControlMsg, NetError> {
    match tokio::time::timeout(timeout, read_control_msg(reader)).await {
        Ok(Ok(Some(msg))) => Ok(msg),
        Ok(Ok(None)) => Err(NetError::UnexpectedEof),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(NetError::HandshakeTimeout),
    }
}

/// Encodes and writes a bounded File-stream header/result frame (`<= MAX_FILE_HEADER_FRAME`).
pub async fn write_file_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), NetError> {
    let frame = encode_file_header_frame(value)?;
    writer
        .write_all(&frame)
        .await
        .map_err(|e| NetError::StreamIo(e.to_string()))?;
    writer
        .flush()
        .await
        .map_err(|e| NetError::StreamIo(e.to_string()))?;
    Ok(())
}

/// Reads and decodes a bounded File-stream header/result frame (`<= MAX_FILE_HEADER_FRAME`)
/// without allocating based on untrusted declared lengths.
pub async fn read_file_frame<R: AsyncRead + Unpin, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<T, NetError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(NetError::UnexpectedEof);
        }
        Err(e) => return Err(NetError::StreamIo(e.to_string())),
    }

    let declared_len = u32::from_be_bytes(len_buf) as usize;
    if declared_len > MAX_FILE_HEADER_FRAME {
        return Err(NetError::Wire(WireError::FrameTooLarge {
            len: declared_len,
            max: MAX_FILE_HEADER_FRAME,
        }));
    }

    let mut payload = vec![0u8; declared_len];
    match reader.read_exact(&mut payload).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(NetError::UnexpectedEof);
        }
        Err(e) => return Err(NetError::StreamIo(e.to_string())),
    }

    let decoded: T = postcard::from_bytes(&payload)
        .map_err(|e| NetError::Wire(WireError::Postcard(e.to_string())))?;
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use shared::hlc::Hlc;
    use shared::limits::PROTOCOL_VERSION;
    use shared::wire::{ChatMsg, Hello};

    use super::*;

    #[tokio::test]
    async fn stream_kind_and_control_msgs_round_trip() {
        let (mut client, mut server) = tokio::io::duplex(4096);

        let hello = ControlMsg::Hello(Hello {
            version: PROTOCOL_VERSION,
            display_name: "Alice".to_owned(),
            capabilities: 0,
        });
        let chat = ControlMsg::Chat(ChatMsg {
            msg_id: [7u8; 16],
            seq: 1,
            hlc: Hlc::new(1_700_000_000_000, 0),
            body: "Hello over duplex".to_owned(),
            reply_to: None,
        });

        write_stream_kind(&mut client, StreamKind::Control)
            .await
            .expect("write kind");
        write_control_msg(&mut client, &hello)
            .await
            .expect("write hello");
        write_control_msg(&mut client, &chat)
            .await
            .expect("write chat");
        drop(client);

        let kind = read_stream_kind(&mut server).await.expect("read kind");
        assert_eq!(kind, StreamKind::Control);

        let got_hello = read_control_msg(&mut server)
            .await
            .expect("read hello")
            .expect("some hello");
        assert_eq!(got_hello, hello);

        let got_chat = read_control_msg(&mut server)
            .await
            .expect("read chat")
            .expect("some chat");
        assert_eq!(got_chat, chat);

        let eof = read_control_msg(&mut server).await.expect("clean eof");
        assert!(eof.is_none());
    }

    #[tokio::test]
    async fn rejects_oversized_frame_before_allocation() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let bogus_len = (MAX_CONTROL_FRAME as u32) + 1;
        client
            .write_all(&bogus_len.to_be_bytes())
            .await
            .expect("write bogus len");
        drop(client);

        let err = read_control_msg(&mut server)
            .await
            .expect_err("must reject oversized frame");
        assert!(matches!(
            err,
            NetError::Wire(WireError::FrameTooLarge { .. })
        ));
    }

    #[tokio::test]
    async fn rejects_invalid_stream_kind_and_timeout() {
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&[0x99]).await.expect("write bad kind");
        let err = read_stream_kind(&mut server)
            .await
            .expect_err("must reject unknown kind");
        assert!(matches!(err, NetError::InvalidStreamKind(0x99)));

        // Timeout when peer sends nothing
        let err = read_control_msg_timeout(&mut server, Duration::from_millis(20))
            .await
            .expect_err("must time out");
        assert!(matches!(err, NetError::HandshakeTimeout));
        drop(client);
    }
}
