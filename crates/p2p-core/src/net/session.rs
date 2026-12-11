//! Per-peer session manager, QUIC handshake, pairing stream exchange, simultaneous-connect
//! tie-breaker, and exponential backoff with jitter (SPEC §6.3, §6.4, §7.4, §9.2).

use std::sync::Arc;
use std::time::Duration;

use iroh::EndpointAddr;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use rand::RngExt;
use shared::ids::{PeerId, TicketId, short_peer_id};
use shared::limits::{HANDSHAKE_TIMEOUT_SECS, PROTOCOL_VERSION, StreamKind};
use shared::ui_types::PeerStatus;
use shared::wire::{ByeReason, CloseCode, ControlMsg, Hello, WireError};
use tokio::sync::{RwLock, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::error::NetError;
use crate::net::codec::{
    read_control_msg, read_control_msg_timeout, read_stream_kind, write_control_msg,
    write_stream_kind,
};
use crate::net::endpoint::{
    P2pEndpoint, close_connection, connection_peer_status, extract_close_code,
};
use crate::net::priority::apply_stream_priority;

/// Maximum reconnect backoff delay in seconds (SPEC §6.3).
pub const MAX_BACKOFF_SECS: u64 = 60;

/// Maximum time to wait for a remote user to accept or reject a pairing request.
pub const PAIRING_APPROVAL_TIMEOUT: Duration = Duration::from_secs(300);

/// Lifecycle state of a per-peer session (SPEC §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Disconnected,
    Connecting,
    Handshaking,
    Ready,
    Backoff { attempt: u32 },
}

/// Computes exponential backoff duration with ±20% jitter, capped at [`MAX_BACKOFF_SECS`].
///
/// `jitter_unit` must be in `[0.0, 1.0]` (e.g. from RNG); `0.5` yields zero jitter.
#[must_use]
pub fn backoff_duration(attempt: u32, jitter_unit: f64) -> Duration {
    let clamped_attempt = attempt.min(6);
    let base_secs = 1u64
        .checked_shl(clamped_attempt)
        .unwrap_or(MAX_BACKOFF_SECS)
        .min(MAX_BACKOFF_SECS);
    let unit = jitter_unit.clamp(0.0, 1.0);
    // Scale in [0.8, 1.2]
    let factor = 0.8 + (unit * 0.4);
    let millis = ((base_secs as f64) * 1000.0 * factor).round() as u64;
    Duration::from_millis(millis.min(MAX_BACKOFF_SECS * 1000))
}

/// Simultaneous-connect tie-breaker (SPEC §6.3):
/// The peer with the lexicographically smaller `EndpointId` (byte comparison)
/// keeps its **outgoing** connection; the other connection is closed with `CloseCode::Duplicate`.
#[must_use]
pub fn should_keep_outgoing(local_id: &PeerId, remote_id: &PeerId) -> bool {
    local_id < remote_id
}

/// Established, handshaked Control stream and underlying QUIC connection.
pub struct HandshakeResult {
    pub conn: Connection,
    pub control_send: SendStream,
    pub control_recv: RecvStream,
    pub remote_hello: Hello,
    /// `true` if the local node initiated this connection, `false` if accepted inbound.
    pub is_outgoing: bool,
}

impl std::fmt::Debug for HandshakeResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeResult")
            .field(
                "remote_peer_short",
                &short_peer_id(self.conn.remote_id().as_bytes()),
            )
            .field("remote_version", &self.remote_hello.version)
            .field("is_outgoing", &self.is_outgoing)
            .finish()
    }
}

/// Incoming unauthenticated pairing stream waiting for local user approval.
pub struct IncomingPairingStream {
    pub conn: Connection,
    pub control_send: SendStream,
    pub control_recv: RecvStream,
    pub remote_hello: Hello,
    pub ticket_id: TicketId,
}

impl IncomingPairingStream {
    /// Accepts the pairing request, sends our `Hello` + `PairResponse { accepted: true }`,
    /// and promotes the connection directly into a ready [`HandshakeResult`].
    pub async fn accept(mut self, local_hello: Hello) -> Result<HandshakeResult, NetError> {
        apply_stream_priority(&self.control_send, StreamKind::Control);
        write_control_msg(&mut self.control_send, &ControlMsg::Hello(local_hello)).await?;
        write_control_msg(
            &mut self.control_send,
            &ControlMsg::PairResponse { accepted: true },
        )
        .await?;
        Ok(HandshakeResult {
            conn: self.conn,
            control_send: self.control_send,
            control_recv: self.control_recv,
            remote_hello: self.remote_hello,
            is_outgoing: false,
        })
    }

    /// Rejects the pairing request and closes the connection with [`CloseCode::UnknownPeer`].
    pub async fn reject(mut self) {
        let _ = write_control_msg(
            &mut self.control_send,
            &ControlMsg::PairResponse { accepted: false },
        )
        .await;
        close_connection(&self.conn, CloseCode::UnknownPeer);
    }
}

/// Performs the initiator side of the Control handshake on a newly opened QUIC connection
/// (SPEC §7.4).
pub async fn perform_outgoing_handshake(
    conn: Connection,
    local_hello: Hello,
) -> Result<HandshakeResult, NetError> {
    let timeout = Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| map_conn_err(&conn, e))?;

    apply_stream_priority(&send, StreamKind::Control);
    write_stream_kind(&mut send, StreamKind::Control).await?;
    write_control_msg(&mut send, &ControlMsg::Hello(local_hello)).await?;

    let remote_msg = match read_control_msg_timeout(&mut recv, timeout).await {
        Ok(msg) => msg,
        Err(err) => {
            close_on_handshake_error(&conn, &err);
            return Err(classify_conn_or_err(&conn, err));
        }
    };

    let remote_hello = match remote_msg {
        ControlMsg::Hello(h) => h,
        _ => {
            close_connection(&conn, CloseCode::ProtocolViolation);
            return Err(NetError::ProtocolViolation(
                "expected Hello as first message on Control stream".to_owned(),
            ));
        }
    };

    Ok(HandshakeResult {
        conn,
        control_send: send,
        control_recv: recv,
        remote_hello,
        is_outgoing: true,
    })
}

/// Performs the responder side of the Control handshake for an already-known contact
/// (SPEC §7.4).
pub async fn perform_incoming_handshake(
    conn: Connection,
    local_hello: Hello,
) -> Result<HandshakeResult, NetError> {
    let timeout = Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    let (send, mut recv) = match tokio::time::timeout(timeout, conn.accept_bi()).await {
        Ok(Ok(streams)) => streams,
        Ok(Err(e)) => return Err(map_conn_err(&conn, e)),
        Err(_) => {
            close_connection(&conn, CloseCode::ProtocolViolation);
            return Err(NetError::HandshakeTimeout);
        }
    };

    let kind = match tokio::time::timeout(timeout, read_stream_kind(&mut recv)).await {
        Ok(Ok(k)) => k,
        Ok(Err(err)) => {
            close_on_handshake_error(&conn, &err);
            return Err(err);
        }
        Err(_) => {
            close_connection(&conn, CloseCode::ProtocolViolation);
            return Err(NetError::HandshakeTimeout);
        }
    };
    if kind != StreamKind::Control {
        close_connection(&conn, CloseCode::ProtocolViolation);
        return Err(NetError::ProtocolViolation(
            "first incoming stream must be StreamKind::Control".to_owned(),
        ));
    }

    let remote_msg = match read_control_msg_timeout(&mut recv, timeout).await {
        Ok(msg) => msg,
        Err(err) => {
            close_on_handshake_error(&conn, &err);
            return Err(err);
        }
    };

    let remote_hello = match remote_msg {
        ControlMsg::Hello(h) => h,
        _ => {
            close_connection(&conn, CloseCode::ProtocolViolation);
            return Err(NetError::ProtocolViolation(
                "expected Hello as first message on Control stream".to_owned(),
            ));
        }
    };

    apply_stream_priority(&send, StreamKind::Control);
    let mut send = send;
    write_control_msg(&mut send, &ControlMsg::Hello(local_hello)).await?;

    Ok(HandshakeResult {
        conn,
        control_send: send,
        control_recv: recv,
        remote_hello,
        is_outgoing: false,
    })
}

/// Performs the initiator side of pairing (SPEC §9.2): sends `Hello` + `PairRequest { ticket_id }`
/// and awaits either `Hello` + `PairResponse { accepted: true }` or rejection.
pub async fn perform_outgoing_pairing(
    conn: Connection,
    local_hello: Hello,
    ticket_id: TicketId,
) -> Result<HandshakeResult, NetError> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| map_conn_err(&conn, e))?;

    apply_stream_priority(&send, StreamKind::Control);
    write_stream_kind(&mut send, StreamKind::Control).await?;
    write_control_msg(&mut send, &ControlMsg::Hello(local_hello)).await?;
    write_control_msg(&mut send, &ControlMsg::PairRequest { ticket_id }).await?;

    let first = match read_control_msg_timeout(&mut recv, PAIRING_APPROVAL_TIMEOUT).await {
        Ok(msg) => msg,
        Err(err) => {
            return Err(classify_pairing_err(&conn, err));
        }
    };

    let remote_hello = match first {
        ControlMsg::Hello(h) => h,
        ControlMsg::PairResponse { accepted: false } => {
            close_connection(&conn, CloseCode::Normal);
            return Err(NetError::PairingRejected);
        }
        _ => {
            close_connection(&conn, CloseCode::ProtocolViolation);
            return Err(NetError::ProtocolViolation(
                "unexpected message during pairing response".to_owned(),
            ));
        }
    };

    let second = match read_control_msg_timeout(
        &mut recv,
        Duration::from_secs(HANDSHAKE_TIMEOUT_SECS),
    )
    .await
    {
        Ok(msg) => msg,
        Err(err) => return Err(classify_pairing_err(&conn, err)),
    };

    match second {
        ControlMsg::PairResponse { accepted: true } => Ok(HandshakeResult {
            conn,
            control_send: send,
            control_recv: recv,
            remote_hello,
            is_outgoing: true,
        }),
        ControlMsg::PairResponse { accepted: false } => {
            close_connection(&conn, CloseCode::Normal);
            Err(NetError::PairingRejected)
        }
        _ => {
            close_connection(&conn, CloseCode::ProtocolViolation);
            Err(NetError::ProtocolViolation(
                "expected PairResponse after Hello".to_owned(),
            ))
        }
    }
}

/// Reads the initial `Hello` + `PairRequest { ticket_id }` from an unknown peer while
/// pairing mode is active (SPEC §9.2).
pub async fn read_incoming_pairing_request(
    conn: Connection,
) -> Result<IncomingPairingStream, NetError> {
    let timeout = Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    let (send, mut recv) = match tokio::time::timeout(timeout, conn.accept_bi()).await {
        Ok(Ok(streams)) => streams,
        Ok(Err(e)) => return Err(map_conn_err(&conn, e)),
        Err(_) => {
            close_connection(&conn, CloseCode::ProtocolViolation);
            return Err(NetError::HandshakeTimeout);
        }
    };

    let kind = match tokio::time::timeout(timeout, read_stream_kind(&mut recv)).await {
        Ok(Ok(k)) => k,
        Ok(Err(err)) => {
            close_on_handshake_error(&conn, &err);
            return Err(err);
        }
        Err(_) => {
            close_connection(&conn, CloseCode::ProtocolViolation);
            return Err(NetError::HandshakeTimeout);
        }
    };
    if kind != StreamKind::Control {
        close_connection(&conn, CloseCode::ProtocolViolation);
        return Err(NetError::ProtocolViolation(
            "pairing stream must be StreamKind::Control".to_owned(),
        ));
    }

    let remote_hello = match read_control_msg_timeout(&mut recv, timeout).await {
        Ok(ControlMsg::Hello(h)) => h,
        Ok(_) => {
            close_connection(&conn, CloseCode::ProtocolViolation);
            return Err(NetError::ProtocolViolation(
                "expected Hello at start of pairing".to_owned(),
            ));
        }
        Err(err) => {
            close_on_handshake_error(&conn, &err);
            return Err(err);
        }
    };

    let ticket_id = match read_control_msg_timeout(&mut recv, timeout).await {
        Ok(ControlMsg::PairRequest { ticket_id }) => ticket_id,
        Ok(_) => {
            close_connection(&conn, CloseCode::UnknownPeer);
            return Err(NetError::UnknownPeer);
        }
        Err(err) => {
            close_on_handshake_error(&conn, &err);
            return Err(err);
        }
    };

    Ok(IncomingPairingStream {
        conn,
        control_send: send,
        control_recv: recv,
        remote_hello,
        ticket_id,
    })
}

/// Commands sent to a per-peer session task.
pub enum SessionCommand {
    SendControl {
        msg: ControlMsg,
        reply: oneshot::Sender<Result<(), NetError>>,
    },
    OpenFileStream {
        reply: oneshot::Sender<Result<(SendStream, RecvStream), NetError>>,
    },
    AcceptIncoming(Connection),
    AttachReady(HandshakeResult),
    UpdateAddr(EndpointAddr),
    TriggerReconnect,
    Shutdown(ByeReason),
}

/// Events emitted by a per-peer session task to the parent [`Node`](crate::Node).
pub enum SessionEvent {
    StatusChanged {
        peer_id: PeerId,
        status: PeerStatus,
        state: SessionState,
    },
    RemoteHello {
        peer_id: PeerId,
        hello: Hello,
    },
    ControlReceived {
        peer_id: PeerId,
        msg: ControlMsg,
    },
    IncomingFileStream {
        peer_id: PeerId,
        send: SendStream,
        recv: RecvStream,
    },
}

/// Handle to a running per-peer session task.
#[derive(Clone)]
pub struct PeerSessionHandle {
    pub peer_id: PeerId,
    cmd_tx: mpsc::Sender<SessionCommand>,
}

impl std::fmt::Debug for PeerSessionHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSessionHandle")
            .field("peer_id_short", &short_peer_id(&self.peer_id))
            .finish()
    }
}

impl PeerSessionHandle {
    /// Sends a [`ControlMsg`] over the peer's active Control stream.
    pub async fn send_control(&self, msg: ControlMsg) -> Result<(), NetError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(SessionCommand::SendControl {
                msg,
                reply: reply_tx,
            })
            .await
            .map_err(|_| NetError::Shutdown)?;
        reply_rx.await.map_err(|_| NetError::Shutdown)?
    }

    /// Opens a new bidirectional QUIC stream for a file transfer, sets `FILE_STREAM_PRIORITY`,
    /// and writes the leading `StreamKind::File` (`0x02`) byte (SPEC §6.4, §7.5).
    pub async fn open_file_stream(&self) -> Result<(SendStream, RecvStream), NetError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(SessionCommand::OpenFileStream { reply: reply_tx })
            .await
            .map_err(|_| NetError::Shutdown)?;
        reply_rx.await.map_err(|_| NetError::Shutdown)?
    }

    /// Hands an incoming QUIC connection from this known contact to the session task.
    pub async fn accept_incoming(&self, conn: Connection) -> Result<(), NetError> {
        self.cmd_tx
            .send(SessionCommand::AcceptIncoming(conn))
            .await
            .map_err(|_| NetError::Shutdown)
    }

    /// Attaches an already-handshaked connection (e.g. immediately after pairing succeeds).
    pub async fn attach_ready(&self, ready: HandshakeResult) -> Result<(), NetError> {
        self.cmd_tx
            .send(SessionCommand::AttachReady(ready))
            .await
            .map_err(|_| NetError::Shutdown)
    }

    /// Updates the cached `EndpointAddr` used when dialing this peer.
    pub async fn update_addr(&self, addr: EndpointAddr) -> Result<(), NetError> {
        self.cmd_tx
            .send(SessionCommand::UpdateAddr(addr))
            .await
            .map_err(|_| NetError::Shutdown)
    }

    /// Nudges the session to retry connecting immediately (e.g. when outbox has new work).
    pub async fn trigger_reconnect(&self) -> Result<(), NetError> {
        self.cmd_tx
            .send(SessionCommand::TriggerReconnect)
            .await
            .map_err(|_| NetError::Shutdown)
    }

    /// Gracefully shuts down this peer session, sending `ControlMsg::Bye`.
    pub async fn shutdown(&self, reason: ByeReason) {
        let _ = self.cmd_tx.send(SessionCommand::Shutdown(reason)).await;
    }
}

/// Spawns a per-peer session manager task (SPEC §6.3).
pub fn spawn_peer_session(
    local_peer_id: PeerId,
    peer_id: PeerId,
    endpoint: P2pEndpoint,
    display_name: Arc<RwLock<String>>,
    initial_addr: Option<EndpointAddr>,
    event_tx: mpsc::Sender<SessionEvent>,
    shutdown_token: CancellationToken,
) -> PeerSessionHandle {
    let (cmd_tx, cmd_rx) = mpsc::channel(64);
    let handle = PeerSessionHandle { peer_id, cmd_tx };

    tokio::spawn(run_peer_session(
        local_peer_id,
        peer_id,
        endpoint,
        display_name,
        initial_addr,
        cmd_rx,
        event_tx,
        shutdown_token,
    ));

    handle
}

#[allow(clippy::too_many_arguments)]
async fn run_peer_session(
    local_peer_id: PeerId,
    peer_id: PeerId,
    endpoint: P2pEndpoint,
    display_name: Arc<RwLock<String>>,
    mut known_addr: Option<EndpointAddr>,
    mut cmd_rx: mpsc::Receiver<SessionCommand>,
    event_tx: mpsc::Sender<SessionEvent>,
    shutdown_token: CancellationToken,
) {
    let mut active: Option<HandshakeResult> = None;
    let mut backoff_attempt: u32 = 0;

    loop {
        if shutdown_token.is_cancelled() {
            if let Some(mut session) = active.take() {
                let _ = write_control_msg(
                    &mut session.control_send,
                    &ControlMsg::Bye {
                        reason: ByeReason::Shutdown,
                    },
                )
                .await;
                close_connection(&session.conn, CloseCode::Normal);
            }
            let _ = event_tx
                .send(SessionEvent::StatusChanged {
                    peer_id,
                    status: PeerStatus::Offline,
                    state: SessionState::Disconnected,
                })
                .await;
            return;
        }

        if let Some(mut session) = active.take() {
            // Active Ready loop
            let status = connection_peer_status(&session.conn);
            let _ = event_tx
                .send(SessionEvent::StatusChanged {
                    peer_id,
                    status,
                    state: SessionState::Ready,
                })
                .await;

            let mut keep_running = true;
            while keep_running {
                tokio::select! {
                    _ = shutdown_token.cancelled() => {
                        let _ = write_control_msg(
                            &mut session.control_send,
                            &ControlMsg::Bye { reason: ByeReason::Shutdown },
                        ).await;
                        close_connection(&session.conn, CloseCode::Normal);
                        let _ = event_tx.send(SessionEvent::StatusChanged {
                            peer_id,
                            status: PeerStatus::Offline,
                            state: SessionState::Disconnected,
                        }).await;
                        return;
                    }
                    read_res = read_control_msg(&mut session.control_recv) => {
                        match read_res {
                            Ok(Some(ControlMsg::Bye { reason })) => {
                                tracing::info!(peer = %short_peer_id(&peer_id), ?reason, "peer sent Bye");
                                let _ = event_tx.send(SessionEvent::ControlReceived {
                                    peer_id,
                                    msg: ControlMsg::Bye { reason },
                                }).await;
                                close_connection(&session.conn, CloseCode::Normal);
                                keep_running = false;
                            }
                            Ok(Some(msg)) => {
                                let _ = event_tx.send(SessionEvent::ControlReceived { peer_id, msg }).await;
                            }
                            Ok(None) => {
                                tracing::debug!(peer = %short_peer_id(&peer_id), "control stream closed cleanly");
                                keep_running = false;
                            }
                            Err(err) => {
                                tracing::warn!(peer = %short_peer_id(&peer_id), error = %err, "control stream read error");
                                close_on_handshake_error(&session.conn, &err);
                                keep_running = false;
                            }
                        }
                    }
                    bi_res = session.conn.accept_bi() => {
                        match bi_res {
                            Ok((send, mut recv)) => {
                                match read_stream_kind(&mut recv).await {
                                    Ok(StreamKind::File) => {
                                        let _ = event_tx.send(SessionEvent::IncomingFileStream {
                                            peer_id,
                                            send,
                                            recv,
                                        }).await;
                                    }
                                    Ok(StreamKind::Control) => {
                                        tracing::warn!(peer = %short_peer_id(&peer_id), "duplicate Control stream on active connection");
                                        close_connection(&session.conn, CloseCode::ProtocolViolation);
                                        keep_running = false;
                                    }
                                    Err(err) => {
                                        tracing::warn!(peer = %short_peer_id(&peer_id), error = %err, "invalid incoming stream kind");
                                        close_connection(&session.conn, CloseCode::ProtocolViolation);
                                        keep_running = false;
                                    }
                                }
                            }
                            Err(_) => {
                                keep_running = false;
                            }
                        }
                    }
                    cmd_opt = cmd_rx.recv() => {
                        let Some(cmd) = cmd_opt else {
                            close_connection(&session.conn, CloseCode::Normal);
                            return;
                        };
                        match cmd {
                            SessionCommand::SendControl { msg, reply } => {
                                let res = write_control_msg(&mut session.control_send, &msg).await;
                                let failed = res.is_err();
                                let _ = reply.send(res);
                                if failed {
                                    keep_running = false;
                                }
                            }
                            SessionCommand::OpenFileStream { reply } => {
                                let res = match session.conn.open_bi().await {
                                    Ok((mut send, recv)) => {
                                        apply_stream_priority(&send, StreamKind::File);
                                        match write_stream_kind(&mut send, StreamKind::File).await {
                                            Ok(()) => Ok((send, recv)),
                                            Err(err) => Err(err),
                                        }
                                    }
                                    Err(err) => Err(map_conn_err(&session.conn, err)),
                                };
                                let _ = reply.send(res);
                            }
                            SessionCommand::AcceptIncoming(new_conn) => {
                                if session.is_outgoing && should_keep_outgoing(&local_peer_id, &peer_id) {
                                    tracing::debug!(peer = %short_peer_id(&peer_id), "tie-breaker: keeping outgoing, closing duplicate incoming");
                                    close_connection(&new_conn, CloseCode::Duplicate);
                                } else {
                                    let hello = build_local_hello(&display_name).await;
                                    match perform_incoming_handshake(new_conn, hello).await {
                                        Ok(new_ready) => {
                                            tracing::debug!(peer = %short_peer_id(&peer_id), "replacing active connection with accepted incoming");
                                            close_connection(&session.conn, CloseCode::Duplicate);
                                            let _ = event_tx.send(SessionEvent::RemoteHello {
                                                peer_id,
                                                hello: new_ready.remote_hello.clone(),
                                            }).await;
                                            session = new_ready;
                                            let new_status = connection_peer_status(&session.conn);
                                            let _ = event_tx.send(SessionEvent::StatusChanged {
                                                peer_id,
                                                status: new_status,
                                                state: SessionState::Ready,
                                            }).await;
                                        }
                                        Err(err) => {
                                            tracing::warn!(peer = %short_peer_id(&peer_id), error = %err, "incoming replacement handshake failed");
                                        }
                                    }
                                }
                            }
                            SessionCommand::AttachReady(new_ready) => {
                                close_connection(&session.conn, CloseCode::Duplicate);
                                let _ = event_tx.send(SessionEvent::RemoteHello {
                                    peer_id,
                                    hello: new_ready.remote_hello.clone(),
                                }).await;
                                session = new_ready;
                            }
                            SessionCommand::UpdateAddr(addr) => {
                                known_addr = Some(addr);
                            }
                            SessionCommand::TriggerReconnect => {}
                            SessionCommand::Shutdown(reason) => {
                                let _ = write_control_msg(
                                    &mut session.control_send,
                                    &ControlMsg::Bye { reason },
                                ).await;
                                close_connection(&session.conn, CloseCode::Normal);
                                let _ = event_tx.send(SessionEvent::StatusChanged {
                                    peer_id,
                                    status: PeerStatus::Offline,
                                    state: SessionState::Disconnected,
                                }).await;
                                return;
                            }
                        }
                    }
                }
            }

            // Transition out of Ready into Backoff
            backoff_attempt = 0;
            let _ = event_tx
                .send(SessionEvent::StatusChanged {
                    peer_id,
                    status: PeerStatus::Offline,
                    state: SessionState::Backoff {
                        attempt: backoff_attempt,
                    },
                })
                .await;
            continue;
        }

        // Disconnected / Backoff state: wait for incoming connection, AttachReady, or backoff timer to dial.
        let jitter: f64 = rand::rng().random();
        let delay = if known_addr.is_some() {
            backoff_duration(backoff_attempt, jitter)
        } else {
            Duration::from_secs(MAX_BACKOFF_SECS)
        };

        let sleep = tokio::time::sleep(delay);
        tokio::pin!(sleep);

        let mut dial_now = false;
        tokio::select! {
            _ = shutdown_token.cancelled() => {
                return;
            }
            _ = &mut sleep, if known_addr.is_some() => {
                dial_now = true;
            }
            cmd_opt = cmd_rx.recv() => {
                let Some(cmd) = cmd_opt else {
                    return;
                };
                match cmd {
                    SessionCommand::SendControl { reply, .. } => {
                        let _ = reply.send(Err(NetError::PeerOffline));
                    }
                    SessionCommand::OpenFileStream { reply } => {
                        let _ = reply.send(Err(NetError::PeerOffline));
                    }
                    SessionCommand::AcceptIncoming(conn) => {
                        let _ = event_tx.send(SessionEvent::StatusChanged {
                            peer_id,
                            status: PeerStatus::Offline,
                            state: SessionState::Handshaking,
                        }).await;
                        let hello = build_local_hello(&display_name).await;
                        match perform_incoming_handshake(conn, hello).await {
                            Ok(ready) => {
                                backoff_attempt = 0;
                                let _ = event_tx.send(SessionEvent::RemoteHello {
                                    peer_id,
                                    hello: ready.remote_hello.clone(),
                                }).await;
                                active = Some(ready);
                            }
                            Err(err) => {
                                tracing::warn!(peer = %short_peer_id(&peer_id), error = %err, "incoming handshake failed");
                                backoff_attempt = backoff_attempt.saturating_add(1);
                            }
                        }
                    }
                    SessionCommand::AttachReady(ready) => {
                        backoff_attempt = 0;
                        let _ = event_tx.send(SessionEvent::RemoteHello {
                            peer_id,
                            hello: ready.remote_hello.clone(),
                        }).await;
                        active = Some(ready);
                    }
                    SessionCommand::UpdateAddr(addr) => {
                        known_addr = Some(addr);
                        dial_now = true;
                    }
                    SessionCommand::TriggerReconnect => {
                        if known_addr.is_some() {
                            dial_now = true;
                        }
                    }
                    SessionCommand::Shutdown(_) => {
                        return;
                    }
                }
            }
        }

        if dial_now && let Some(addr) = known_addr.clone() {
            let _ = event_tx
                .send(SessionEvent::StatusChanged {
                    peer_id,
                    status: PeerStatus::Offline,
                    state: SessionState::Connecting,
                })
                .await;

            match endpoint.connect(addr).await {
                Ok(conn) => {
                    let _ = event_tx
                        .send(SessionEvent::StatusChanged {
                            peer_id,
                            status: PeerStatus::Offline,
                            state: SessionState::Handshaking,
                        })
                        .await;
                    let hello = build_local_hello(&display_name).await;
                    match perform_outgoing_handshake(conn, hello).await {
                        Ok(ready) => {
                            backoff_attempt = 0;
                            let _ = event_tx
                                .send(SessionEvent::RemoteHello {
                                    peer_id,
                                    hello: ready.remote_hello.clone(),
                                })
                                .await;
                            active = Some(ready);
                        }
                        Err(err) => {
                            tracing::debug!(peer = %short_peer_id(&peer_id), error = %err, "outgoing handshake failed");
                            backoff_attempt = backoff_attempt.saturating_add(1);
                        }
                    }
                }
                Err(err) => {
                    tracing::debug!(peer = %short_peer_id(&peer_id), error = %err, "outgoing dial failed");
                    backoff_attempt = backoff_attempt.saturating_add(1);
                }
            }
        }
    }
}

async fn build_local_hello(display_name: &Arc<RwLock<String>>) -> Hello {
    let name = display_name.read().await.clone();
    Hello {
        version: PROTOCOL_VERSION,
        display_name: name,
        capabilities: shared::limits::CAP_FOLDER_TRANSFER
            | shared::limits::CAP_GROUP_CHAT
            | shared::limits::CAP_MULTI_DEVICE_SYNC
            | shared::limits::CAP_APP_E2EE,
    }
}

fn close_on_handshake_error(conn: &Connection, err: &NetError) {
    match err {
        NetError::Wire(WireError::UnsupportedVersion(_)) => {
            close_connection(conn, CloseCode::UnsupportedVersion);
        }
        NetError::Wire(_)
        | NetError::ProtocolViolation(_)
        | NetError::InvalidStreamKind(_)
        | NetError::HandshakeTimeout => {
            close_connection(conn, CloseCode::ProtocolViolation);
        }
        _ => {}
    }
}

fn map_conn_err(conn: &Connection, err: iroh::endpoint::ConnectionError) -> NetError {
    if let Some(code) = extract_close_code(&err) {
        return NetError::Closed { code: Some(code) };
    }
    if let Some(reason) = conn.close_reason()
        && let Some(code) = extract_close_code(&reason)
    {
        return NetError::Closed { code: Some(code) };
    }
    NetError::StreamIo(err.to_string())
}

fn classify_conn_or_err(conn: &Connection, err: NetError) -> NetError {
    if let Some(reason) = conn.close_reason()
        && let Some(code) = extract_close_code(&reason)
    {
        return match code {
            CloseCode::UnknownPeer => NetError::UnknownPeer,
            other => NetError::Closed { code: Some(other) },
        };
    }
    err
}

fn classify_pairing_err(conn: &Connection, err: NetError) -> NetError {
    if let Some(reason) = conn.close_reason()
        && let Some(code) = extract_close_code(&reason)
    {
        return match code {
            CloseCode::UnknownPeer => NetError::PairingRejected,
            other => NetError::Closed { code: Some(other) },
        };
    }
    err
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_exponentially_and_caps_at_60s() {
        assert_eq!(backoff_duration(0, 0.5), Duration::from_secs(1));
        assert_eq!(backoff_duration(1, 0.5), Duration::from_secs(2));
        assert_eq!(backoff_duration(2, 0.5), Duration::from_secs(4));
        assert_eq!(backoff_duration(3, 0.5), Duration::from_secs(8));
        assert_eq!(backoff_duration(6, 0.5), Duration::from_secs(60));
        assert_eq!(backoff_duration(20, 1.0), Duration::from_secs(60));

        // Jitter bounds at attempt 0: [800ms, 1200ms]
        assert_eq!(backoff_duration(0, 0.0), Duration::from_millis(800));
        assert_eq!(backoff_duration(0, 1.0), Duration::from_millis(1200));
    }

    #[test]
    fn tie_breaker_is_strictly_antisymmetric() {
        let a = [0x01; 32];
        let b = [0x02; 32];
        assert!(should_keep_outgoing(&a, &b));
        assert!(!should_keep_outgoing(&b, &a));
    }
}
