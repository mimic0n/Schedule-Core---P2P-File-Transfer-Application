//! Reactive Leptos 0.8 application state for RustP2P (SPEC §12.1–§12.3).

#![cfg(target_arch = "wasm32")]

use std::collections::HashMap;

use leptos::prelude::*;
use shared::ui_types::{
    ContactInfo, DeviceInfo, GroupInfo, GroupMessageInfo, IdentityInfo, MessageInfo,
    MessageStatusChangedEvent, NearbyPeerInfo, PairingRequestInfo, PeerStatusChangedEvent,
    SafetyNumberInfo, Settings, TransferInfo, TransferProgress, TransferStateChangedEvent, UiError,
    event_names,
};
use wasm_bindgen_futures::spawn_local;

use crate::i18n::Locale;
use crate::ipc::{self, DragDropPayload};

/// Live speed/ETA overlay keyed by `transfer_id` from `transfer_progress` events.
#[derive(Debug, Clone, PartialEq)]
pub struct LiveSpeed {
    pub speed_bytes_per_sec: f64,
    pub eta_secs: Option<u64>,
}

/// Active modal dialog shown above the main layout (SPEC §12.1).
#[derive(Debug, Clone, PartialEq)]
pub enum ActiveModal {
    None,
    AddContact,
    MyTicket,
    SafetyNumber {
        peer_id: String,
        peer_name: String,
        info: SafetyNumberInfo,
    },
    Settings,
    MultiSend,
    CreateGroup,
    LinkedDevices,
    QuickSearch,
}

/// Central reactive UI state provided via Leptos context.
#[derive(Clone, Copy)]
pub struct AppUiState {
    pub identity: RwSignal<Option<IdentityInfo>>,
    pub contacts: RwSignal<Vec<ContactInfo>>,
    pub selected_peer: RwSignal<Option<String>>,
    pub messages: RwSignal<Vec<MessageInfo>>,
    pub has_more_messages: RwSignal<bool>,
    pub groups: RwSignal<Vec<GroupInfo>>,
    pub selected_group: RwSignal<Option<String>>,
    pub group_messages: RwSignal<Vec<GroupMessageInfo>>,
    pub linked_devices: RwSignal<Vec<DeviceInfo>>,
    pub nearby_peers: RwSignal<Vec<NearbyPeerInfo>>,
    pub transfers: RwSignal<Vec<TransferInfo>>,
    pub transfer_speeds: RwSignal<HashMap<String, LiveSpeed>>,
    pub settings: RwSignal<Settings>,
    pub active_modal: RwSignal<ActiveModal>,
    pub pending_pairing: RwSignal<Option<PairingRequestInfo>>,
    pub pending_offer: RwSignal<Option<TransferInfo>>,
    pub toast_error: RwSignal<Option<String>>,
    pub is_dragging_files: RwSignal<bool>,
}

impl Default for AppUiState {
    fn default() -> Self {
        Self::new()
    }
}

impl AppUiState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            identity: RwSignal::new(None),
            contacts: RwSignal::new(Vec::new()),
            selected_peer: RwSignal::new(None),
            messages: RwSignal::new(Vec::new()),
            has_more_messages: RwSignal::new(false),
            groups: RwSignal::new(Vec::new()),
            selected_group: RwSignal::new(None),
            group_messages: RwSignal::new(Vec::new()),
            linked_devices: RwSignal::new(Vec::new()),
            nearby_peers: RwSignal::new(Vec::new()),
            transfers: RwSignal::new(Vec::new()),
            transfer_speeds: RwSignal::new(HashMap::new()),
            settings: RwSignal::new(Settings::default()),
            active_modal: RwSignal::new(ActiveModal::None),
            pending_pairing: RwSignal::new(None),
            pending_offer: RwSignal::new(None),
            toast_error: RwSignal::new(None),
            is_dragging_files: RwSignal::new(false),
        }
    }

    /// Resolves the current effective UI [`Locale`] from `settings.language`.
    #[must_use]
    pub fn locale(self) -> Locale {
        Locale::detect_runtime(self.settings.get().language)
    }

    /// Displays a localized error banner from a backend [`UiError`].
    pub fn show_error(self, err: UiError) {
        let loc = self.locale();
        let friendly = loc.error_message(err.code);
        let msg = if err.message.is_empty() {
            friendly.to_owned()
        } else {
            format!("{friendly} ({})", err.message)
        };
        self.toast_error.set(Some(msg));
    }

    /// Loads initial identity, settings, contacts, and transfers, and subscribes
    /// to all backend Tauri events + native drag-drop.
    pub fn bootstrap(self) {
        spawn_local(async move {
            if let Ok(id) = ipc::get_identity().await {
                self.identity.set(Some(id));
            }
            if let Ok(s) = ipc::get_settings().await {
                self.settings.set(s);
            }
            self.refresh_contacts().await;
            self.refresh_groups().await;
            self.refresh_linked_devices().await;
            self.refresh_nearby_peers().await;
            self.refresh_transfers().await;
        });

        // 1. peer_status_changed
        ipc::listen_event::<PeerStatusChangedEvent, _>(
            event_names::PEER_STATUS_CHANGED,
            move |ev| {
                self.contacts.update(|list| {
                    if let Some(c) = list.iter_mut().find(|c| c.peer_id == ev.peer_id) {
                        c.status = ev.status;
                    }
                });
            },
        );

        // 2. pairing_request
        ipc::listen_event::<PairingRequestInfo, _>(event_names::PAIRING_REQUEST, move |req| {
            self.pending_pairing.set(Some(req));
        });

        // 3. message_received
        ipc::listen_event::<MessageInfo, _>(event_names::MESSAGE_RECEIVED, move |msg| {
            let is_selected =
                self.selected_peer.get_untracked().as_deref() == Some(msg.peer_id.as_str());

            if is_selected {
                let peer_id = msg.peer_id.clone();
                let msg_id = msg.msg_id.clone();
                self.messages.update(|list| {
                    if !list.iter().any(|m| m.msg_id == msg.msg_id) {
                        list.push(msg);
                    }
                });
                spawn_local(async move {
                    let _ = ipc::mark_read(peer_id, msg_id).await;
                });
            } else {
                self.contacts.update(|list| {
                    if let Some(c) = list.iter_mut().find(|c| c.peer_id == msg.peer_id) {
                        c.unread_count = c.unread_count.saturating_add(1);
                    }
                });
            }
        });

        // 4. message_status_changed
        ipc::listen_event::<MessageStatusChangedEvent, _>(
            event_names::MESSAGE_STATUS_CHANGED,
            move |ev| {
                self.messages.update(|list| {
                    if let Some(m) = list.iter_mut().find(|m| m.msg_id == ev.msg_id) {
                        m.status = ev.status;
                    }
                });
            },
        );

        // 5. transfer_offer_received
        ipc::listen_event::<TransferInfo, _>(event_names::TRANSFER_OFFER_RECEIVED, move |offer| {
            self.pending_offer.set(Some(offer.clone()));
            self.transfers.update(|list| {
                if let Some(existing) = list.iter_mut().find(|t| t.transfer_id == offer.transfer_id)
                {
                    *existing = offer;
                } else {
                    list.insert(0, offer);
                }
            });
        });

        // 6. transfer_progress (already throttled to <= 10 Hz by src-tauri)
        ipc::listen_event::<TransferProgress, _>(event_names::TRANSFER_PROGRESS, move |prog| {
            self.transfers.update(|list| {
                if let Some(t) = list.iter_mut().find(|t| t.transfer_id == prog.transfer_id) {
                    t.bytes_done = prog.bytes_done;
                }
            });
            self.transfer_speeds.update(|map| {
                map.insert(
                    prog.transfer_id,
                    LiveSpeed {
                        speed_bytes_per_sec: prog.speed_bytes_per_sec,
                        eta_secs: prog.eta_secs,
                    },
                );
            });
        });

        // 7. transfer_state_changed
        ipc::listen_event::<TransferStateChangedEvent, _>(
            event_names::TRANSFER_STATE_CHANGED,
            move |ev| {
                let mut found = false;
                self.transfers.update(|list| {
                    if let Some(t) = list.iter_mut().find(|t| t.transfer_id == ev.transfer_id) {
                        t.state = ev.state;
                        t.error = ev.error.clone();
                        found = true;
                    }
                });
                if !found {
                    spawn_local(async move {
                        self.refresh_transfers().await;
                    });
                }
            },
        );

        // 8. app_error
        ipc::listen_event::<UiError, _>(event_names::APP_ERROR, move |err| {
            self.show_error(err);
        });

        // 9. Tauri native drag-and-drop (paths only, supports files & folders, Zero-OOM, SPEC §11.3, §19.1)
        #[derive(serde::Deserialize)]
        struct EmptyPayload {}
        ipc::listen_event::<EmptyPayload, _>("tauri://drag-enter", move |_| {
            if self.selected_peer.get_untracked().is_some()
                || self.selected_group.get_untracked().is_some()
            {
                self.is_dragging_files.set(true);
            }
        });
        ipc::listen_event::<EmptyPayload, _>("tauri://drag-leave", move |_| {
            self.is_dragging_files.set(false);
        });
        ipc::listen_event::<DragDropPayload, _>("tauri://drag-drop", move |payload| {
            self.is_dragging_files.set(false);
            if let Some(peer_id) = self.selected_peer.get_untracked() {
                for path in payload.paths {
                    let pid = peer_id.clone();
                    spawn_local(async move {
                        match ipc::offer_path(pid, path).await {
                            Ok(_) => self.refresh_transfers().await,
                            Err(err) => self.show_error(err),
                        }
                    });
                }
            } else if let Some(group_id) = self.selected_group.get_untracked() {
                let local_id = self.identity.get_untracked().map(|i| i.peer_id);
                let recipients: Vec<String> = self
                    .groups
                    .get_untracked()
                    .into_iter()
                    .find(|g| g.group_id == group_id)
                    .map(|g| {
                        g.members
                            .into_iter()
                            .filter(|m| local_id.as_deref() != Some(m.as_str()))
                            .collect()
                    })
                    .unwrap_or_default();
                if !recipients.is_empty() {
                    for path in payload.paths {
                        for pid in recipients.clone() {
                            let p = path.clone();
                            spawn_local(async move {
                                match ipc::offer_path(pid, p).await {
                                    Ok(_) => self.refresh_transfers().await,
                                    Err(err) => self.show_error(err),
                                }
                            });
                        }
                    }
                }
            }
        });

        // 10. Stage 11 group & multi-device sync events
        ipc::listen_event::<GroupInfo, _>(event_names::GROUP_UPDATED, move |group| {
            self.groups.update(|list| {
                if let Some(existing) = list.iter_mut().find(|g| g.group_id == group.group_id) {
                    *existing = group;
                } else {
                    list.insert(0, group);
                }
            });
        });

        ipc::listen_event::<GroupMessageInfo, _>(event_names::GROUP_MESSAGE_RECEIVED, move |msg| {
            if self.selected_group.get_untracked().as_deref() == Some(msg.group_id.as_str()) {
                self.group_messages.update(|list| {
                    if !list.iter().any(|m| m.msg_id == msg.msg_id) {
                        list.push(msg);
                    }
                });
            }
        });

        ipc::listen_event::<usize, _>(event_names::DEVICE_SYNC_APPLIED, move |_| {
            spawn_local(async move {
                self.refresh_contacts().await;
                self.refresh_groups().await;
                self.refresh_linked_devices().await;
            });
        });

        // 11. LAN Nearby peer discovery updates
        ipc::listen_event::<Vec<NearbyPeerInfo>, _>(
            event_names::NEARBY_PEERS_CHANGED,
            move |peers| {
                self.nearby_peers.set(peers);
            },
        );
    }

    pub async fn refresh_nearby_peers(self) {
        match ipc::list_nearby_peers().await {
            Ok(list) => self.nearby_peers.set(list),
            Err(err) => self.show_error(err),
        }
    }

    pub async fn refresh_contacts(self) {
        match ipc::list_contacts().await {
            Ok(list) => self.contacts.set(list),
            Err(err) => self.show_error(err),
        }
    }

    pub async fn refresh_groups(self) {
        match ipc::list_groups().await {
            Ok(list) => self.groups.set(list),
            Err(err) => self.show_error(err),
        }
    }

    pub async fn refresh_linked_devices(self) {
        match ipc::list_linked_devices().await {
            Ok(list) => self.linked_devices.set(list),
            Err(err) => self.show_error(err),
        }
    }

    pub async fn refresh_transfers(self) {
        match ipc::list_transfers(None).await {
            Ok(list) => self.transfers.set(list),
            Err(err) => self.show_error(err),
        }
    }

    pub fn select_group(self, group_id: String) {
        self.selected_peer.set(None);
        self.selected_group.set(Some(group_id.clone()));
        self.group_messages.set(Vec::new());
        spawn_local(async move {
            match ipc::list_group_messages(group_id, 100).await {
                Ok(msgs) => self.group_messages.set(msgs),
                Err(err) => self.show_error(err),
            }
        });
    }

    pub fn select_peer(self, peer_id: String) {
        self.selected_group.set(None);
        self.selected_peer.set(Some(peer_id.clone()));
        self.messages.set(Vec::new());
        self.has_more_messages.set(false);
        spawn_local(async move {
            const PAGE_SIZE: u32 = 50;
            match ipc::list_messages(peer_id.clone(), None, PAGE_SIZE).await {
                Ok(msgs) => {
                    self.has_more_messages.set(msgs.len() as u32 >= PAGE_SIZE);
                    if let Some(last_incoming) = msgs.iter().rev().find(|m| !m.from_me) {
                        let _ = ipc::mark_read(peer_id.clone(), last_incoming.msg_id.clone()).await;
                        self.contacts.update(|list| {
                            if let Some(c) = list.iter_mut().find(|c| c.peer_id == peer_id) {
                                c.unread_count = 0;
                            }
                        });
                    }
                    self.messages.set(msgs);
                }
                Err(err) => self.show_error(err),
            }
        });
    }

    pub fn load_older_messages(self) {
        let Some(peer_id) = self.selected_peer.get_untracked() else {
            return;
        };
        let oldest = self
            .messages
            .get_untracked()
            .first()
            .map(|m| m.msg_id.clone());
        let Some(before) = oldest else {
            return;
        };
        spawn_local(async move {
            const PAGE_SIZE: u32 = 50;
            match ipc::list_messages(peer_id, Some(before), PAGE_SIZE).await {
                Ok(mut older) => {
                    self.has_more_messages.set(older.len() as u32 >= PAGE_SIZE);
                    if !older.is_empty() {
                        self.messages.update(|current| {
                            older.append(current);
                            *current = older;
                        });
                    }
                }
                Err(err) => self.show_error(err),
            }
        });
    }
}
