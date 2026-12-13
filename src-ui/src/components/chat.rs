//! Main conversation view: Node Overview empty state, header, offline notice,
//! paginated plain-text message stream, Failed retry, file attach, and composer.

#![cfg(target_arch = "wasm32")]

use leptos::ev::{KeyboardEvent, MouseEvent};
use leptos::prelude::*;
use shared::ui_types::{GroupMessageInfo, MessageInfo, MessageStatus, PeerStatus, TrustLevel};
use wasm_bindgen_futures::spawn_local;

use crate::components::icons::{
    icon_chevron_down, icon_folder, icon_more_horizontal, icon_paperclip, icon_send,
    icon_shield_check, icon_users, icon_x,
};
use crate::components::transfer_tray::TransferTray;
use crate::format::{format_day_label, format_time_hhmm, peer_initials, short_hex_id};
use crate::ipc;
use crate::state::{ActiveModal, AppUiState};

fn signal_dot_class(status: PeerStatus) -> &'static str {
    match status {
        PeerStatus::Lan => "signal-dot lan",
        PeerStatus::Direct => "signal-dot direct",
        PeerStatus::Relay => "signal-dot relay",
        PeerStatus::Offline => "signal-dot offline",
    }
}

/// Resolves a `PeerId` / `DeviceId` hex string to the user's display name
/// from the contact list or local identity, falling back to a short hex ID.
fn resolve_sender_name(state: AppUiState, sender_id: &str) -> String {
    if let Some(contact) = state
        .contacts
        .get()
        .into_iter()
        .find(|c| c.peer_id == sender_id)
    {
        return contact.display_name;
    }
    if let Some(id) = state.identity.get()
        && id.peer_id == sender_id
    {
        return id.display_name;
    }
    short_hex_id(sender_id).to_owned()
}

/// Returns all peer IDs in the currently selected group excluding the local user.
fn selected_group_recipients(state: AppUiState) -> Vec<String> {
    let Some(group_id) = state.selected_group.get_untracked() else {
        return Vec::new();
    };
    let local_id = state.identity.get_untracked().map(|i| i.peer_id);
    state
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
        .unwrap_or_default()
}

fn node_link_diagram() -> impl IntoView {
    view! {
        <svg
            class="node-diagram-svg"
            viewBox="0 0 180 120"
            fill="none"
            aria-hidden="true"
        >
            <path
                d="M36 60 C 68 20, 112 20, 144 60"
                stroke="var(--hairline-strong)"
                stroke-width="1.25"
                stroke-dasharray="3 4"
            />
            <line
                x1="44"
                y1="60"
                x2="136"
                y2="60"
                stroke="var(--accent)"
                stroke-width="1.5"
            />
            <circle cx="90" cy="60" r="3" fill="var(--accent)" />
            <rect
                x="16"
                y="44"
                width="32"
                height="32"
                rx="8"
                fill="var(--bg-raised)"
                stroke="var(--hairline-strong)"
                stroke-width="1.25"
            />
            <circle cx="32" cy="60" r="4" fill="var(--accent)" />
            <rect
                x="132"
                y="44"
                width="32"
                height="32"
                rx="8"
                fill="var(--bg-raised)"
                stroke="var(--hairline-strong)"
                stroke-width="1.25"
            />
            <circle cx="148" cy="60" r="4" stroke="var(--text-secondary)" stroke-width="1.5" />
            <text
                x="90"
                y="84"
                text-anchor="middle"
                fill="var(--text-muted)"
                font-family="var(--font-mono)"
                font-size="10"
            >
                "QUIC / E2EE"
            </text>
            <text
                x="90"
                y="24"
                text-anchor="middle"
                fill="var(--text-muted)"
                font-family="var(--font-mono)"
                font-size="9"
            >
                "relay"
            </text>
        </svg>
    }
}

const COMPOSER_MIN_HEIGHT_PX: i32 = 36;
const COMPOSER_MAX_HEIGHT_PX: i32 = 120;

fn resize_composer(el: &web_sys::HtmlTextAreaElement) {
    let style = web_sys::HtmlElement::style(el);
    let _ = style.set_property("height", "36px");
    // scrollHeight excludes the 2px top+bottom border on border-box elements.
    let needed = el.scroll_height() + 2;
    let clamped = needed.clamp(COMPOSER_MIN_HEIGHT_PX, COMPOSER_MAX_HEIGHT_PX);
    let _ = style.set_property("height", &format!("{clamped}px"));
    let overflow = if needed > COMPOSER_MAX_HEIGHT_PX {
        "auto"
    } else {
        "hidden"
    };
    let _ = style.set_property("overflow-y", overflow);
}

#[component]
pub fn ChatPane() -> impl IntoView {
    let state = expect_context::<AppUiState>();
    let draft = RwSignal::new(String::new());
    let replying_to = RwSignal::new(Option::<MessageInfo>::None);
    let group_replying_to = RwSignal::new(Option::<GroupMessageInfo>::None);
    let open_menu_id = RwSignal::new(Option::<String>::None);
    let stream_ref = NodeRef::<leptos::html::Section>::new();
    let direct_composer_ref = NodeRef::<leptos::html::Textarea>::new();
    let group_composer_ref = NodeRef::<leptos::html::Textarea>::new();
    let show_scroll_bottom = RwSignal::new(false);

    // Reset composer height back to single-line 36px whenever draft is cleared.
    Effect::new(move |_| {
        if draft.get().is_empty() {
            if let Some(el) = direct_composer_ref.get_untracked() {
                resize_composer(&el);
            }
            if let Some(el) = group_composer_ref.get_untracked() {
                resize_composer(&el);
            }
        }
    });

    let scroll_to_bottom = move || {
        if let Some(el) = stream_ref.get_untracked() {
            el.set_scroll_top(el.scroll_height());
            show_scroll_bottom.set(false);
        }
    };

    // Reset active reply draft when switching conversations.
    Effect::new(move |_| {
        let _peer = state.selected_peer.get();
        let _group = state.selected_group.get();
        replying_to.set(None);
        group_replying_to.set(None);
    });

    // Smart auto-scroll: jump to bottom when new messages arrive if user is near bottom.
    Effect::new(move |_| {
        let _len = state.messages.get().len();
        let _glen = state.group_messages.get().len();
        let _peer = state.selected_peer.get();
        let _group = state.selected_group.get();
        open_menu_id.set(None);
        if let Some(el) = stream_ref.get() {
            let distance = el.scroll_height() - el.scroll_top() - el.client_height();
            if distance <= 160 || !show_scroll_bottom.get_untracked() {
                el.set_scroll_top(el.scroll_height());
                show_scroll_bottom.set(false);
            }
        }
    });

    let on_stream_scroll = move |_| {
        if let Some(el) = stream_ref.get_untracked() {
            let distance = el.scroll_height() - el.scroll_top() - el.client_height();
            show_scroll_bottom.set(distance > 160);
        }
    };

    let selected_contact = Memo::new(move |_| {
        let pid = state.selected_peer.get()?;
        state.contacts.get().into_iter().find(|c| c.peer_id == pid)
    });

    let selected_group_info = Memo::new(move |_| {
        let gid = state.selected_group.get()?;
        state.groups.get().into_iter().find(|g| g.group_id == gid)
    });

    let send_current_draft = move || {
        let body = draft.get_untracked();
        let trimmed = body.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Some(group_id) = state.selected_group.get_untracked() {
            let to_send = trimmed.to_owned();
            let reply_id = group_replying_to.get_untracked().map(|m| m.msg_id);
            draft.set(String::new());
            group_replying_to.set(None);
            spawn_local(async move {
                match ipc::send_group_message(group_id.clone(), to_send, reply_id).await {
                    Ok(_) => {
                        if let Ok(msgs) = ipc::list_group_messages(group_id, 100).await {
                            state.group_messages.set(msgs);
                        }
                    }
                    Err(err) => state.show_error(err),
                }
            });
            return;
        }
        let Some(peer_id) = state.selected_peer.get_untracked() else {
            return;
        };
        let to_send = trimmed.to_owned();
        let reply_id = replying_to.get_untracked().map(|m| m.msg_id);
        draft.set(String::new());
        replying_to.set(None);
        spawn_local(async move {
            match ipc::send_message(peer_id.clone(), to_send, reply_id).await {
                Ok(_) => {
                    if let Ok(msgs) = ipc::list_messages(peer_id, None, 50).await {
                        state.messages.set(msgs);
                    }
                }
                Err(err) => state.show_error(err),
            }
        });
    };

    let on_keydown = move |ev: KeyboardEvent| {
        if ev.key() == "Enter" && !ev.shift_key() {
            ev.prevent_default();
            send_current_draft();
        }
    };

    let on_attach_file = move |_| {
        if let Some(peer_id) = state.selected_peer.get_untracked() {
            spawn_local(async move {
                match ipc::pick_file_path().await {
                    Ok(Some(path)) => match ipc::offer_file(peer_id, path).await {
                        Ok(_) => state.refresh_transfers().await,
                        Err(err) => state.show_error(err),
                    },
                    Ok(None) => {}
                    Err(err) => state.show_error(err),
                }
            });
            return;
        }
        let recipients = selected_group_recipients(state);
        if !recipients.is_empty() {
            spawn_local(async move {
                match ipc::pick_file_path().await {
                    Ok(Some(path)) => {
                        match ipc::send_files_to_peers(recipients, vec![path]).await {
                            Ok(_) => state.refresh_transfers().await,
                            Err(err) => state.show_error(err),
                        }
                    }
                    Ok(None) => {}
                    Err(err) => state.show_error(err),
                }
            });
        }
    };

    let on_attach_folder = move |_| {
        if let Some(peer_id) = state.selected_peer.get_untracked() {
            spawn_local(async move {
                match ipc::pick_directory_path().await {
                    Ok(Some(dir)) => match ipc::offer_folder(vec![peer_id], dir).await {
                        Ok(_) => state.refresh_transfers().await,
                        Err(err) => state.show_error(err),
                    },
                    Ok(None) => {}
                    Err(err) => state.show_error(err),
                }
            });
            return;
        }
        let recipients = selected_group_recipients(state);
        if !recipients.is_empty() {
            spawn_local(async move {
                match ipc::pick_directory_path().await {
                    Ok(Some(dir)) => match ipc::offer_folder(recipients, dir).await {
                        Ok(_) => state.refresh_transfers().await,
                        Err(err) => state.show_error(err),
                    },
                    Ok(None) => {}
                    Err(err) => state.show_error(err),
                }
            });
        }
    };

    view! {
        <main class="main-pane" on:click=move |_| open_menu_id.set(None)>
            <Show
                when=move || selected_contact.get().is_some()
                fallback=move || {
                    view! {
                        <Show
                            when=move || selected_group_info.get().is_some()
                            fallback=move || {
                                view! {
                                    <div class="welcome-pane">
                                        <div class="node-overview">
                                            <div class="node-overview-main">
                                                <div class="node-status-strip">
                                                    <span class="signal-indicator">
                                                        <span class="signal-dot ready"></span>
                                                        <span>{move || state.locale().strings().node_status_ready}</span>
                                                    </span>
                                                    <span class="meta-quiet">
                                                        {move || {
                                                            if state.settings.get().mdns_enabled {
                                                                state.locale().strings().node_mdns_on
                                                            } else {
                                                                state.locale().strings().node_mdns_off
                                                            }
                                                        }}
                                                    </span>
                                                    <span class="meta-quiet">
                                                        {move || {
                                                            let has_mb = state
                                                                .settings
                                                                .get()
                                                                .mailbox_url
                                                                .as_deref()
                                                                .is_some_and(|u| !u.trim().is_empty());
                                                            if has_mb {
                                                                state.locale().strings().node_mailbox_on
                                                            } else {
                                                                state.locale().strings().node_mailbox_off
                                                            }
                                                        }}
                                                    </span>
                                                </div>

                                                <h1>{move || state.locale().strings().welcome_title}</h1>
                                                <p class="node-overview-lead">
                                                    {move || state.locale().strings().welcome_body}
                                                </p>

                                                <ol class="node-steps">
                                                    <li>
                                                        <span class="step-num">"01"</span>
                                                        <span>{move || state.locale().strings().welcome_step_1}</span>
                                                    </li>
                                                    <li>
                                                        <span class="step-num">"02"</span>
                                                        <span>{move || state.locale().strings().welcome_step_2}</span>
                                                    </li>
                                                    <li>
                                                        <span class="step-num">"03"</span>
                                                        <span>{move || state.locale().strings().welcome_step_3}</span>
                                                    </li>
                                                </ol>

                                                <div class="welcome-actions">
                                                    <button
                                                        class="btn primary"
                                                        type="button"
                                                        on:click=move |_| state.active_modal.set(ActiveModal::MyTicket)
                                                    >
                                                        {move || state.locale().strings().btn_my_ticket}
                                                    </button>
                                                    <button
                                                        class="btn"
                                                        type="button"
                                                        on:click=move |_| state.active_modal.set(ActiveModal::AddContact)
                                                    >
                                                        {move || state.locale().strings().btn_add_contact}
                                                    </button>
                                                </div>
                                            </div>

                                            <aside class="node-diagram-card">
                                                {node_link_diagram()}
                                                <div class="node-fingerprint-meta">
                                                    <span class="node-fingerprint-label">
                                                        {move || {
                                                            state
                                                                .identity
                                                                .get()
                                                                .map(|id| id.display_name)
                                                                .unwrap_or_else(|| "RustP2P".to_owned())
                                                        }}
                                                    </span>
                                                    <span class="node-fingerprint-value">
                                                        {move || {
                                                            state
                                                                .identity
                                                                .get()
                                                                .map(|id| short_hex_id(&id.peer_id).to_owned())
                                                                .unwrap_or_default()
                                                        }}
                                                    </span>
                                                </div>
                                            </aside>
                                        </div>
                                    </div>
                                }
                            }
                        >
                            {move || {
                                let group = selected_group_info.get()?;
                                let member_count = group.members.len();
                                let initials = peer_initials(&group.name);
                                Some(view! {
                                    <header class="chat-header">
                                        <div class="chat-header-title">
                                            <div class="avatar group">{initials}</div>
                                            <div class="chat-header-info">
                                                <span class="chat-header-name">{group.name}</span>
                                                <div class="chat-header-sub">
                                                    <span class="meta-quiet">
                                                        {member_count} " " {move || state.locale().strings().group_members_suffix}
                                                    </span>
                                                    <span class="meta-verified">
                                                        {icon_shield_check()}
                                                        <span>"E2EE"</span>
                                                    </span>
                                                </div>
                                            </div>
                                        </div>
                                    </header>
                                })
                            }}

                            <section
                                class="message-stream"
                                aria-label="Group Messages"
                                node_ref=stream_ref
                                on:scroll=on_stream_scroll
                            >
                                <Show
                                    when=move || !state.group_messages.get().is_empty()
                                    fallback=move || {
                                        view! {
                                            <p class="stream-empty">
                                                {move || state.locale().strings().no_messages_yet}
                                            </p>
                                        }
                                    }
                                >
                                    {move || {
                                        let all_msgs = state.group_messages.get();
                                        let mut prev_day = String::new();
                                        let items: Vec<(Option<String>, Option<String>, GroupMessageInfo)> = all_msgs
                                            .iter()
                                            .map(|m| {
                                                let day = format_day_label(m.created_at_ms);
                                                let day_sep = if day != prev_day {
                                                    prev_day = day.clone();
                                                    Some(day)
                                                } else {
                                                    None
                                                };
                                                let reply_snippet = m.reply_to.as_ref().and_then(|rid| {
                                                    all_msgs
                                                        .iter()
                                                        .find(|orig| &orig.msg_id == rid)
                                                        .map(|orig| orig.body.chars().take(80).collect::<String>())
                                                });
                                                (day_sep, reply_snippet, m.clone())
                                            })
                                            .collect();

                                        items
                                            .into_iter()
                                            .map(|(day_sep, reply_snippet, msg)| {
                                                let row_class = if msg.from_me {
                                                    "message-row me"
                                                } else {
                                                    "message-row"
                                                };
                                                let bubble_class = if msg.from_me {
                                                    "message-bubble me"
                                                } else {
                                                    "message-bubble"
                                                };
                                                let sender_id = msg.sender_device_id.clone();
                                                let from_me = msg.from_me;
                                                let time_label = format_time_hhmm(msg.created_at_ms);
                                                let msg_id_for_menu = msg.msg_id.clone();
                                                let msg_id_for_toggle = msg.msg_id.clone();
                                                let msg_id_for_open = msg.msg_id.clone();
                                                let group_id_for_del = StoredValue::new(msg.group_id.clone());
                                                let msg_id_for_del = StoredValue::new(msg.msg_id.clone());
                                                let body_copy = StoredValue::new(msg.body.clone());
                                                let msg_for_reply = StoredValue::new(msg.clone());

                                                view! {
                                                    {day_sep.map(|d| view! { <div class="day-separator">{d}</div> })}
                                                    <div class=row_class>
                                                        {(!from_me).then(|| {
                                                            let sid = sender_id.clone();
                                                            view! {
                                                                <div class="message-sender-name">
                                                                    {move || resolve_sender_name(state, &sid)}
                                                                </div>
                                                            }
                                                        })}
                                                        <div class="message-bubble-line">
                                                            <article class=bubble_class>
                                                                {reply_snippet.map(|q| view! { <div class="reply-quote">{q}</div> })}
                                                                <div>{msg.body}</div>
                                                            </article>
                                                            <div
                                                                class=move || {
                                                                    if open_menu_id.get().as_deref() == Some(msg_id_for_menu.as_str()) {
                                                                        "msg-more-wrap open"
                                                                    } else {
                                                                        "msg-more-wrap"
                                                                    }
                                                                }
                                                            >
                                                                <button
                                                                    class="msg-more-btn"
                                                                    type="button"
                                                                    aria-label="Message actions"
                                                                    on:click=move |ev: MouseEvent| {
                                                                        ev.stop_propagation();
                                                                        let mid = msg_id_for_toggle.clone();
                                                                        open_menu_id.update(|cur| {
                                                                            if cur.as_deref() == Some(mid.as_str()) {
                                                                                *cur = None;
                                                                            } else {
                                                                                *cur = Some(mid);
                                                                            }
                                                                        });
                                                                    }
                                                                >
                                                                    {icon_more_horizontal()}
                                                                </button>
                                                                <Show when=move || open_menu_id.get().as_deref() == Some(msg_id_for_open.as_str())>
                                                                    <div
                                                                        class="msg-more-menu"
                                                                        on:click=move |ev: MouseEvent| ev.stop_propagation()
                                                                    >
                                                                        <button
                                                                            class="msg-menu-item"
                                                                            type="button"
                                                                            on:click=move |_| {
                                                                                group_replying_to.set(Some(msg_for_reply.get_value()));
                                                                                open_menu_id.set(None);
                                                                            }
                                                                        >
                                                                            {move || state.locale().strings().btn_reply}
                                                                        </button>
                                                                        <button
                                                                            class="msg-menu-item"
                                                                            type="button"
                                                                            on:click=move |_| {
                                                                                ipc::copy_to_clipboard(body_copy.get_value());
                                                                                open_menu_id.set(None);
                                                                            }
                                                                        >
                                                                            {move || state.locale().strings().btn_copy}
                                                                        </button>
                                                                        <button
                                                                            class="msg-menu-item danger"
                                                                            type="button"
                                                                            on:click=move |_| {
                                                                                let gid = group_id_for_del.get_value();
                                                                                let mid = msg_id_for_del.get_value();
                                                                                open_menu_id.set(None);
                                                                                spawn_local(async move {
                                                                                    match ipc::delete_group_message(gid, mid.clone()).await {
                                                                                        Ok(_) => {
                                                                                            state.group_messages.update(|list| {
                                                                                                list.retain(|m| m.msg_id != mid);
                                                                                            });
                                                                                            group_replying_to.update(|cur| {
                                                                                                if cur.as_ref().is_some_and(|r| r.msg_id == mid) {
                                                                                                    *cur = None;
                                                                                                }
                                                                                            });
                                                                                        }
                                                                                        Err(err) => state.show_error(err),
                                                                                    }
                                                                                });
                                                                            }
                                                                        >
                                                                            {move || state.locale().strings().btn_delete_message}
                                                                        </button>
                                                                    </div>
                                                                </Show>
                                                            </div>
                                                        </div>
                                                        <div class="message-meta-below">
                                                            <span>{time_label}</span>
                                                        </div>
                                                    </div>
                                                }
                                            })
                                            .collect_view()
                                    }}
                                </Show>

                                <Show when=move || show_scroll_bottom.get()>
                                    <button
                                        class="btn small scroll-bottom-btn"
                                        type="button"
                                        on:click=move |_| scroll_to_bottom()
                                    >
                                        {icon_chevron_down()}
                                        <span>{move || state.locale().strings().btn_scroll_bottom}</span>
                                    </button>
                                </Show>
                            </section>

                            <TransferTray />

                            {move || {
                                let rep = group_replying_to.get()?;
                                let snippet: String = rep.body.chars().take(80).collect();
                                Some(view! {
                                    <div class="reply-preview-bar">
                                        <span class="reply-preview-text">
                                            <span class="reply-preview-label">
                                                {move || state.locale().strings().replying_to_prefix}
                                            </span>
                                            " · "
                                            {snippet}
                                        </span>
                                        <button
                                            class="icon-btn"
                                            type="button"
                                            aria-label=move || state.locale().strings().btn_close
                                            on:click=move |_| group_replying_to.set(None)
                                        >
                                            {icon_x()}
                                        </button>
                                    </div>
                                })
                            }}

                            <form
                                class="composer"
                                on:submit=move |ev| {
                                    ev.prevent_default();
                                    send_current_draft();
                                }
                            >
                                <div class="composer-tools">
                                    <button
                                        class="icon-btn subtle-border tooltip-left"
                                        type="button"
                                        aria-label=move || state.locale().strings().btn_attach_file
                                        data-tooltip=move || state.locale().strings().btn_attach_file
                                        on:click=on_attach_file
                                    >
                                        {icon_paperclip()}
                                    </button>
                                    <button
                                        class="icon-btn subtle-border"
                                        type="button"
                                        aria-label=move || state.locale().strings().btn_attach_folder
                                        data-tooltip=move || state.locale().strings().btn_attach_folder
                                        on:click=on_attach_folder
                                    >
                                        {icon_folder()}
                                    </button>
                                </div>
                                <textarea
                                    rows="1"
                                    node_ref=group_composer_ref
                                    aria-label="Group message input"
                                    placeholder=move || state.locale().strings().message_placeholder
                                    prop:value=move || draft.get()
                                    on:input=move |ev| {
                                        draft.set(event_target_value(&ev));
                                        if let Some(el) = group_composer_ref.get_untracked() {
                                            resize_composer(&el);
                                        }
                                    }
                                    on:keydown=on_keydown
                                ></textarea>
                                <button
                                    class="icon-btn primary tooltip-right"
                                    type="submit"
                                    aria-label=move || state.locale().strings().btn_send
                                    data-tooltip=move || state.locale().strings().btn_send
                                >
                                    {icon_send()}
                                </button>
                            </form>
                        </Show>
                    }
                }
            >
                {move || {
                    let contact = selected_contact.get()?;
                    let peer_id_sn = contact.peer_id.clone();
                    let peer_name_sn = contact.display_name.clone();
                    let peer_id_rm = contact.peer_id.clone();
                    let peer_id_aa = contact.peer_id.clone();
                    let initials = peer_initials(&contact.display_name);
                    let auto_accept = contact.auto_accept_files;
                    let status = contact.status;
                    let trust = contact.trust;

                    Some(view! {
                        <header class="chat-header">
                            <div class="chat-header-title">
                                <div class="avatar">{initials}</div>
                                <div class="chat-header-info">
                                    <span class="chat-header-name">{contact.display_name}</span>
                                    <div class="chat-header-sub">
                                        <span class="signal-indicator">
                                            <span class=signal_dot_class(status)></span>
                                            <span>{move || state.locale().peer_status_label(status)}</span>
                                        </span>
                                        {move || {
                                            if trust == TrustLevel::Verified {
                                                view! {
                                                    <span class="meta-verified">
                                                        {icon_shield_check()}
                                                        <span>{state.locale().trust_label(trust)}</span>
                                                    </span>
                                                }
                                                .into_any()
                                            } else {
                                                view! {
                                                    <span class="meta-quiet">
                                                        {state.locale().trust_label(trust)}
                                                    </span>
                                                }
                                                .into_any()
                                            }
                                        }}
                                    </div>
                                </div>
                            </div>
                            <div class="chat-header-actions">
                                <label class="toggle-chip">
                                    <input
                                        type="checkbox"
                                        prop:checked=auto_accept
                                        on:change=move |ev| {
                                            let pid = peer_id_aa.clone();
                                            let enabled = event_target_checked(&ev);
                                            spawn_local(async move {
                                                match ipc::set_contact_auto_accept(pid, enabled).await {
                                                    Ok(_) => state.refresh_contacts().await,
                                                    Err(err) => state.show_error(err),
                                                }
                                            });
                                        }
                                    />
                                    <span>{move || state.locale().strings().auto_accept_toggle}</span>
                                </label>
                                <button
                                    class="btn small"
                                    type="button"
                                    on:click=move |_| {
                                        let pid = peer_id_sn.clone();
                                        let pname = peer_name_sn.clone();
                                        spawn_local(async move {
                                            match ipc::get_safety_number(pid.clone()).await {
                                                Ok(info) => state.active_modal.set(
                                                    ActiveModal::SafetyNumber {
                                                        peer_id: pid,
                                                        peer_name: pname,
                                                        info,
                                                    },
                                                ),
                                                Err(err) => state.show_error(err),
                                            }
                                        });
                                    }
                                >
                                    {icon_shield_check()}
                                    <span>{move || state.locale().strings().btn_verify_security}</span>
                                </button>
                                <button
                                    class="btn small danger"
                                    type="button"
                                    on:click=move |_| {
                                        let pid = peer_id_rm.clone();
                                        spawn_local(async move {
                                            match ipc::remove_contact(pid).await {
                                                Ok(_) => {
                                                    state.selected_peer.set(None);
                                                    state.messages.set(Vec::new());
                                                    state.refresh_contacts().await;
                                                }
                                                Err(err) => state.show_error(err),
                                            }
                                        });
                                    }
                                >
                                    {move || state.locale().strings().btn_remove_contact}
                                </button>
                            </div>
                        </header>

                        <Show when=move || status == PeerStatus::Offline>
                            <div class="offline-banner" role="status">
                                <span class="signal-dot offline"></span>
                                <span>{move || state.locale().strings().offline_banner}</span>
                            </div>
                        </Show>
                    })
                }}

                <section
                    class="message-stream"
                    aria-label="Messages"
                    node_ref=stream_ref
                    on:scroll=on_stream_scroll
                >
                    <Show when=move || state.has_more_messages.get()>
                        <button
                            class="btn small"
                            type="button"
                            style="align-self: center;"
                            on:click=move |_| state.load_older_messages()
                        >
                            {move || state.locale().strings().btn_load_older}
                        </button>
                    </Show>

                    <Show
                        when=move || !state.messages.get().is_empty()
                        fallback=move || {
                            view! {
                                <p class="stream-empty">
                                    {move || state.locale().strings().no_messages_yet}
                                </p>
                            }
                        }
                    >
                        {move || {
                            let all_msgs = state.messages.get();
                            let mut prev_day = String::new();
                            let items: Vec<(Option<String>, Option<String>, MessageInfo)> = all_msgs
                                .iter()
                                .map(|m| {
                                    let day = format_day_label(m.created_at_ms);
                                    let day_sep = if day != prev_day {
                                        prev_day = day.clone();
                                        Some(day)
                                    } else {
                                        None
                                    };
                                    let reply_snippet = m.reply_to.as_ref().and_then(|rid| {
                                        all_msgs
                                            .iter()
                                            .find(|orig| &orig.msg_id == rid)
                                            .map(|orig| orig.body.chars().take(80).collect::<String>())
                                    });
                                    (day_sep, reply_snippet, m.clone())
                                })
                                .collect();

                            items
                                .into_iter()
                                .map(|(day_sep, reply_snippet, msg)| {
                                    let row_class = if msg.from_me {
                                        "message-row me"
                                    } else {
                                        "message-row"
                                    };
                                    let bubble_class = if msg.from_me {
                                        "message-bubble me"
                                    } else {
                                        "message-bubble"
                                    };
                                    let msg_status = msg.status;
                                    let from_me = msg.from_me;
                                    let peer_id_retry = msg.peer_id.clone();
                                    let msg_id_retry = msg.msg_id.clone();
                                    let msg_id_for_menu = msg.msg_id.clone();
                                    let msg_id_for_toggle = msg.msg_id.clone();
                                    let msg_id_for_open = msg.msg_id.clone();
                                    let peer_id_for_del = StoredValue::new(msg.peer_id.clone());
                                    let msg_id_for_del = StoredValue::new(msg.msg_id.clone());
                                    let body_copy = StoredValue::new(msg.body.clone());
                                    let msg_for_reply = StoredValue::new(msg.clone());
                                    let time_label = format_time_hhmm(msg.created_at_ms);

                                    // Plain-text rendering only (Leptos auto-escapes; SPEC §9.6).
                                    view! {
                                        {day_sep.map(|d| view! { <div class="day-separator">{d}</div> })}
                                        <div class=row_class>
                                            <div class="message-bubble-line">
                                                <article class=bubble_class>
                                                    {reply_snippet.map(|q| view! { <div class="reply-quote">{q}</div> })}
                                                    <div>{msg.body}</div>
                                                </article>
                                                <div
                                                    class=move || {
                                                        if open_menu_id.get().as_deref() == Some(msg_id_for_menu.as_str()) {
                                                            "msg-more-wrap open"
                                                        } else {
                                                            "msg-more-wrap"
                                                        }
                                                    }
                                                >
                                                    <button
                                                        class="msg-more-btn"
                                                        type="button"
                                                        aria-label="Message actions"
                                                        on:click=move |ev: MouseEvent| {
                                                            ev.stop_propagation();
                                                            let mid = msg_id_for_toggle.clone();
                                                            open_menu_id.update(|cur| {
                                                                if cur.as_deref() == Some(mid.as_str()) {
                                                                    *cur = None;
                                                                } else {
                                                                    *cur = Some(mid);
                                                                }
                                                            });
                                                        }
                                                    >
                                                        {icon_more_horizontal()}
                                                    </button>
                                                    <Show when=move || open_menu_id.get().as_deref() == Some(msg_id_for_open.as_str())>
                                                        <div
                                                            class="msg-more-menu"
                                                            on:click=move |ev: MouseEvent| ev.stop_propagation()
                                                        >
                                                            <button
                                                                class="msg-menu-item"
                                                                type="button"
                                                                on:click=move |_| {
                                                                    replying_to.set(Some(msg_for_reply.get_value()));
                                                                    open_menu_id.set(None);
                                                                }
                                                            >
                                                                {move || state.locale().strings().btn_reply}
                                                            </button>
                                                            <button
                                                                class="msg-menu-item"
                                                                type="button"
                                                                on:click=move |_| {
                                                                    ipc::copy_to_clipboard(body_copy.get_value());
                                                                    open_menu_id.set(None);
                                                                }
                                                            >
                                                                {move || state.locale().strings().btn_copy}
                                                            </button>
                                                            <button
                                                                class="msg-menu-item danger"
                                                                type="button"
                                                                on:click=move |_| {
                                                                    let pid = peer_id_for_del.get_value();
                                                                    let mid = msg_id_for_del.get_value();
                                                                    open_menu_id.set(None);
                                                                    spawn_local(async move {
                                                                        match ipc::delete_message(pid, mid.clone()).await {
                                                                            Ok(_) => {
                                                                                state.messages.update(|list| {
                                                                                    list.retain(|m| m.msg_id != mid);
                                                                                });
                                                                                replying_to.update(|cur| {
                                                                                    if cur.as_ref().is_some_and(|r| r.msg_id == mid) {
                                                                                        *cur = None;
                                                                                    }
                                                                                });
                                                                            }
                                                                            Err(err) => state.show_error(err),
                                                                        }
                                                                    });
                                                                }
                                                            >
                                                                {move || state.locale().strings().btn_delete_message}
                                                            </button>
                                                        </div>
                                                    </Show>
                                                </div>
                                            </div>
                                            <div class="message-meta-below">
                                                <span>{time_label}</span>
                                                {move || {
                                                    if !from_me {
                                                        return view! { <span></span> }.into_any();
                                                    }
                                                    let s = state.locale().strings();
                                                    let label = match msg_status {
                                                        MessageStatus::Pending => s.msg_pending,
                                                        MessageStatus::Sent => s.msg_sent,
                                                        MessageStatus::Delivered => s.msg_delivered,
                                                        MessageStatus::Read => s.msg_read,
                                                        MessageStatus::Failed => s.msg_failed,
                                                    };
                                                    view! { <span>" · " {label}</span> }.into_any()
                                                }}
                                                {(from_me && msg_status == MessageStatus::Failed).then(|| {
                                                    view! {
                                                        <button
                                                            class="btn small"
                                                            type="button"
                                                            on:click=move |_| {
                                                                let pid = peer_id_retry.clone();
                                                                let mid = msg_id_retry.clone();
                                                                spawn_local(async move {
                                                                    if let Err(err) = ipc::retry_message(pid, mid).await {
                                                                        state.show_error(err);
                                                                    }
                                                                });
                                                            }
                                                        >
                                                            {move || state.locale().strings().btn_retry}
                                                        </button>
                                                    }
                                                })}
                                            </div>
                                        </div>
                                    }
                                })
                                .collect_view()
                        }}
                    </Show>

                    <Show when=move || show_scroll_bottom.get()>
                        <button
                            class="btn small scroll-bottom-btn"
                            type="button"
                            on:click=move |_| scroll_to_bottom()
                        >
                            {icon_chevron_down()}
                            <span>{move || state.locale().strings().btn_scroll_bottom}</span>
                        </button>
                    </Show>
                </section>

                <TransferTray />

                {move || {
                    let rep = replying_to.get()?;
                    let snippet: String = rep.body.chars().take(80).collect();
                    Some(view! {
                        <div class="reply-preview-bar">
                            <span class="reply-preview-text">
                                <span class="reply-preview-label">
                                    {move || state.locale().strings().replying_to_prefix}
                                </span>
                                " · "
                                {snippet}
                            </span>
                            <button
                                class="icon-btn"
                                type="button"
                                aria-label=move || state.locale().strings().btn_close
                                on:click=move |_| replying_to.set(None)
                            >
                                {icon_x()}
                            </button>
                        </div>
                    })
                }}

                <form
                    class="composer"
                    on:submit=move |ev| {
                        ev.prevent_default();
                        send_current_draft();
                    }
                >
                    <div class="composer-tools">
                        <button
                            class="icon-btn subtle-border tooltip-left"
                            type="button"
                            aria-label=move || state.locale().strings().btn_attach_file
                            data-tooltip=move || state.locale().strings().btn_attach_file
                            on:click=on_attach_file
                        >
                            {icon_paperclip()}
                        </button>
                        <button
                            class="icon-btn subtle-border"
                            type="button"
                            aria-label=move || state.locale().strings().btn_attach_folder
                            data-tooltip=move || state.locale().strings().btn_attach_folder
                            on:click=on_attach_folder
                        >
                            {icon_folder()}
                        </button>
                        <button
                            class="icon-btn subtle-border"
                            type="button"
                            aria-label=move || state.locale().strings().btn_send_multi
                            data-tooltip=move || state.locale().strings().btn_send_multi
                            on:click=move |_| state.active_modal.set(ActiveModal::MultiSend)
                        >
                            {icon_users()}
                        </button>
                    </div>
                    <textarea
                        rows="1"
                        node_ref=direct_composer_ref
                        aria-label="Message input"
                        placeholder=move || state.locale().strings().message_placeholder
                        prop:value=move || draft.get()
                        on:input=move |ev| {
                            draft.set(event_target_value(&ev));
                            if let Some(el) = direct_composer_ref.get_untracked() {
                                resize_composer(&el);
                            }
                        }
                        on:keydown=on_keydown
                    ></textarea>
                    <button
                        class="icon-btn primary tooltip-right"
                        type="submit"
                        aria-label=move || state.locale().strings().btn_send
                        data-tooltip=move || state.locale().strings().btn_send
                    >
                        {icon_send()}
                    </button>
                </form>
            </Show>
        </main>
    }
}
