//! Main conversation view: header, offline notice, paginated plain-text message
//! stream, Failed retry, file attach (Tauri dialog), and composer (SPEC §12.1–§12.3).

#![cfg(target_arch = "wasm32")]

use leptos::ev::{KeyboardEvent, MouseEvent};
use leptos::prelude::*;
use shared::ui_types::{MessageInfo, MessageStatus, PeerStatus};
use wasm_bindgen_futures::spawn_local;

use crate::components::transfer_tray::TransferTray;
use crate::format::{format_day_label, format_time_hhmm};
use crate::ipc;
use crate::state::{ActiveModal, AppUiState};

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
    crate::format::short_hex_id(sender_id).to_owned()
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

fn icon_paperclip() -> impl IntoView {
    view! {
        <svg
            width="18"
            height="18"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
            aria-hidden="true"
        >
            <path d="M21.44 11.05l-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48" />
        </svg>
    }
}

fn icon_folder() -> impl IntoView {
    view! {
        <svg
            width="18"
            height="18"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
            aria-hidden="true"
        >
            <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
        </svg>
    }
}

fn icon_multi_send() -> impl IntoView {
    view! {
        <svg
            width="18"
            height="18"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
            aria-hidden="true"
        >
            <path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2" />
            <circle cx="9" cy="7" r="4" />
            <path d="M23 21v-2a4 4 0 0 0-3-3.87" />
            <path d="M16 3.13a4 4 0 0 1 0 7.75" />
        </svg>
    }
}

fn icon_send() -> impl IntoView {
    view! {
        <svg
            width="18"
            height="18"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
            aria-hidden="true"
        >
            <line x1="22" y1="2" x2="11" y2="13" />
            <polygon points="22 2 15 22 11 13 2 9 22 2" />
        </svg>
    }
}

fn icon_dots() -> impl IntoView {
    view! {
        <svg
            width="16"
            height="16"
            viewBox="0 0 24 24"
            fill="currentColor"
            aria-hidden="true"
        >
            <circle cx="5" cy="12" r="2" />
            <circle cx="12" cy="12" r="2" />
            <circle cx="19" cy="12" r="2" />
        </svg>
    }
}

#[component]
pub fn ChatPane() -> impl IntoView {
    let state = expect_context::<AppUiState>();
    let draft = RwSignal::new(String::new());
    let replying_to = RwSignal::new(Option::<MessageInfo>::None);
    let open_menu_id = RwSignal::new(Option::<String>::None);
    let stream_ref = NodeRef::<leptos::html::Section>::new();
    let show_scroll_bottom = RwSignal::new(false);

    let scroll_to_bottom = move || {
        if let Some(el) = stream_ref.get_untracked() {
            el.set_scroll_top(el.scroll_height());
            show_scroll_bottom.set(false);
        }
    };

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
            draft.set(String::new());
            spawn_local(async move {
                match ipc::send_group_message(group_id.clone(), to_send).await {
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
                                        <div class="welcome-card">
                                            <h1>{move || state.locale().strings().welcome_title}</h1>
                                            <p>{move || state.locale().strings().welcome_body}</p>
                                            <p>{move || state.locale().strings().welcome_step_1}</p>
                                            <p>{move || state.locale().strings().welcome_step_2}</p>
                                            <p>{move || state.locale().strings().welcome_step_3}</p>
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
                                    </div>
                                }
                            }
                        >
                            {move || {
                                let group = selected_group_info.get()?;
                                let member_count = group.members.len();
                                Some(view! {
                                    <header class="chat-header">
                                        <div class="chat-header-title">
                                            <strong>{group.name}</strong>
                                            <span class="badge">
                                                {member_count} " " {move || state.locale().strings().group_members_suffix}
                                            </span>
                                            <span class="badge verified">"E2EE"</span>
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
                                            <p class="hint-text" style="text-align: center; margin-top: 24px;">
                                                {move || state.locale().strings().no_messages_yet}
                                            </p>
                                        }
                                    }
                                >
                                    {move || {
                                        let all_msgs = state.group_messages.get();
                                        let mut prev_day = String::new();
                                        let items: Vec<(Option<String>, shared::ui_types::GroupMessageInfo)> = all_msgs
                                            .into_iter()
                                            .map(|m| {
                                                let day = format_day_label(m.created_at_ms);
                                                let day_sep = if day != prev_day {
                                                    prev_day = day.clone();
                                                    Some(day)
                                                } else {
                                                    None
                                                };
                                                (day_sep, m)
                                            })
                                            .collect();

                                        items
                                            .into_iter()
                                            .map(|(day_sep, msg)| {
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
                                                let body_copy = StoredValue::new(msg.body.clone());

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
                                                                    {icon_dots()}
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
                                                                                ipc::copy_to_clipboard(body_copy.get_value());
                                                                                open_menu_id.set(None);
                                                                            }
                                                                        >
                                                                            {move || state.locale().strings().btn_copy}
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
                                        class="btn small primary scroll-bottom-btn"
                                        type="button"
                                        on:click=move |_| scroll_to_bottom()
                                    >
                                        {move || state.locale().strings().btn_scroll_bottom}
                                    </button>
                                </Show>
                            </section>

                            <TransferTray />

                            <div class="hint-text" style="padding: 4px 16px; background: var(--bg-sidebar);">
                                {move || state.locale().strings().drop_zone_hint}
                            </div>

                            <form
                                class="composer"
                                on:submit=move |ev| {
                                    ev.prevent_default();
                                    send_current_draft();
                                }
                            >
                                <button
                                    class="icon-btn tooltip-left"
                                    type="button"
                                    aria-label=move || state.locale().strings().btn_attach_file
                                    data-tooltip=move || state.locale().strings().btn_attach_file
                                    on:click=on_attach_file
                                >
                                    {icon_paperclip()}
                                </button>
                                <button
                                    class="icon-btn"
                                    type="button"
                                    aria-label=move || state.locale().strings().btn_attach_folder
                                    data-tooltip=move || state.locale().strings().btn_attach_folder
                                    on:click=on_attach_folder
                                >
                                    {icon_folder()}
                                </button>
                                <textarea
                                    aria-label="Group message input"
                                    placeholder=move || state.locale().strings().message_placeholder
                                    prop:value=move || draft.get()
                                    on:input=move |ev| draft.set(event_target_value(&ev))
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
                    let auto_accept = contact.auto_accept_files;
                    let status = contact.status;
                    let trust = contact.trust;

                    Some(view! {
                        <header class="chat-header">
                            <div class="chat-header-title">
                                <strong>{contact.display_name}</strong>
                                <span class="badge">
                                    {move || state.locale().peer_status_label(status)}
                                </span>
                                <span class="badge">
                                    {move || state.locale().trust_label(trust)}
                                </span>
                            </div>
                            <div class="chat-header-actions">
                                <label class="checkbox-row" style="margin: 0; font-size: 12px;">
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
                                    {move || state.locale().strings().btn_verify_security}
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
                                {move || state.locale().strings().offline_banner}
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
                                <p class="hint-text" style="text-align: center; margin-top: 24px;">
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
                                                        {icon_dots()}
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
                            class="btn small primary scroll-bottom-btn"
                            type="button"
                            on:click=move |_| scroll_to_bottom()
                        >
                            {move || state.locale().strings().btn_scroll_bottom}
                        </button>
                    </Show>
                </section>

                <TransferTray />

                {move || {
                    let rep = replying_to.get()?;
                    let snippet: String = rep.body.chars().take(80).collect();
                    Some(view! {
                        <div class="reply-preview-bar">
                            <span>
                                <strong>{move || state.locale().strings().replying_to_prefix}</strong>
                                " " {snippet}
                            </span>
                            <button
                                class="btn small"
                                type="button"
                                on:click=move |_| replying_to.set(None)
                            >
                                "×"
                            </button>
                        </div>
                    })
                }}

                <div class="hint-text" style="padding: 4px 16px; background: var(--bg-sidebar);">
                    {move || state.locale().strings().drop_zone_hint}
                </div>

                <form
                    class="composer"
                    on:submit=move |ev| {
                        ev.prevent_default();
                        send_current_draft();
                    }
                >
                    <button
                        class="icon-btn tooltip-left"
                        type="button"
                        aria-label=move || state.locale().strings().btn_attach_file
                        data-tooltip=move || state.locale().strings().btn_attach_file
                        on:click=on_attach_file
                    >
                        {icon_paperclip()}
                    </button>
                    <button
                        class="icon-btn"
                        type="button"
                        aria-label=move || state.locale().strings().btn_attach_folder
                        data-tooltip=move || state.locale().strings().btn_attach_folder
                        on:click=on_attach_folder
                    >
                        {icon_folder()}
                    </button>
                    <button
                        class="icon-btn"
                        type="button"
                        aria-label=move || state.locale().strings().btn_send_multi
                        data-tooltip=move || state.locale().strings().btn_send_multi
                        on:click=move |_| state.active_modal.set(ActiveModal::MultiSend)
                    >
                        {icon_multi_send()}
                    </button>
                    <textarea
                        aria-label="Message input"
                        placeholder=move || state.locale().strings().message_placeholder
                        prop:value=move || draft.get()
                        on:input=move |ev| draft.set(event_target_value(&ev))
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
