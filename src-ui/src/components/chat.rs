//! Main conversation view: header, offline notice, paginated plain-text message
//! stream, Failed retry, file attach (Tauri dialog), and composer (SPEC §12.1–§12.3).

#![cfg(target_arch = "wasm32")]

use leptos::ev::KeyboardEvent;
use leptos::prelude::*;
use shared::ui_types::{MessageStatus, PeerStatus};
use wasm_bindgen_futures::spawn_local;

use crate::components::transfer_tray::TransferTray;
use crate::ipc;
use crate::state::{ActiveModal, AppUiState};

#[component]
pub fn ChatPane() -> impl IntoView {
    let state = expect_context::<AppUiState>();
    let draft = RwSignal::new(String::new());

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
        draft.set(String::new());
        spawn_local(async move {
            match ipc::send_message(peer_id.clone(), to_send, None).await {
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
        let Some(peer_id) = state.selected_peer.get_untracked() else {
            return;
        };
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
    };

    let on_attach_folder = move |_| {
        let Some(peer_id) = state.selected_peer.get_untracked() else {
            return;
        };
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
    };

    view! {
        <main class="main-pane">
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

                            <section class="message-stream" aria-label="Group Messages">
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
                                    <For
                                        each=move || state.group_messages.get()
                                        key=|m| m.msg_id.clone()
                                        children=move |msg| {
                                            let bubble_class = if msg.from_me {
                                                "message-bubble me"
                                            } else {
                                                "message-bubble"
                                            };
                                            let sender_short = crate::format::short_hex_id(&msg.sender_device_id).to_owned();
                                            let from_me = msg.from_me;
                                            view! {
                                                <article class=bubble_class>
                                                    {(!from_me).then(|| view! {
                                                        <div class="hint-text" style="font-size: 11px; margin-bottom: 2px;">
                                                            <code>{sender_short}</code>
                                                        </div>
                                                    })}
                                                    <div>{msg.body}</div>
                                                </article>
                                            }
                                        }
                                    />
                                </Show>
                            </section>

                            <form
                                class="composer"
                                on:submit=move |ev| {
                                    ev.prevent_default();
                                    send_current_draft();
                                }
                            >
                                <textarea
                                    aria-label="Group message input"
                                    placeholder=move || state.locale().strings().message_placeholder
                                    prop:value=move || draft.get()
                                    on:input=move |ev| draft.set(event_target_value(&ev))
                                    on:keydown=on_keydown
                                ></textarea>
                                <button class="btn primary" type="submit">
                                    {move || state.locale().strings().btn_send}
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

                <section class="message-stream" aria-label="Messages">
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
                        <For
                            each=move || state.messages.get()
                            key=|m| (m.msg_id.clone(), m.status)
                            children=move |msg| {
                                let bubble_class = if msg.from_me {
                                    "message-bubble me"
                                } else {
                                    "message-bubble"
                                };
                                let msg_status = msg.status;
                                let from_me = msg.from_me;
                                let peer_id_retry = msg.peer_id.clone();
                                let msg_id_retry = msg.msg_id.clone();

                                // Plain-text rendering only (Leptos auto-escapes; SPEC §9.6).
                                view! {
                                    <article class=bubble_class>
                                        <div>{msg.body}</div>
                                        <div class="message-footer">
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
                                                view! { <span>{label}</span> }.into_any()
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
                                    </article>
                                }
                            }
                        />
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
                        class="btn"
                        type="button"
                        aria-label=move || state.locale().strings().btn_attach_file
                        on:click=on_attach_file
                    >
                        {move || state.locale().strings().btn_attach_file}
                    </button>
                    <button
                        class="btn"
                        type="button"
                        aria-label=move || state.locale().strings().btn_attach_folder
                        on:click=on_attach_folder
                    >
                        {move || state.locale().strings().btn_attach_folder}
                    </button>
                    <button
                        class="btn"
                        type="button"
                        aria-label=move || state.locale().strings().btn_send_multi
                        on:click=move |_| state.active_modal.set(ActiveModal::MultiSend)
                    >
                        {move || state.locale().strings().btn_send_multi}
                    </button>
                    <textarea
                        aria-label="Message input"
                        placeholder=move || state.locale().strings().message_placeholder
                        prop:value=move || draft.get()
                        on:input=move |ev| draft.set(event_target_value(&ev))
                        on:keydown=on_keydown
                    ></textarea>
                    <button class="btn primary" type="submit">
                        {move || state.locale().strings().btn_send}
                    </button>
                </form>
            </Show>
        </main>
    }
}
