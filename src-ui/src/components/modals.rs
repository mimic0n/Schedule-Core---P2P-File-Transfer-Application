//! Application modals: Pairing Request, Incoming File Offer, Add Contact,
//! My Ticket + QR, Safety Number + QR, Settings, Multi-Send, Create Group,
//! Linked Devices, and Quick Search.

#![cfg(target_arch = "wasm32")]

use leptos::ev::MouseEvent;
use leptos::prelude::*;
use shared::ui_types::{Language, PeerStatus, ShortInviteInfo, Theme, TicketInfo, TicketOptions};
use wasm_bindgen_futures::spawn_local;

use crate::components::icons::{icon_hash, icon_x};
use crate::format::{format_bytes, short_hex_id};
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

#[component]
pub fn Modals() -> impl IntoView {
    let state = expect_context::<AppUiState>();

    view! {
        <PairingRequestModal />
        <IncomingOfferModal />
        {move || match state.active_modal.get() {
            ActiveModal::None => view! { <div></div> }.into_any(),
            ActiveModal::AddContact => view! { <AddContactModal /> }.into_any(),
            ActiveModal::MyTicket => view! { <MyTicketModal /> }.into_any(),
            ActiveModal::SafetyNumber { peer_id, peer_name, info } => {
                view! { <SafetyNumberModal peer_id=peer_id peer_name=peer_name info=info /> }.into_any()
            }
            ActiveModal::Settings => view! { <SettingsModal /> }.into_any(),
            ActiveModal::MultiSend => view! { <MultiSendModal /> }.into_any(),
            ActiveModal::CreateGroup => view! { <CreateGroupModal /> }.into_any(),
            ActiveModal::LinkedDevices => view! { <LinkedDevicesModal /> }.into_any(),
            ActiveModal::QuickSearch => view! { <QuickSearchModal /> }.into_any(),
        }}
    }
}

#[component]
fn PairingRequestModal() -> impl IntoView {
    let state = expect_context::<AppUiState>();

    view! {
        {move || {
            let req = state.pending_pairing.get()?;
            let req_id_ok = req.request_id.clone();
            let req_id_no = req.request_id.clone();
            Some(view! {
                <div class="modal-backdrop" role="dialog" aria-modal="true">
                    <div class="modal-card">
                        <div class="modal-header">
                            <h2>{move || state.locale().strings().modal_pairing_request_title}</h2>
                        </div>
                        <div class="modal-body">
                            <p class="hint-text">{move || state.locale().strings().modal_pairing_request_body}</p>
                            <div class="kv-list">
                                <div class="kv-row">
                                    <span class="kv-key">{move || state.locale().strings().settings_display_name}</span>
                                    <span class="kv-val">{req.display_name}</span>
                                </div>
                                <div class="kv-row">
                                    <span class="kv-key">"Peer ID"</span>
                                    <code class="kv-val">{req.short_id}</code>
                                </div>
                            </div>
                        </div>
                        <div class="modal-actions">
                            <button
                                class="btn danger"
                                type="button"
                                on:click=move |_| {
                                    let id = req_id_no.clone();
                                    state.pending_pairing.set(None);
                                    spawn_local(async move {
                                        if let Err(err) = ipc::respond_pairing(id, false).await {
                                            state.show_error(err);
                                        }
                                    });
                                }
                            >
                                {move || state.locale().strings().btn_reject}
                            </button>
                            <button
                                class="btn primary"
                                type="button"
                                on:click=move |_| {
                                    let id = req_id_ok.clone();
                                    state.pending_pairing.set(None);
                                    spawn_local(async move {
                                        match ipc::respond_pairing(id, true).await {
                                            Ok(()) => state.refresh_contacts().await,
                                            Err(err) => state.show_error(err),
                                        }
                                    });
                                }
                            >
                                {move || state.locale().strings().btn_accept}
                            </button>
                        </div>
                    </div>
                </div>
            })
        }}
    }
}

#[component]
fn IncomingOfferModal() -> impl IntoView {
    let state = expect_context::<AppUiState>();
    let save_dir = RwSignal::new(String::new());

    view! {
        {move || {
            let offer = state.pending_offer.get()?;
            let tid_ok = offer.transfer_id.clone();
            let tid_no = offer.transfer_id.clone();
            let peer_label = state
                .contacts
                .get()
                .into_iter()
                .find(|c| c.peer_id == offer.peer_id)
                .map(|c| c.display_name)
                .unwrap_or_else(|| offer.peer_id.clone());

            Some(view! {
                <div class="modal-backdrop" role="dialog" aria-modal="true">
                    <div class="modal-card">
                        <div class="modal-header">
                            <h2>{move || state.locale().strings().modal_file_offer_title}</h2>
                        </div>
                        <div class="modal-body">
                            <div class="kv-list">
                                <div class="kv-row">
                                    <span class="kv-key">{move || state.locale().strings().modal_file_offer_from}</span>
                                    <span class="kv-val">{peer_label}</span>
                                </div>
                                <div class="kv-row">
                                    <span class="kv-key">"File"</span>
                                    <span class="kv-val">{offer.file_name}</span>
                                </div>
                                <div class="kv-row">
                                    <span class="kv-key">{move || state.locale().strings().modal_file_offer_size}</span>
                                    <span class="kv-val mono">{format_bytes(offer.size)}</span>
                                </div>
                            </div>
                            <div class="field">
                                <label>{move || state.locale().strings().settings_download_dir}</label>
                                <div class="input-row">
                                    <input
                                        class="input"
                                        type="text"
                                        prop:value=move || {
                                            let custom = save_dir.get();
                                            if custom.is_empty() {
                                                state.settings.get().download_dir
                                            } else {
                                                custom
                                            }
                                        }
                                        on:input=move |ev| save_dir.set(event_target_value(&ev))
                                    />
                                    <button
                                        class="btn"
                                        type="button"
                                        on:click=move |_| {
                                            spawn_local(async move {
                                                if let Ok(Some(dir)) = ipc::pick_directory_path().await {
                                                    save_dir.set(dir);
                                                }
                                            });
                                        }
                                    >
                                        {move || state.locale().strings().btn_choose_folder}
                                    </button>
                                </div>
                            </div>
                        </div>
                        <div class="modal-actions">
                            <button
                                class="btn danger"
                                type="button"
                                on:click=move |_| {
                                    let tid = tid_no.clone();
                                    state.pending_offer.set(None);
                                    spawn_local(async move {
                                        if let Err(err) = ipc::respond_offer(tid, false, None).await {
                                            state.show_error(err);
                                        }
                                    });
                                }
                            >
                                {move || state.locale().strings().btn_reject}
                            </button>
                            <button
                                class="btn primary"
                                type="button"
                                on:click=move |_| {
                                    let tid = tid_ok.clone();
                                    let chosen = save_dir.get_untracked();
                                    let dir_opt = if chosen.trim().is_empty() { None } else { Some(chosen) };
                                    state.pending_offer.set(None);
                                    spawn_local(async move {
                                        if let Err(err) = ipc::respond_offer(tid, true, dir_opt).await {
                                            state.show_error(err);
                                        }
                                    });
                                }
                            >
                                {move || state.locale().strings().btn_accept}
                            </button>
                        </div>
                    </div>
                </div>
            })
        }}
    }
}

#[component]
fn AddContactModal() -> impl IntoView {
    let state = expect_context::<AppUiState>();
    let ticket_input = RwSignal::new(String::new());
    let busy = RwSignal::new(false);

    let on_submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let raw = ticket_input.get_untracked().trim().to_owned();
        if raw.is_empty() || busy.get_untracked() {
            return;
        }
        busy.set(true);
        spawn_local(async move {
            let digits_only: String = raw
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .collect();
            let is_short_code =
                digits_only.len() == 6 && digits_only.bytes().all(|b| b.is_ascii_digit());
            let res = if is_short_code {
                ipc::add_contact_from_short_code(raw).await
            } else {
                ipc::add_contact_from_ticket(raw).await
            };
            match res {
                Ok(contact) => {
                    state.refresh_contacts().await;
                    state.select_peer(contact.peer_id);
                    state.active_modal.set(ActiveModal::None);
                }
                Err(err) => state.show_error(err),
            }
            busy.set(false);
        });
    };

    view! {
        <div
            class="modal-backdrop"
            role="dialog"
            aria-modal="true"
            on:click=move |_| state.active_modal.set(ActiveModal::None)
        >
            <form
                class="modal-card"
                on:click=move |ev: MouseEvent| ev.stop_propagation()
                on:submit=on_submit
            >
                <div class="modal-header">
                    <h2>{move || state.locale().strings().modal_add_contact_title}</h2>
                    <button
                        class="icon-btn"
                        type="button"
                        aria-label=move || state.locale().strings().btn_close
                        on:click=move |_| state.active_modal.set(ActiveModal::None)
                    >
                        {icon_x()}
                    </button>
                </div>
                <div class="modal-body">
                    <p class="hint-text">{move || state.locale().strings().modal_add_contact_hint}</p>
                    <div class="field">
                        <textarea
                            class="input mono"
                            rows="3"
                            placeholder=move || state.locale().strings().modal_add_contact_placeholder
                            prop:value=move || ticket_input.get()
                            on:input=move |ev| ticket_input.set(event_target_value(&ev))
                        ></textarea>
                    </div>
                </div>
                <div class="modal-actions">
                    <button
                        class="btn ghost"
                        type="button"
                        on:click=move |_| state.active_modal.set(ActiveModal::None)
                    >
                        {move || state.locale().strings().btn_close}
                    </button>
                    <button class="btn primary" type="submit" disabled=move || busy.get()>
                        {move || state.locale().strings().modal_add_contact_submit}
                    </button>
                </div>
            </form>
        </div>
    }
}

#[component]
fn MyTicketModal() -> impl IntoView {
    let state = expect_context::<AppUiState>();
    let include_direct = RwSignal::new(false);
    let ticket_info = RwSignal::new(Option::<TicketInfo>::None);
    let copied = RwSignal::new(false);
    let short_invite = RwSignal::new(Option::<ShortInviteInfo>::None);
    let short_busy = RwSignal::new(false);
    let short_copied = RwSignal::new(false);

    let generate = move |direct: bool| {
        copied.set(false);
        spawn_local(async move {
            match ipc::create_ticket(TicketOptions {
                include_direct_addrs: direct,
                expires_in_hours: 24,
            })
            .await
            {
                Ok(info) => ticket_info.set(Some(info)),
                Err(err) => state.show_error(err),
            }
        });
    };

    let generate_short = move |_| {
        if short_busy.get_untracked() {
            return;
        }
        short_busy.set(true);
        short_copied.set(false);
        let direct = include_direct.get_untracked();
        spawn_local(async move {
            match ipc::create_short_invite(TicketOptions {
                include_direct_addrs: direct,
                expires_in_hours: 1,
            })
            .await
            {
                Ok(info) => short_invite.set(Some(info)),
                Err(err) => state.show_error(err),
            }
            short_busy.set(false);
        });
    };

    // Generate default safe ticket (EndpointId + relay only) on open.
    Effect::new(move |_| {
        if ticket_info.get_untracked().is_none() {
            generate(include_direct.get_untracked());
        }
    });

    view! {
        <div
            class="modal-backdrop"
            role="dialog"
            aria-modal="true"
            on:click=move |_| state.active_modal.set(ActiveModal::None)
        >
            <div class="modal-card" on:click=move |ev: MouseEvent| ev.stop_propagation()>
                <div class="modal-header">
                    <h2>{move || state.locale().strings().modal_my_ticket_title}</h2>
                    <button
                        class="icon-btn"
                        type="button"
                        aria-label=move || state.locale().strings().btn_close
                        on:click=move |_| state.active_modal.set(ActiveModal::None)
                    >
                        {icon_x()}
                    </button>
                </div>

                <div class="modal-body">
                    <label class="checkbox-row">
                        <input
                            type="checkbox"
                            prop:checked=move || include_direct.get()
                            on:change=move |ev| {
                                let val = event_target_checked(&ev);
                                include_direct.set(val);
                                generate(val);
                            }
                        />
                        <span>{move || state.locale().strings().modal_my_ticket_include_direct}</span>
                    </label>

                    <Show when=move || include_direct.get()>
                        <p class="warn-text">{move || state.locale().strings().modal_my_ticket_privacy_warn}</p>
                    </Show>

                    {move || {
                        let info = ticket_info.get()?;
                        // SVG is locally generated by our own Rust backend (`qrcode`), never from a peer.
                        Some(view! {
                            <div class="qr-box" inner_html=info.qr_svg></div>
                            <div class="field">
                                <textarea class="input mono" rows="3" readonly prop:value=info.ticket></textarea>
                            </div>

                            <div class="short-invite-panel">
                                <div class="short-invite-header">
                                    <span class="short-invite-title">
                                        {move || state.locale().strings().short_invite_title}
                                    </span>
                                    <button
                                        class="btn small"
                                        type="button"
                                        disabled=move || short_busy.get()
                                        on:click=generate_short
                                    >
                                        {move || state.locale().strings().short_invite_generate}
                                    </button>
                                </div>
                                {move || {
                                    let has_mailbox = state
                                        .settings
                                        .get()
                                        .mailbox_url
                                        .as_deref()
                                        .is_some_and(|u| !u.trim().is_empty());
                                    if let Some(si) = short_invite.get() {
                                        let code_copy = si.code.clone();
                                        view! {
                                            <div class="short-code-row">
                                                <span class="short-code-digits">{si.code}</span>
                                                <button
                                                    class="btn small primary"
                                                    type="button"
                                                    on:click=move |_| {
                                                        ipc::copy_to_clipboard(code_copy.clone());
                                                        short_copied.set(true);
                                                    }
                                                >
                                                    {move || {
                                                        if short_copied.get() {
                                                            state.locale().strings().btn_copied
                                                        } else {
                                                            state.locale().strings().btn_copy
                                                        }
                                                    }}
                                                </button>
                                            </div>
                                            <p class="hint-text">{move || state.locale().strings().short_invite_hint}</p>
                                        }
                                        .into_any()
                                    } else if !has_mailbox {
                                        view! {
                                            <p class="hint-text">{move || state.locale().strings().short_invite_need_mailbox}</p>
                                        }
                                        .into_any()
                                    } else {
                                        view! {
                                            <p class="hint-text">{move || state.locale().strings().short_invite_hint}</p>
                                        }
                                        .into_any()
                                    }
                                }}
                            </div>
                        })
                    }}
                </div>

                {move || {
                    let info = ticket_info.get()?;
                    let ticket_copy = info.ticket.clone();
                    Some(view! {
                        <div class="modal-actions">
                            <button
                                class="btn"
                                type="button"
                                on:click=move |_| generate(include_direct.get_untracked())
                            >
                                {move || state.locale().strings().modal_my_ticket_regenerate}
                            </button>
                            <button
                                class="btn primary"
                                type="button"
                                on:click=move |_| {
                                    ipc::copy_to_clipboard(ticket_copy.clone());
                                    copied.set(true);
                                }
                            >
                                {move || {
                                    if copied.get() {
                                        state.locale().strings().btn_copied
                                    } else {
                                        state.locale().strings().btn_copy
                                    }
                                }}
                            </button>
                        </div>
                    })
                }}
            </div>
        </div>
    }
}

#[component]
fn SafetyNumberModal(
    peer_id: String,
    peer_name: String,
    info: shared::ui_types::SafetyNumberInfo,
) -> impl IntoView {
    let state = expect_context::<AppUiState>();
    let pid_verify = peer_id.clone();

    view! {
        <div
            class="modal-backdrop"
            role="dialog"
            aria-modal="true"
            on:click=move |_| state.active_modal.set(ActiveModal::None)
        >
            <div class="modal-card" on:click=move |ev: MouseEvent| ev.stop_propagation()>
                <div class="modal-header">
                    <h2>{move || state.locale().strings().modal_safety_title} " — " {peer_name}</h2>
                    <button
                        class="icon-btn"
                        type="button"
                        aria-label=move || state.locale().strings().btn_close
                        on:click=move |_| state.active_modal.set(ActiveModal::None)
                    >
                        {icon_x()}
                    </button>
                </div>
                <div class="modal-body">
                    <p class="hint-text">{move || state.locale().strings().modal_safety_desc}</p>
                    <div class="safety-digits">{info.formatted}</div>
                    <div class="qr-box" inner_html=info.qr_svg></div>
                </div>
                <div class="modal-actions">
                    <button
                        class="btn ghost"
                        type="button"
                        on:click=move |_| state.active_modal.set(ActiveModal::None)
                    >
                        {move || state.locale().strings().btn_close}
                    </button>
                    <button
                        class="btn primary"
                        type="button"
                        on:click=move |_| {
                            let pid = pid_verify.clone();
                            spawn_local(async move {
                                match ipc::set_contact_trust(pid, true).await {
                                    Ok(_) => {
                                        state.refresh_contacts().await;
                                        state.active_modal.set(ActiveModal::None);
                                    }
                                    Err(err) => state.show_error(err),
                                }
                            });
                        }
                    >
                        {move || state.locale().strings().btn_mark_verified}
                    </button>
                </div>
            </div>
        </div>
    }
}

#[component]
fn SettingsModal() -> impl IntoView {
    let state = expect_context::<AppUiState>();
    let current = state.settings.get_untracked();
    let current_name = state
        .identity
        .get_untracked()
        .map(|i| i.display_name)
        .unwrap_or_default();

    let display_name = RwSignal::new(current_name);
    let download_dir = RwSignal::new(current.download_dir);
    let mdns_enabled = RwSignal::new(current.mdns_enabled);
    let language = RwSignal::new(current.language);
    let max_concurrent = RwSignal::new(current.max_concurrent_transfers.to_string());
    let orphan_days = RwSignal::new(current.orphan_part_retention_days.to_string());
    let upload_limit = RwSignal::new(current.upload_limit_kbps.to_string());
    let download_limit = RwSignal::new(current.download_limit_kbps.to_string());
    let mailbox_url = RwSignal::new(current.mailbox_url.clone().unwrap_or_default());
    let theme = RwSignal::new(current.theme);
    let auto_resume_transfers = RwSignal::new(current.auto_resume_transfers);
    let notifications_enabled = RwSignal::new(current.notifications_enabled);
    let lan_nearby_enabled = RwSignal::new(current.lan_nearby_enabled);
    let minimize_to_tray = RwSignal::new(current.minimize_to_tray);
    let export_status = RwSignal::new(Option::<String>::None);
    let update_status = RwSignal::new(Option::<shared::ui_types::UpdateCheckResult>::None);
    let update_busy = RwSignal::new(false);

    let on_save = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let mut updated = state.settings.get_untracked();
        updated.download_dir = download_dir.get_untracked();
        updated.mdns_enabled = mdns_enabled.get_untracked();
        updated.language = language.get_untracked();
        updated.theme = theme.get_untracked();
        updated.auto_resume_transfers = auto_resume_transfers.get_untracked();
        updated.notifications_enabled = notifications_enabled.get_untracked();
        updated.lan_nearby_enabled = lan_nearby_enabled.get_untracked();
        updated.minimize_to_tray = minimize_to_tray.get_untracked();
        if let Ok(n) = max_concurrent.get_untracked().trim().parse::<usize>() {
            updated.max_concurrent_transfers = n;
        }
        if let Ok(days) = orphan_days.get_untracked().trim().parse::<u32>() {
            updated.orphan_part_retention_days = days;
        }
        if let Ok(kbps) = upload_limit.get_untracked().trim().parse::<u64>() {
            updated.upload_limit_kbps = kbps;
        }
        if let Ok(kbps) = download_limit.get_untracked().trim().parse::<u64>() {
            updated.download_limit_kbps = kbps;
        }
        let mb_trimmed = mailbox_url.get_untracked().trim().to_owned();
        updated.mailbox_url = if mb_trimmed.is_empty() {
            None
        } else {
            Some(mb_trimmed)
        };
        let new_name = display_name.get_untracked().trim().to_owned();

        spawn_local(async move {
            if !new_name.is_empty()
                && let Err(err) = ipc::set_display_name(new_name).await
            {
                state.show_error(err);
                return;
            }
            match ipc::update_settings(updated.clone()).await {
                Ok(()) => {
                    state.settings.set(updated);
                    if let Ok(id) = ipc::get_identity().await {
                        state.identity.set(Some(id));
                    }
                    state.active_modal.set(ActiveModal::None);
                }
                Err(err) => state.show_error(err),
            }
        });
    };

    view! {
        <div
            class="modal-backdrop"
            role="dialog"
            aria-modal="true"
            on:click=move |_| state.active_modal.set(ActiveModal::None)
        >
            <form
                class="modal-card wide"
                on:click=move |ev: MouseEvent| ev.stop_propagation()
                on:submit=on_save
            >
                <div class="modal-header">
                    <h2>{move || state.locale().strings().modal_settings_title}</h2>
                    <button
                        class="icon-btn"
                        type="button"
                        aria-label=move || state.locale().strings().btn_close
                        on:click=move |_| state.active_modal.set(ActiveModal::None)
                    >
                        {icon_x()}
                    </button>
                </div>

                <div class="modal-body">
                    <div class="modal-section first">
                        <p class="modal-section-title">
                            {move || state.locale().strings().section_settings_general}
                        </p>

                        <div class="field">
                            <label>{move || state.locale().strings().settings_display_name}</label>
                            <input
                                class="input"
                                type="text"
                                prop:value=move || display_name.get()
                                on:input=move |ev| display_name.set(event_target_value(&ev))
                            />
                        </div>

                        <div class="field">
                            <label>{move || state.locale().strings().settings_download_dir}</label>
                            <div class="input-row">
                                <input
                                    class="input"
                                    type="text"
                                    prop:value=move || download_dir.get()
                                    on:input=move |ev| download_dir.set(event_target_value(&ev))
                                />
                                <button
                                    class="btn"
                                    type="button"
                                    on:click=move |_| {
                                        spawn_local(async move {
                                            if let Ok(Some(dir)) = ipc::pick_directory_path().await {
                                                download_dir.set(dir);
                                            }
                                        });
                                    }
                                >
                                    {move || state.locale().strings().btn_choose_folder}
                                </button>
                            </div>
                        </div>

                        <div class="field-grid-2">
                            <div class="field">
                                <label>{move || state.locale().strings().settings_language}</label>
                                <select
                                    class="select"
                                    on:change=move |ev| {
                                        let lang = match event_target_value(&ev).as_str() {
                                            "vi" => Language::Vi,
                                            "en" => Language::En,
                                            _ => Language::System,
                                        };
                                        language.set(lang);
                                    }
                                >
                                    <option value="system" selected=move || language.get() == Language::System>
                                        {move || state.locale().strings().settings_lang_system}
                                    </option>
                                    <option value="vi" selected=move || language.get() == Language::Vi>
                                        {move || state.locale().strings().settings_lang_vi}
                                    </option>
                                    <option value="en" selected=move || language.get() == Language::En>
                                        {move || state.locale().strings().settings_lang_en}
                                    </option>
                                </select>
                            </div>

                            <div class="field">
                                <label>{move || state.locale().strings().settings_theme}</label>
                                <select
                                    class="select"
                                    on:change=move |ev| {
                                        let next = match event_target_value(&ev).as_str() {
                                            "light" => Theme::Light,
                                            "system" => Theme::System,
                                            _ => Theme::Dark,
                                        };
                                        theme.set(next);
                                    }
                                >
                                    <option value="dark" selected=move || theme.get() == Theme::Dark>
                                        {move || state.locale().strings().theme_dark}
                                    </option>
                                    <option value="light" selected=move || theme.get() == Theme::Light>
                                        {move || state.locale().strings().theme_light}
                                    </option>
                                    <option value="system" selected=move || theme.get() == Theme::System>
                                        {move || state.locale().strings().theme_system}
                                    </option>
                                </select>
                            </div>
                        </div>
                    </div>

                    <div class="modal-section">
                        <p class="modal-section-title">
                            {move || state.locale().strings().section_settings_transfers}
                        </p>

                        <div class="field-grid-2">
                            <div class="field">
                                <label>{move || state.locale().strings().settings_max_concurrent}</label>
                                <input
                                    class="input"
                                    type="number"
                                    min="1"
                                    max="32"
                                    prop:value=move || max_concurrent.get()
                                    on:input=move |ev| max_concurrent.set(event_target_value(&ev))
                                />
                            </div>
                            <div class="field">
                                <label>{move || state.locale().strings().settings_orphan_days}</label>
                                <input
                                    class="input"
                                    type="number"
                                    min="0"
                                    max="3650"
                                    prop:value=move || orphan_days.get()
                                    on:input=move |ev| orphan_days.set(event_target_value(&ev))
                                />
                            </div>
                        </div>

                        <div class="field">
                            <label>{move || state.locale().strings().settings_upload_limit}</label>
                            <div class="preset-row">
                                <button class="btn small" type="button" on:click=move |_| upload_limit.set("0".to_owned())>
                                    {move || state.locale().strings().bandwidth_unlimited}
                                </button>
                                <button class="btn small mono" type="button" on:click=move |_| upload_limit.set("1024".to_owned())>
                                    "1 MB/s"
                                </button>
                                <button class="btn small mono" type="button" on:click=move |_| upload_limit.set("5120".to_owned())>
                                    "5 MB/s"
                                </button>
                                <button class="btn small mono" type="button" on:click=move |_| upload_limit.set("10240".to_owned())>
                                    "10 MB/s"
                                </button>
                            </div>
                            <input
                                class="input"
                                type="number"
                                min="0"
                                max="10000000"
                                prop:value=move || upload_limit.get()
                                on:input=move |ev| upload_limit.set(event_target_value(&ev))
                            />
                        </div>

                        <div class="field">
                            <label>{move || state.locale().strings().settings_download_limit}</label>
                            <div class="preset-row">
                                <button class="btn small" type="button" on:click=move |_| download_limit.set("0".to_owned())>
                                    {move || state.locale().strings().bandwidth_unlimited}
                                </button>
                                <button class="btn small mono" type="button" on:click=move |_| download_limit.set("1024".to_owned())>
                                    "1 MB/s"
                                </button>
                                <button class="btn small mono" type="button" on:click=move |_| download_limit.set("5120".to_owned())>
                                    "5 MB/s"
                                </button>
                                <button class="btn small mono" type="button" on:click=move |_| download_limit.set("10240".to_owned())>
                                    "10 MB/s"
                                </button>
                            </div>
                            <input
                                class="input"
                                type="number"
                                min="0"
                                max="10000000"
                                prop:value=move || download_limit.get()
                                on:input=move |ev| download_limit.set(event_target_value(&ev))
                            />
                        </div>
                    </div>

                    <div class="modal-section">
                        <p class="modal-section-title">
                            {move || state.locale().strings().section_settings_network}
                        </p>

                        <div class="field">
                            <label>{move || state.locale().strings().settings_mailbox_url}</label>
                            <input
                                class="input mono"
                                type="text"
                                placeholder="http://127.0.0.1:8787"
                                prop:value=move || mailbox_url.get()
                                on:input=move |ev| mailbox_url.set(event_target_value(&ev))
                            />
                        </div>

                        <label class="checkbox-row">
                            <input
                                type="checkbox"
                                prop:checked=move || mdns_enabled.get()
                                on:change=move |ev| mdns_enabled.set(event_target_checked(&ev))
                            />
                            <span>{move || state.locale().strings().settings_mdns}</span>
                        </label>

                        <label class="checkbox-row">
                            <input
                                type="checkbox"
                                prop:checked=move || lan_nearby_enabled.get()
                                on:change=move |ev| lan_nearby_enabled.set(event_target_checked(&ev))
                            />
                            <span>{move || state.locale().strings().settings_lan_nearby}</span>
                        </label>

                        <label class="checkbox-row">
                            <input
                                type="checkbox"
                                prop:checked=move || minimize_to_tray.get()
                                on:change=move |ev| minimize_to_tray.set(event_target_checked(&ev))
                            />
                            <span>{move || state.locale().strings().settings_minimize_tray}</span>
                        </label>

                        <label class="checkbox-row">
                            <input
                                type="checkbox"
                                prop:checked=move || auto_resume_transfers.get()
                                on:change=move |ev| auto_resume_transfers.set(event_target_checked(&ev))
                            />
                            <span>{move || state.locale().strings().settings_auto_resume}</span>
                        </label>

                        <label class="checkbox-row">
                            <input
                                type="checkbox"
                                prop:checked=move || notifications_enabled.get()
                                on:change=move |ev| notifications_enabled.set(event_target_checked(&ev))
                            />
                            <span>{move || state.locale().strings().settings_notifications}</span>
                        </label>

                        <div class="preset-row">
                            <button
                                class="btn small"
                                type="button"
                                on:click=move |_| {
                                    spawn_local(async move {
                                        match ipc::export_diagnostic_logs().await {
                                            Ok(path) => export_status.set(Some(path)),
                                            Err(err) => state.show_error(err),
                                        }
                                    });
                                }
                            >
                                {move || state.locale().strings().btn_export_logs}
                            </button>
                            <button
                                class="btn small"
                                type="button"
                                disabled=move || update_busy.get()
                                on:click=move |_| {
                                    update_busy.set(true);
                                    spawn_local(async move {
                                        match ipc::check_update().await {
                                            Ok(res) => update_status.set(Some(res)),
                                            Err(err) => state.show_error(err),
                                        }
                                        update_busy.set(false);
                                    });
                                }
                            >
                                {move || {
                                    if update_busy.get() {
                                        state.locale().strings().update_checking
                                    } else {
                                        state.locale().strings().btn_check_update
                                    }
                                }}
                            </button>
                        </div>

                        {move || {
                            let res = update_status.get()?;
                            let s = state.locale().strings();
                            if !res.configured {
                                Some(view! {
                                    <p class="hint-text">
                                        {s.update_not_configured} " · v" {res.current_version}
                                    </p>
                                }.into_any())
                            } else if res.available {
                                let ver = res.version.unwrap_or_default();
                                Some(view! {
                                    <div class="input-row">
                                        <p class="hint-text">
                                            {s.update_available_prefix} " v" {ver}
                                        </p>
                                        <button
                                            class="btn small primary"
                                            type="button"
                                            disabled=move || update_busy.get()
                                            on:click=move |_| {
                                                update_busy.set(true);
                                                spawn_local(async move {
                                                    if let Err(err) = ipc::install_update(false).await {
                                                        state.show_error(err);
                                                        update_busy.set(false);
                                                    }
                                                });
                                            }
                                        >
                                            {move || state.locale().strings().btn_install_update}
                                        </button>
                                    </div>
                                }.into_any())
                            } else {
                                Some(view! {
                                    <p class="hint-text">
                                        {s.update_up_to_date} " · v" {res.current_version}
                                    </p>
                                }.into_any())
                            }
                        }}
                        {move || {
                            let path = export_status.get()?;
                            Some(view! {
                                <p class="hint-text">
                                    {move || state.locale().strings().logs_exported_prefix}
                                    " "
                                    <code>{path}</code>
                                </p>
                            })
                        }}
                    </div>
                </div>

                <div class="modal-actions">
                    <button
                        class="btn ghost"
                        type="button"
                        on:click=move |_| state.active_modal.set(ActiveModal::None)
                    >
                        {move || state.locale().strings().btn_close}
                    </button>
                    <button class="btn primary" type="submit">
                        {move || state.locale().strings().btn_save}
                    </button>
                </div>
            </form>
        </div>
    }
}

#[component]
fn MultiSendModal() -> impl IntoView {
    let state = expect_context::<AppUiState>();
    let selected_peers = RwSignal::new(Vec::<String>::new());
    let selected_files = RwSignal::new(Vec::<String>::new());
    let selected_folder = RwSignal::new(Option::<String>::None);

    let toggle_peer = move |peer_id: String, checked: bool| {
        selected_peers.update(|list| {
            if checked {
                if !list.contains(&peer_id) {
                    list.push(peer_id);
                }
            } else {
                list.retain(|p| p != &peer_id);
            }
        });
    };

    let on_pick_files = move |_| {
        spawn_local(async move {
            match ipc::pick_multiple_file_paths().await {
                Ok(paths) if !paths.is_empty() => {
                    selected_folder.set(None);
                    selected_files.set(paths);
                }
                Ok(_) => {}
                Err(err) => state.show_error(err),
            }
        });
    };

    let on_pick_folder = move |_| {
        spawn_local(async move {
            match ipc::pick_directory_path().await {
                Ok(Some(dir)) => {
                    selected_files.set(Vec::new());
                    selected_folder.set(Some(dir));
                }
                Ok(None) => {}
                Err(err) => state.show_error(err),
            }
        });
    };

    let on_send = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let peers = selected_peers.get_untracked();
        if peers.is_empty() {
            return;
        }
        let folder = selected_folder.get_untracked();
        let files = selected_files.get_untracked();
        spawn_local(async move {
            let res = if let Some(dir) = folder {
                ipc::offer_folder(peers, dir).await.map(|_| ())
            } else if !files.is_empty() {
                ipc::send_files_to_peers(peers, files).await.map(|_| ())
            } else {
                return;
            };
            match res {
                Ok(()) => {
                    state.active_modal.set(ActiveModal::None);
                    state.refresh_transfers().await;
                }
                Err(err) => state.show_error(err),
            }
        });
    };

    view! {
        <div
            class="modal-backdrop"
            role="dialog"
            aria-modal="true"
            on:click=move |_| state.active_modal.set(ActiveModal::None)
        >
            <form
                class="modal-card"
                on:click=move |ev: MouseEvent| ev.stop_propagation()
                on:submit=on_send
            >
                <div class="modal-header">
                    <h2>{move || state.locale().strings().modal_multi_send_title}</h2>
                    <button
                        class="icon-btn"
                        type="button"
                        aria-label=move || state.locale().strings().btn_close
                        on:click=move |_| state.active_modal.set(ActiveModal::None)
                    >
                        {icon_x()}
                    </button>
                </div>

                <div class="modal-body">
                    <div class="field">
                        <label>{move || state.locale().strings().multi_send_select_peers}</label>
                        <div class="scroll-list">
                            <For
                                each=move || state.contacts.get()
                                key=|c| c.peer_id.clone()
                                children=move |contact| {
                                    let pid_check = contact.peer_id.clone();
                                    let pid_toggle = contact.peer_id.clone();
                                    view! {
                                        <label class="checkbox-row">
                                            <input
                                                type="checkbox"
                                                prop:checked=move || selected_peers.get().contains(&pid_check)
                                                on:change=move |ev| {
                                                    toggle_peer(pid_toggle.clone(), event_target_checked(&ev));
                                                }
                                            />
                                            <span>{contact.display_name}</span>
                                        </label>
                                    }
                                }
                            />
                        </div>
                    </div>

                    <div class="preset-row">
                        <button class="btn" type="button" on:click=on_pick_files>
                            {move || state.locale().strings().multi_send_pick_files}
                        </button>
                        <button class="btn" type="button" on:click=on_pick_folder>
                            {move || state.locale().strings().multi_send_pick_folder}
                        </button>
                    </div>

                    {move || {
                        if let Some(dir) = selected_folder.get() {
                            Some(view! {
                                <p class="hint-text">
                                    {move || state.locale().strings().multi_send_selected_label}
                                    ": "
                                    <code>{dir}</code>
                                </p>
                            }.into_any())
                        } else {
                            let count = selected_files.get().len();
                            if count > 0 {
                                Some(view! {
                                    <p class="hint-text tabular">
                                        {move || state.locale().strings().multi_send_selected_label}
                                        ": "
                                        {count}
                                    </p>
                                }.into_any())
                            } else {
                                None
                            }
                        }
                    }}
                </div>

                <div class="modal-actions">
                    <button
                        class="btn ghost"
                        type="button"
                        on:click=move |_| state.active_modal.set(ActiveModal::None)
                    >
                        {move || state.locale().strings().btn_close}
                    </button>
                    <button
                        class="btn primary"
                        type="submit"
                        disabled=move || {
                            selected_peers.get().is_empty()
                                || (selected_folder.get().is_none() && selected_files.get().is_empty())
                        }
                    >
                        {move || state.locale().strings().btn_send}
                    </button>
                </div>
            </form>
        </div>
    }
}

#[component]
fn CreateGroupModal() -> impl IntoView {
    let state = expect_context::<AppUiState>();
    let group_name = RwSignal::new(String::new());
    let selected_members = RwSignal::new(Vec::<String>::new());

    let toggle_member = move |peer_id: String, checked: bool| {
        selected_members.update(|list| {
            if checked {
                if !list.contains(&peer_id) {
                    list.push(peer_id);
                }
            } else {
                list.retain(|p| p != &peer_id);
            }
        });
    };

    let on_create = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let name = group_name.get_untracked().trim().to_owned();
        if name.is_empty() {
            return;
        }
        let members = selected_members.get_untracked();
        spawn_local(async move {
            match ipc::create_group(name, members).await {
                Ok(group) => {
                    state.active_modal.set(ActiveModal::None);
                    state.refresh_groups().await;
                    state.select_group(group.group_id);
                }
                Err(err) => state.show_error(err),
            }
        });
    };

    view! {
        <div
            class="modal-backdrop"
            role="dialog"
            aria-modal="true"
            on:click=move |_| state.active_modal.set(ActiveModal::None)
        >
            <form
                class="modal-card"
                on:click=move |ev: MouseEvent| ev.stop_propagation()
                on:submit=on_create
            >
                <div class="modal-header">
                    <h2>{move || state.locale().strings().modal_create_group_title}</h2>
                    <button
                        class="icon-btn"
                        type="button"
                        aria-label=move || state.locale().strings().btn_close
                        on:click=move |_| state.active_modal.set(ActiveModal::None)
                    >
                        {icon_x()}
                    </button>
                </div>

                <div class="modal-body">
                    <div class="field">
                        <label>{move || state.locale().strings().group_name_label}</label>
                        <input
                            class="input"
                            type="text"
                            prop:value=move || group_name.get()
                            on:input=move |ev| group_name.set(event_target_value(&ev))
                        />
                    </div>

                    <div class="field">
                        <label>{move || state.locale().strings().group_members_label}</label>
                        <div class="scroll-list">
                            <For
                                each=move || state.contacts.get()
                                key=|c| c.peer_id.clone()
                                children=move |contact| {
                                    let pid_check = contact.peer_id.clone();
                                    let pid_toggle = contact.peer_id.clone();
                                    view! {
                                        <label class="checkbox-row">
                                            <input
                                                type="checkbox"
                                                prop:checked=move || selected_members.get().contains(&pid_check)
                                                on:change=move |ev| {
                                                    toggle_member(pid_toggle.clone(), event_target_checked(&ev));
                                                }
                                            />
                                            <span>{contact.display_name}</span>
                                        </label>
                                    }
                                }
                            />
                        </div>
                    </div>
                </div>

                <div class="modal-actions">
                    <button
                        class="btn ghost"
                        type="button"
                        on:click=move |_| state.active_modal.set(ActiveModal::None)
                    >
                        {move || state.locale().strings().btn_close}
                    </button>
                    <button
                        class="btn primary"
                        type="submit"
                        disabled=move || group_name.get().trim().is_empty()
                    >
                        {move || state.locale().strings().btn_create_group}
                    </button>
                </div>
            </form>
        </div>
    }
}

#[component]
fn LinkedDevicesModal() -> impl IntoView {
    let state = expect_context::<AppUiState>();
    let syncing = RwSignal::new(false);

    view! {
        <div
            class="modal-backdrop"
            role="dialog"
            aria-modal="true"
            on:click=move |_| state.active_modal.set(ActiveModal::None)
        >
            <div class="modal-card" on:click=move |ev: MouseEvent| ev.stop_propagation()>
                <div class="modal-header">
                    <h2>{move || state.locale().strings().modal_devices_title}</h2>
                    <button
                        class="icon-btn"
                        type="button"
                        aria-label=move || state.locale().strings().btn_close
                        on:click=move |_| state.active_modal.set(ActiveModal::None)
                    >
                        {icon_x()}
                    </button>
                </div>

                <div class="modal-body">
                    <div class="scroll-list">
                        <For
                            each=move || state.linked_devices.get()
                            key=|d| (d.device_id.clone(), d.revoked)
                            children=move |dev| {
                                let short_dev = short_hex_id(&dev.device_id).to_owned();
                                let dev_id_revoke = dev.device_id.clone();
                                let is_local = dev.is_local;
                                let revoked = dev.revoked;
                                view! {
                                    <div class="device-row">
                                        <div class="device-row-info">
                                            <code>{short_dev}</code>
                                            {is_local.then(|| view! {
                                                <span class="tag verified">
                                                    {move || state.locale().strings().device_this_label}
                                                </span>
                                            })}
                                            {revoked.then(|| view! {
                                                <span class="tag">
                                                    {move || state.locale().strings().device_revoked_label}
                                                </span>
                                            })}
                                        </div>
                                        {(!is_local && !revoked).then(|| view! {
                                            <button
                                                class="btn small danger"
                                                type="button"
                                                on:click=move |_| {
                                                    let id = dev_id_revoke.clone();
                                                    spawn_local(async move {
                                                        match ipc::revoke_device(id).await {
                                                            Ok(()) => state.refresh_linked_devices().await,
                                                            Err(err) => state.show_error(err),
                                                        }
                                                    });
                                                }
                                            >
                                                {move || state.locale().strings().btn_revoke_device}
                                            </button>
                                        })}
                                    </div>
                                }
                            }
                        />
                    </div>
                </div>

                <div class="modal-actions">
                    <button
                        class="btn"
                        type="button"
                        disabled=move || syncing.get()
                        on:click=move |_| {
                            syncing.set(true);
                            spawn_local(async move {
                                match ipc::sync_from_mailbox().await {
                                    Ok(_) => {
                                        state.refresh_contacts().await;
                                        state.refresh_groups().await;
                                        state.refresh_linked_devices().await;
                                    }
                                    Err(err) => state.show_error(err),
                                }
                                syncing.set(false);
                            });
                        }
                    >
                        {move || state.locale().strings().btn_sync_mailbox}
                    </button>
                    <button
                        class="btn primary"
                        type="button"
                        on:click=move |_| state.active_modal.set(ActiveModal::None)
                    >
                        {move || state.locale().strings().btn_close}
                    </button>
                </div>
            </div>
        </div>
    }
}

#[component]
fn QuickSearchModal() -> impl IntoView {
    let state = expect_context::<AppUiState>();
    let query = RwSignal::new(String::new());

    let filtered_contacts = Memo::new(move |_| {
        let q = query.get().trim().to_ascii_lowercase();
        state
            .contacts
            .get()
            .into_iter()
            .filter(|c| q.is_empty() || c.display_name.to_ascii_lowercase().contains(&q))
            .collect::<Vec<_>>()
    });

    let filtered_groups = Memo::new(move |_| {
        let q = query.get().trim().to_ascii_lowercase();
        state
            .groups
            .get()
            .into_iter()
            .filter(|g| q.is_empty() || g.name.to_ascii_lowercase().contains(&q))
            .collect::<Vec<_>>()
    });

    view! {
        <div
            class="modal-backdrop"
            role="dialog"
            aria-modal="true"
            on:click=move |_| state.active_modal.set(ActiveModal::None)
        >
            <div class="modal-card" on:click=move |ev: MouseEvent| ev.stop_propagation()>
                <div class="modal-header">
                    <h2>{move || state.locale().strings().modal_quick_search_title}</h2>
                    <span class="kbd-group" aria-hidden="true">
                        <kbd class="kbd">"Esc"</kbd>
                    </span>
                </div>

                <div class="modal-body">
                    <div class="field">
                        <input
                            class="input"
                            type="text"
                            autofocus=true
                            placeholder=move || state.locale().strings().quick_search_placeholder
                            prop:value=move || query.get()
                            on:input=move |ev| query.set(event_target_value(&ev))
                        />
                    </div>
                    <div class="scroll-list">
                        <For
                            each=move || filtered_contacts.get()
                            key=|c| c.peer_id.clone()
                            children=move |c| {
                                let pid = c.peer_id.clone();
                                let status = c.status;
                                view! {
                                    <button
                                        class="sidebar-row contact-item"
                                        type="button"
                                        on:click=move |_| {
                                            state.select_peer(pid.clone());
                                            state.active_modal.set(ActiveModal::None);
                                        }
                                    >
                                        <span class="sidebar-icon-slot">
                                            <span class=signal_dot_class(status)></span>
                                        </span>
                                        <span class="sidebar-row-label">{c.display_name}</span>
                                        <span class="sidebar-row-meta">
                                            {move || state.locale().peer_status_label(status)}
                                        </span>
                                    </button>
                                }
                            }
                        />
                        <For
                            each=move || filtered_groups.get()
                            key=|g| g.group_id.clone()
                            children=move |g| {
                                let gid = g.group_id.clone();
                                let count = g.members.len();
                                view! {
                                    <button
                                        class="sidebar-row contact-item"
                                        type="button"
                                        on:click=move |_| {
                                            state.select_group(gid.clone());
                                            state.active_modal.set(ActiveModal::None);
                                        }
                                    >
                                        <span class="sidebar-icon-slot">{icon_hash()}</span>
                                        <span class="sidebar-row-label">{g.name}</span>
                                        <span class="sidebar-row-meta">{count}</span>
                                    </button>
                                }
                            }
                        />
                    </div>
                </div>
            </div>
        </div>
    }
}
