//! Application modals: Pairing Request, Incoming File Offer, Add Contact,
//! My Ticket + QR, Safety Number + QR, and Settings (SPEC §12.1).

#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use shared::ui_types::{Language, TicketInfo, TicketOptions};
use wasm_bindgen_futures::spawn_local;

use crate::format::format_bytes;
use crate::ipc;
use crate::state::{ActiveModal, AppUiState};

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
                        <h2>{move || state.locale().strings().modal_pairing_request_title}</h2>
                        <p>{move || state.locale().strings().modal_pairing_request_body}</p>
                        <p>
                            <strong>{req.display_name}</strong>
                            " (" <code>{req.short_id}</code> ")"
                        </p>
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
                        <h2>{move || state.locale().strings().modal_file_offer_title}</h2>
                        <p><strong>{offer.file_name}</strong></p>
                        <p>{move || state.locale().strings().modal_file_offer_from} " " {peer_label}</p>
                        <p>{move || state.locale().strings().modal_file_offer_size} " " {format_bytes(offer.size)}</p>
                        <div class="field">
                            <label>{move || state.locale().strings().settings_download_dir}</label>
                            <div style="display: flex; gap: 8px;">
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
            match ipc::add_contact_from_ticket(raw).await {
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
        <div class="modal-backdrop" role="dialog" aria-modal="true">
            <form class="modal-card" on:submit=on_submit>
                <h2>{move || state.locale().strings().modal_add_contact_title}</h2>
                <p class="hint-text">{move || state.locale().strings().modal_add_contact_hint}</p>
                <div class="field">
                    <textarea
                        class="input"
                        rows="3"
                        placeholder=move || state.locale().strings().modal_add_contact_placeholder
                        prop:value=move || ticket_input.get()
                        on:input=move |ev| ticket_input.set(event_target_value(&ev))
                    ></textarea>
                </div>
                <div class="modal-actions">
                    <button
                        class="btn"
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

    // Generate default safe ticket (EndpointId + relay only) on open.
    Effect::new(move |_| {
        if ticket_info.get_untracked().is_none() {
            generate(include_direct.get_untracked());
        }
    });

    view! {
        <div class="modal-backdrop" role="dialog" aria-modal="true">
            <div class="modal-card">
                <h2>{move || state.locale().strings().modal_my_ticket_title}</h2>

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
                    let ticket_copy = info.ticket.clone();
                    // SVG is locally generated by our own Rust backend (`qrcode`), never from a peer.
                    Some(view! {
                        <div class="qr-box" inner_html=info.qr_svg></div>
                        <div class="field">
                            <textarea class="input" rows="3" readonly prop:value=info.ticket></textarea>
                        </div>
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
                            <button
                                class="btn"
                                type="button"
                                on:click=move |_| state.active_modal.set(ActiveModal::None)
                            >
                                {move || state.locale().strings().btn_close}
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
        <div class="modal-backdrop" role="dialog" aria-modal="true">
            <div class="modal-card">
                <h2>{move || state.locale().strings().modal_safety_title} " — " {peer_name}</h2>
                <p class="hint-text">{move || state.locale().strings().modal_safety_desc}</p>
                <div class="safety-digits">{info.formatted}</div>
                <div class="qr-box" inner_html=info.qr_svg></div>
                <div class="modal-actions">
                    <button
                        class="btn"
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
    let minimize_to_tray = RwSignal::new(current.minimize_to_tray);
    let export_status = RwSignal::new(Option::<String>::None);

    let on_save = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let mut updated = state.settings.get_untracked();
        updated.download_dir = download_dir.get_untracked();
        updated.mdns_enabled = mdns_enabled.get_untracked();
        updated.language = language.get_untracked();
        updated.minimize_to_tray = minimize_to_tray.get_untracked();
        if let Ok(n) = max_concurrent.get_untracked().trim().parse::<usize>() {
            updated.max_concurrent_transfers = n;
        }
        if let Ok(days) = orphan_days.get_untracked().trim().parse::<u32>() {
            updated.orphan_part_retention_days = days;
        }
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
        <div class="modal-backdrop" role="dialog" aria-modal="true">
            <form class="modal-card" on:submit=on_save>
                <h2>{move || state.locale().strings().modal_settings_title}</h2>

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
                    <div style="display: flex; gap: 8px;">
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
                        prop:checked=move || minimize_to_tray.get()
                        on:change=move |ev| minimize_to_tray.set(event_target_checked(&ev))
                    />
                    <span>{move || state.locale().strings().settings_minimize_tray}</span>
                </label>

                <div class="field" style="margin-top: 10px;">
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
                    {move || {
                        let path = export_status.get()?;
                        Some(view! {
                            <p class="hint-text" style="margin-top: 6px;">
                                {move || state.locale().strings().logs_exported_prefix}
                                " "
                                <code>{path}</code>
                            </p>
                        })
                    }}
                </div>

                <div class="modal-actions">
                    <button
                        class="btn"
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
