//! Left sidebar: local identity, quick search, quiet navigation actions,
//! single-line contacts with live signal dots, and E2EE groups.

#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use shared::ui_types::{PeerStatus, TrustLevel};

use crate::components::icons::{
    icon_devices, icon_hash, icon_qr, icon_search, icon_settings, icon_shield_check,
    icon_user_plus, icon_users,
};
use crate::format::short_hex_id;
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
pub fn Sidebar() -> impl IntoView {
    let state = expect_context::<AppUiState>();

    view! {
        <aside class="sidebar" aria-label="Contacts">
            <div class="sidebar-top">
                <div class="sidebar-header">
                    <div class="identity-block">
                        <span class="identity-name">
                            {move || {
                                state
                                    .identity
                                    .get()
                                    .map(|id| id.display_name)
                                    .unwrap_or_else(|| "RustP2P".to_owned())
                            }}
                        </span>
                        <span class="identity-id">
                            {move || {
                                state
                                    .identity
                                    .get()
                                    .map(|id| short_hex_id(&id.peer_id).to_owned())
                                    .unwrap_or_default()
                            }}
                        </span>
                    </div>
                    <button
                        class="icon-btn compact tooltip-bottom tooltip-right"
                        type="button"
                        aria-label=move || state.locale().strings().btn_settings
                        data-tooltip=move || state.locale().strings().btn_settings
                        on:click=move |_| state.active_modal.set(ActiveModal::Settings)
                    >
                        {icon_settings()}
                    </button>
                </div>

                <button
                    class="search-trigger"
                    type="button"
                    on:click=move |_| state.active_modal.set(ActiveModal::QuickSearch)
                >
                    <span class="sidebar-icon-slot">{icon_search()}</span>
                    <span class="search-trigger-label">
                        {move || state.locale().strings().btn_search}
                    </span>
                    <span class="kbd-group" aria-hidden="true">
                        <kbd class="kbd">"Ctrl"</kbd>
                        <kbd class="kbd">"K"</kbd>
                    </span>
                </button>
            </div>

            <div class="sidebar-scroll">
                <div class="sidebar-section">
                    <button
                        class="sidebar-row"
                        type="button"
                        on:click=move |_| state.active_modal.set(ActiveModal::AddContact)
                    >
                        <span class="sidebar-icon-slot">{icon_user_plus()}</span>
                        <span class="sidebar-row-label">
                            {move || state.locale().strings().btn_add_contact}
                        </span>
                    </button>
                    <button
                        class="sidebar-row"
                        type="button"
                        on:click=move |_| state.active_modal.set(ActiveModal::MyTicket)
                    >
                        <span class="sidebar-icon-slot">{icon_qr()}</span>
                        <span class="sidebar-row-label">
                            {move || state.locale().strings().btn_my_ticket}
                        </span>
                    </button>
                    <button
                        class="sidebar-row"
                        type="button"
                        on:click=move |_| state.active_modal.set(ActiveModal::CreateGroup)
                    >
                        <span class="sidebar-icon-slot">{icon_users()}</span>
                        <span class="sidebar-row-label">
                            {move || state.locale().strings().btn_create_group}
                        </span>
                    </button>
                    <button
                        class="sidebar-row"
                        type="button"
                        on:click=move |_| state.active_modal.set(ActiveModal::LinkedDevices)
                    >
                        <span class="sidebar-icon-slot">{icon_devices()}</span>
                        <span class="sidebar-row-label">
                            {move || state.locale().strings().btn_devices}
                        </span>
                    </button>
                </div>

                <div class="sidebar-section" role="listbox" aria-label="Contacts">
                    <div class="sidebar-section-label">
                        {move || state.locale().strings().contacts_heading}
                    </div>

                    <Show
                        when=move || !state.contacts.get().is_empty()
                        fallback=move || {
                            view! {
                                <p class="sidebar-empty">
                                    {move || state.locale().strings().no_contacts_hint}
                                </p>
                            }
                        }
                    >
                        <For
                            each=move || state.contacts.get()
                            key=|c| (c.peer_id.clone(), c.status, c.trust, c.unread_count, c.display_name.clone())
                            children=move |contact| {
                                let peer_id = contact.peer_id.clone();
                                let peer_id_click = contact.peer_id.clone();
                                let short_id = short_hex_id(&contact.peer_id).to_owned();
                                let status = contact.status;
                                let trust = contact.trust;
                                let unread = contact.unread_count;
                                let display_name = contact.display_name.clone();
                                let tooltip_title = format!("{display_name} · {short_id}");

                                view! {
                                    <button
                                        type="button"
                                        role="option"
                                        title=tooltip_title
                                        class=move || {
                                            if state.selected_peer.get().as_deref() == Some(peer_id.as_str()) {
                                                "sidebar-row contact-item active"
                                            } else {
                                                "sidebar-row contact-item"
                                            }
                                        }
                                        on:click=move |_| state.select_peer(peer_id_click.clone())
                                    >
                                        <span class="sidebar-icon-slot">
                                            <span class=signal_dot_class(status)></span>
                                        </span>
                                        <span class="sidebar-row-label">{display_name}</span>
                                        {(trust == TrustLevel::Verified).then(|| {
                                            view! {
                                                <span class="sidebar-verified-mark">
                                                    {icon_shield_check()}
                                                </span>
                                            }
                                        })}
                                        {move || {
                                            if unread > 0 {
                                                view! {
                                                    <span class="sidebar-row-meta unread">{unread}</span>
                                                }
                                                .into_any()
                                            } else {
                                                view! {
                                                    <span class="sidebar-row-meta">
                                                        {state.locale().peer_status_label(status)}
                                                    </span>
                                                }
                                                .into_any()
                                            }
                                        }}
                                    </button>
                                }
                            }
                        />
                    </Show>
                </div>

                <Show when=move || {
                    let s = state.settings.get();
                    (s.mdns_enabled && s.lan_nearby_enabled) || !state.nearby_peers.get().is_empty()
                }>
                    {move || {
                        let scanning = RwSignal::new(false);
                        view! {
                            <div class="sidebar-section" role="listbox" aria-label="Nearby LAN Peers">
                                <div class="sidebar-section-label" style="display: flex; align-items: center; justify-content: space-between; gap: 6px;">
                                    <span>{move || state.locale().strings().nearby_heading}</span>
                                    <button
                                        class="btn small"
                                        type="button"
                                        style="padding: 2px 7px; font-size: 11px;"
                                        disabled=move || scanning.get()
                                        on:click=move |_| {
                                            if scanning.get_untracked() {
                                                return;
                                            }
                                            scanning.set(true);
                                            wasm_bindgen_futures::spawn_local(async move {
                                                match crate::ipc::rescan_nearby_peers().await {
                                                    Ok(list) => state.nearby_peers.set(list),
                                                    Err(err) => state.show_error(err),
                                                }
                                                scanning.set(false);
                                            });
                                        }
                                    >
                                        {move || if scanning.get() {
                                            state.locale().strings().nearby_scanning
                                        } else {
                                            state.locale().strings().btn_rescan_lan
                                        }}
                                    </button>
                                </div>
                                <Show
                                    when=move || !state.nearby_peers.get().is_empty()
                                    fallback=move || {
                                        view! {
                                            <p class="sidebar-empty">
                                                {move || state.locale().strings().nearby_empty_hint}
                                            </p>
                                        }
                                    }
                                >
                                    <For
                                        each=move || state.nearby_peers.get()
                                        key=|p| (p.peer_id.clone(), p.display_name.clone())
                                        children=move |peer| {
                                            let pid = peer.peer_id.clone();
                                            let display_name = peer.display_name.clone();
                                            let short_id = peer.short_id.clone();
                                            let tooltip_title = format!("{display_name} · {short_id}");
                                            let connecting = RwSignal::new(false);

                                            view! {
                                                <button
                                                    type="button"
                                                    role="option"
                                                    title=tooltip_title
                                                    class="sidebar-row contact-item"
                                                    disabled=move || connecting.get()
                                                    on:click=move |_| {
                                                        if connecting.get_untracked() {
                                                            return;
                                                        }
                                                        connecting.set(true);
                                                        let target = pid.clone();
                                                        wasm_bindgen_futures::spawn_local(async move {
                                                            match crate::ipc::pair_nearby_peer(target).await {
                                                                Ok(contact) => {
                                                                    state.refresh_contacts().await;
                                                                    state.refresh_nearby_peers().await;
                                                                    state.select_peer(contact.peer_id);
                                                                }
                                                                Err(err) => state.show_error(err),
                                                            }
                                                            connecting.set(false);
                                                        });
                                                    }
                                                >
                                                    <span class="sidebar-icon-slot">
                                                        <span class="signal-dot lan"></span>
                                                    </span>
                                                    <span class="sidebar-row-label">
                                                        {display_name} " " <span class="hint-text mono" style="font-size: 11px;">{short_id}</span>
                                                    </span>
                                                    <span class="sidebar-row-meta">
                                                        {move || if connecting.get() {
                                                            state.locale().strings().nearby_connecting
                                                        } else {
                                                            state.locale().strings().btn_nearby_connect
                                                        }}
                                                    </span>
                                                </button>
                                            }
                                        }
                                    />
                                </Show>
                            </div>
                        }
                    }}
                </Show>

                <Show when=move || !state.groups.get().is_empty()>
                    <div class="sidebar-section" role="listbox" aria-label="Groups">
                        <div class="sidebar-section-label">
                            {move || state.locale().strings().groups_heading}
                        </div>
                        <For
                            each=move || state.groups.get()
                            key=|g| (g.group_id.clone(), g.name.clone(), g.members.len())
                            children=move |group| {
                                let gid = group.group_id.clone();
                                let gid_click = group.group_id.clone();
                                let name = group.name.clone();
                                let member_count = group.members.len();

                                view! {
                                    <button
                                        type="button"
                                        role="option"
                                        class=move || {
                                            if state.selected_group.get().as_deref() == Some(gid.as_str()) {
                                                "sidebar-row contact-item active"
                                            } else {
                                                "sidebar-row contact-item"
                                            }
                                        }
                                        on:click=move |_| state.select_group(gid_click.clone())
                                    >
                                        <span class="sidebar-icon-slot">{icon_hash()}</span>
                                        <span class="sidebar-row-label">{name}</span>
                                        <span class="sidebar-row-meta">{member_count}</span>
                                    </button>
                                }
                            }
                        />
                    </div>
                </Show>
            </div>
        </aside>
    }
}
