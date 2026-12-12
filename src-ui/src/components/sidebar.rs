//! Left sidebar: local identity, pairing actions, and contact list (SPEC §12.1).

#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use shared::ui_types::{PeerStatus, TrustLevel};

use crate::format::{peer_initials, short_hex_id};
use crate::state::{ActiveModal, AppUiState};

fn status_css_class(status: PeerStatus) -> &'static str {
    match status {
        PeerStatus::Lan => "status-dot lan",
        PeerStatus::Direct => "status-dot direct",
        PeerStatus::Relay => "status-dot relay",
        PeerStatus::Offline => "status-dot offline",
    }
}

#[component]
pub fn Sidebar() -> impl IntoView {
    let state = expect_context::<AppUiState>();

    view! {
        <aside class="sidebar" aria-label="Contacts">
            <div class="sidebar-header">
                <div class="identity-block">
                    <div class="identity-name">
                        {move || {
                            state
                                .identity
                                .get()
                                .map(|id| id.display_name)
                                .unwrap_or_else(|| "RustP2P".to_owned())
                        }}
                    </div>
                    <div class="identity-id">
                        {move || {
                            state
                                .identity
                                .get()
                                .map(|id| short_hex_id(&id.peer_id).to_owned())
                                .unwrap_or_default()
                        }}
                    </div>
                </div>
                <button
                    class="icon-btn tooltip-bottom tooltip-right"
                    type="button"
                    aria-label=move || state.locale().strings().btn_settings
                    data-tooltip=move || state.locale().strings().btn_settings
                    on:click=move |_| state.active_modal.set(ActiveModal::Settings)
                >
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
                        <circle cx="12" cy="12" r="3" />
                        <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.604.852.997 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
                    </svg>
                </button>
            </div>

            <div class="sidebar-actions">
                <button
                    class="btn primary"
                    type="button"
                    on:click=move |_| state.active_modal.set(ActiveModal::AddContact)
                >
                    {move || state.locale().strings().btn_add_contact}
                </button>
                <button
                    class="btn"
                    type="button"
                    on:click=move |_| state.active_modal.set(ActiveModal::MyTicket)
                >
                    {move || state.locale().strings().btn_my_ticket}
                </button>
            </div>
            <div class="sidebar-actions" style="padding-top: 0;">
                <button
                    class="btn small"
                    type="button"
                    on:click=move |_| state.active_modal.set(ActiveModal::CreateGroup)
                >
                    {move || state.locale().strings().btn_create_group}
                </button>
                <button
                    class="btn small"
                    type="button"
                    on:click=move |_| state.active_modal.set(ActiveModal::LinkedDevices)
                >
                    {move || state.locale().strings().btn_devices}
                </button>
            </div>

            <div class="contact-list" role="listbox">
                <Show
                    when=move || !state.contacts.get().is_empty()
                    fallback=move || {
                        view! {
                            <p class="hint-text" style="padding: 12px;">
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
                            let initials = peer_initials(&contact.display_name);
                            let status = contact.status;
                            let trust = contact.trust;
                            let unread = contact.unread_count;
                            let display_name = contact.display_name.clone();

                            view! {
                                <button
                                    type="button"
                                    role="option"
                                    class=move || {
                                        if state.selected_peer.get().as_deref() == Some(peer_id.as_str()) {
                                            "contact-item active"
                                        } else {
                                            "contact-item"
                                        }
                                    }
                                    on:click=move |_| state.select_peer(peer_id_click.clone())
                                >
                                    <div class="avatar">
                                        {initials}
                                        <span class=status_css_class(status)></span>
                                    </div>
                                    <div class="contact-meta">
                                        <div class="contact-row">
                                            <span class="contact-name">{display_name}</span>
                                            {move || {
                                                if unread > 0 {
                                                    view! { <span class="badge unread">{unread}</span> }.into_any()
                                                } else {
                                                    view! { <span></span> }.into_any()
                                                }
                                            }}
                                        </div>
                                        <div class="contact-row" style="margin-top: 4px;">
                                            <span class="badge">
                                                {move || state.locale().peer_status_label(status)}
                                            </span>
                                            {move || {
                                                if trust == TrustLevel::Verified {
                                                    view! {
                                                        <span class="badge verified">
                                                            {move || state.locale().trust_label(trust)}
                                                        </span>
                                                    }
                                                    .into_any()
                                                } else {
                                                    view! { <span></span> }.into_any()
                                                }
                                            }}
                                        </div>
                                    </div>
                                </button>
                            }
                        }
                    />
                </Show>

                <Show when=move || !state.groups.get().is_empty()>
                    <div class="hint-text" style="padding: 10px 12px 4px; font-weight: 600;">
                        {move || state.locale().strings().groups_heading}
                    </div>
                    <For
                        each=move || state.groups.get()
                        key=|g| (g.group_id.clone(), g.name.clone(), g.members.len())
                        children=move |group| {
                            let gid = group.group_id.clone();
                            let gid_click = group.group_id.clone();
                            let initials = peer_initials(&group.name);
                            let name = group.name.clone();
                            let member_count = group.members.len();

                            view! {
                                <button
                                    type="button"
                                    role="option"
                                    class=move || {
                                        if state.selected_group.get().as_deref() == Some(gid.as_str()) {
                                            "contact-item active"
                                        } else {
                                            "contact-item"
                                        }
                                    }
                                    on:click=move |_| state.select_group(gid_click.clone())
                                >
                                    <div class="avatar">{initials}</div>
                                    <div class="contact-meta">
                                        <div class="contact-row">
                                            <span class="contact-name">{name}</span>
                                        </div>
                                        <div class="contact-row" style="margin-top: 4px;">
                                            <span class="badge">
                                                {member_count} " " {move || state.locale().strings().group_members_suffix}
                                            </span>
                                            <span class="badge verified">"E2EE"</span>
                                        </div>
                                    </div>
                                </button>
                            }
                        }
                    />
                </Show>
            </div>
        </aside>
    }
}
