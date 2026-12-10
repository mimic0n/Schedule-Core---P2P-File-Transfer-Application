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
                    class="btn small"
                    type="button"
                    aria-label=move || state.locale().strings().btn_settings
                    on:click=move |_| state.active_modal.set(ActiveModal::Settings)
                >
                    {move || state.locale().strings().btn_settings}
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
            </div>
        </aside>
    }
}
