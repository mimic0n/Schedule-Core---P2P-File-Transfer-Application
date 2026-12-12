//! Root Leptos application component assembling Sidebar, ChatPane, Modals,
//! Theme synchronization, Global Keyboard Shortcuts, Drop Overlay, and Toasts.

#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use shared::ui_types::Theme;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;

use crate::components::chat::ChatPane;
use crate::components::icons::{icon_upload, icon_x};
use crate::components::modals::Modals;
use crate::components::sidebar::Sidebar;
use crate::state::{ActiveModal, AppUiState};

fn apply_theme(theme: Theme) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let Some(doc) = window.document() else {
        return;
    };
    let Some(root) = doc.document_element() else {
        return;
    };
    let resolved = match theme {
        Theme::Dark => "dark",
        Theme::Light => "light",
        Theme::System => {
            let prefers_light = window
                .match_media("(prefers-color-scheme: light)")
                .ok()
                .flatten()
                .map(|m| m.matches())
                .unwrap_or(false);
            if prefers_light { "light" } else { "dark" }
        }
    };
    let _ = root.set_attribute("data-theme", resolved);
}

#[component]
pub fn App() -> impl IntoView {
    let state = AppUiState::new();
    provide_context(state);
    state.bootstrap();

    // Reactively apply Light / Dark / System theme to `<html data-theme="...">`.
    Effect::new(move |_| {
        apply_theme(state.settings.get().theme);
    });

    // Global keyboard shortcuts: Esc (close modal), Ctrl+K (Quick Search), Ctrl+, (Settings).
    if let Some(window) = web_sys::window() {
        let on_key =
            Closure::<dyn FnMut(web_sys::KeyboardEvent)>::new(move |ev: web_sys::KeyboardEvent| {
                let key = ev.key();
                if key == "Escape" {
                    if state.active_modal.get_untracked() != ActiveModal::None {
                        ev.prevent_default();
                        state.active_modal.set(ActiveModal::None);
                    }
                } else if (ev.ctrl_key() || ev.meta_key()) && key.eq_ignore_ascii_case("k") {
                    ev.prevent_default();
                    state.active_modal.set(ActiveModal::QuickSearch);
                } else if (ev.ctrl_key() || ev.meta_key()) && key == "," {
                    ev.prevent_default();
                    state.active_modal.set(ActiveModal::Settings);
                }
            });
        let _ = window.add_event_listener_with_callback("keydown", on_key.as_ref().unchecked_ref());
        on_key.forget();
    }

    view! {
        <div class="app-shell">
            <Sidebar />
            <ChatPane />
        </div>
        <Show when=move || state.is_dragging_files.get()>
            <div class="drop-overlay" role="status">
                <div class="drop-overlay-card">
                    {icon_upload()}
                    <div class="drop-overlay-title">
                        {move || state.locale().strings().drop_overlay_title}
                    </div>
                    <p class="hint-text">{move || state.locale().strings().drop_overlay_sub}</p>
                </div>
            </div>
        </Show>
        <Modals />
        {move || {
            let msg = state.toast_error.get()?;
            Some(view! {
                <div class="toast" role="alert">
                    <span>{msg}</span>
                    <button
                        class="icon-btn"
                        type="button"
                        aria-label=move || state.locale().strings().btn_close
                        on:click=move |_| state.toast_error.set(None)
                    >
                        {icon_x()}
                    </button>
                </div>
            })
        }}
    }
}
