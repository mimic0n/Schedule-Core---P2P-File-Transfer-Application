//! Root Leptos application component assembling Sidebar, ChatPane, Modals, and Toasts.

#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;

use crate::components::chat::ChatPane;
use crate::components::modals::Modals;
use crate::components::sidebar::Sidebar;
use crate::state::AppUiState;

#[component]
pub fn App() -> impl IntoView {
    let state = AppUiState::new();
    provide_context(state);
    state.bootstrap();

    view! {
        <div class="app-shell">
            <Sidebar />
            <ChatPane />
        </div>
        <Modals />
        {move || {
            let msg = state.toast_error.get()?;
            Some(view! {
                <div class="toast" role="alert">
                    <span>{msg}</span>
                    <button
                        class="btn small"
                        type="button"
                        on:click=move |_| state.toast_error.set(None)
                    >
                        "×"
                    </button>
                </div>
            })
        }}
    }
}
