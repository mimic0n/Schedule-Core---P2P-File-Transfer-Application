//! File transfer tray showing tabular progress %, EMA speed, ETA, and controls.

#![cfg(target_arch = "wasm32")]

use leptos::prelude::*;
use shared::ui_types::TransferState;
use wasm_bindgen_futures::spawn_local;

use crate::components::icons::icon_chevron_down;
use crate::format::{format_bytes, format_eta, format_speed, progress_percent};
use crate::ipc;
use crate::state::AppUiState;

fn transfer_state_class(state: TransferState) -> &'static str {
    match state {
        TransferState::Completed => "transfer-state done",
        TransferState::Transferring | TransferState::Verifying => "transfer-state active",
        TransferState::Failed | TransferState::Rejected => "transfer-state failed",
        _ => "transfer-state",
    }
}

#[component]
pub fn TransferTray() -> impl IntoView {
    let state = expect_context::<AppUiState>();
    let expanded = RwSignal::new(true);

    let visible_transfers = Memo::new(move |_| {
        let selected = state.selected_peer.get();
        let all = state.transfers.get();
        match selected {
            Some(pid) => all.into_iter().filter(|t| t.peer_id == pid).collect(),
            None => all,
        }
    });

    view! {
        <Show when=move || !visible_transfers.get().is_empty()>
            <section
                class=move || {
                    if expanded.get() {
                        "transfer-tray"
                    } else {
                        "transfer-tray collapsed"
                    }
                }
                aria-label="File Transfers"
            >
                <button
                    type="button"
                    class="transfer-tray-header"
                    aria-expanded=move || if expanded.get() { "true" } else { "false" }
                    on:click=move |_| expanded.update(|v| *v = !*v)
                >
                    <span class="transfer-tray-title-wrap">
                        <span class=move || {
                            if expanded.get() {
                                "transfer-tray-chevron"
                            } else {
                                "transfer-tray-chevron collapsed"
                            }
                        }>
                            {icon_chevron_down()}
                        </span>
                        <span class="transfer-tray-title">
                            {move || state.locale().strings().transfers_heading}
                        </span>
                    </span>
                    <span class="meta-quiet">{move || visible_transfers.get().len()}</span>
                </button>
                <Show when=move || expanded.get()>
                <div class="transfer-list">
                    <For
                        each=move || visible_transfers.get()
                        key=|t| (t.transfer_id.clone(), t.state, t.bytes_done, t.error.clone())
                        children=move |tr| {
                            let tid_pause = tr.transfer_id.clone();
                            let tid_resume = tr.transfer_id.clone();
                            let tid_cancel = tr.transfer_id.clone();
                            let tid_open = tr.transfer_id.clone();
                            let tid_open_file = tr.transfer_id.clone();
                            let tid_speed = tr.transfer_id.clone();
                            let pct = progress_percent(tr.bytes_done, tr.size);
                            let scale = f64::from(pct.min(100)) / 100.0;
                            let tr_state = tr.state;
                            let error_msg = tr.error.clone();
                            let size_str = format!(
                                "{} / {}",
                                format_bytes(tr.bytes_done),
                                format_bytes(tr.size)
                            );
                            let fill_style = format!("transform: scaleX({scale:.4});");
                            let fill_class = if tr_state == TransferState::Completed {
                                "progress-fill done"
                            } else {
                                "progress-fill"
                            };

                            let display_name = tr
                                .relative_path
                                .clone()
                                .unwrap_or_else(|| tr.file_name.clone());
                            let batch_tag = tr
                                .batch_id
                                .as_deref()
                                .map(|b| format!("#{}", &b[..b.len().min(6)]));

                            view! {
                                <div class="transfer-row">
                                    <div class="transfer-top">
                                        <div class="transfer-name-wrap">
                                            <span class="transfer-name">{display_name}</span>
                                            {batch_tag.map(|tag| view! { <span class="tag">{tag}</span> })}
                                        </div>
                                        <span class=transfer_state_class(tr_state)>
                                            {move || state.locale().transfer_state_label(tr_state)}
                                            " · "
                                            {pct}
                                            "%"
                                        </span>
                                    </div>
                                    <div class="transfer-stats">
                                        <span>{size_str}</span>
                                        {move || {
                                            if tr_state == TransferState::Transferring {
                                                let speeds = state.transfer_speeds.get();
                                                if let Some(live) = speeds.get(&tid_speed) {
                                                    view! {
                                                        <span>
                                                            {format_speed(live.speed_bytes_per_sec)}
                                                            " · ETA "
                                                            {format_eta(live.eta_secs)}
                                                        </span>
                                                    }
                                                    .into_any()
                                                } else {
                                                    view! { <span></span> }.into_any()
                                                }
                                            } else {
                                                view! { <span></span> }.into_any()
                                            }
                                        }}
                                        {move || {
                                            if let Some(ref e) = error_msg {
                                                view! { <span class="warn-text">{e.clone()}</span> }.into_any()
                                            } else {
                                                view! { <span></span> }.into_any()
                                            }
                                        }}
                                    </div>
                                    <div class="progress-track">
                                        <div class=fill_class style=fill_style></div>
                                    </div>
                                    <div class="transfer-actions">
                                        {matches!(
                                            tr_state,
                                            TransferState::Transferring
                                                | TransferState::Accepted
                                                | TransferState::Offered
                                        )
                                        .then(|| {
                                            view! {
                                                <button
                                                    class="btn small"
                                                    type="button"
                                                    on:click=move |_| {
                                                        let tid = tid_pause.clone();
                                                        spawn_local(async move {
                                                            if let Err(err) = ipc::pause_transfer(tid).await {
                                                                state.show_error(err);
                                                            }
                                                        });
                                                    }
                                                >
                                                    {move || state.locale().strings().btn_pause}
                                                </button>
                                            }
                                        })}
                                        {matches!(
                                            tr_state,
                                            TransferState::Paused | TransferState::Failed
                                        )
                                        .then(|| {
                                            view! {
                                                <button
                                                    class="btn small primary"
                                                    type="button"
                                                    on:click=move |_| {
                                                        let tid = tid_resume.clone();
                                                        spawn_local(async move {
                                                            if let Err(err) = ipc::resume_transfer(tid).await {
                                                                state.show_error(err);
                                                            }
                                                        });
                                                    }
                                                >
                                                    {move || state.locale().strings().btn_resume}
                                                </button>
                                            }
                                        })}
                                        {(!matches!(
                                            tr_state,
                                            TransferState::Completed
                                                | TransferState::Cancelled
                                                | TransferState::Rejected
                                        ))
                                        .then(|| {
                                            view! {
                                                <button
                                                    class="btn small danger"
                                                    type="button"
                                                    on:click=move |_| {
                                                        let tid = tid_cancel.clone();
                                                        spawn_local(async move {
                                                            if let Err(err) = ipc::cancel_transfer(tid).await {
                                                                state.show_error(err);
                                                            }
                                                        });
                                                    }
                                                >
                                                    {move || state.locale().strings().btn_cancel}
                                                </button>
                                            }
                                        })}
                                        {(tr_state == TransferState::Completed).then(|| {
                                            view! {
                                                <button
                                                    class="btn small primary"
                                                    type="button"
                                                    on:click=move |_| {
                                                        let tid = tid_open_file.clone();
                                                        spawn_local(async move {
                                                            if let Err(err) = ipc::open_transfer_file(tid).await {
                                                                state.show_error(err);
                                                            }
                                                        });
                                                    }
                                                >
                                                    {move || state.locale().strings().btn_open_file}
                                                </button>
                                                <button
                                                    class="btn small"
                                                    type="button"
                                                    on:click=move |_| {
                                                        let tid = tid_open.clone();
                                                        spawn_local(async move {
                                                            if let Err(err) = ipc::open_transfer_folder(tid).await {
                                                                state.show_error(err);
                                                            }
                                                        });
                                                    }
                                                >
                                                    {move || state.locale().strings().btn_open_folder}
                                                </button>
                                            }
                                        })}
                                    </div>
                                </div>
                            }
                        }
                    />
                </div>
                </Show>
            </section>
        </Show>
    }
}
