//! Internationalization (vi/en) with `Language::System` resolution and stable
//! `ErrorCode` mapping (SPEC §11.3, §12.3, DECISIONS.md §2).

pub mod en;
pub mod vi;

use shared::ui_types::{ErrorCode, Language, PeerStatus, TransferState, TrustLevel};

/// Effective resolved UI locale (never `System`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locale {
    Vi,
    En,
}

impl Locale {
    /// Resolves a [`Language`] setting into a concrete [`Locale`], using `browser_lang`
    /// (e.g. `"vi-VN"`, `"en-US"`) when `Language::System` is selected.
    #[must_use]
    pub fn resolve(lang: Language, browser_lang: Option<&str>) -> Self {
        match lang {
            Language::Vi => Self::Vi,
            Language::En => Self::En,
            Language::System => match browser_lang {
                Some(raw) if raw.trim().to_ascii_lowercase().starts_with("vi") => Self::Vi,
                _ => Self::En,
            },
        }
    }

    /// Detects the active browser/webview locale on `wasm32`, defaulting to `En` on native.
    #[must_use]
    pub fn detect_runtime(lang: Language) -> Self {
        #[cfg(target_arch = "wasm32")]
        {
            let nav_lang = web_sys::window().and_then(|w| w.navigator().language());
            Self::resolve(lang, nav_lang.as_deref())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            Self::resolve(lang, None)
        }
    }

    /// Returns the full static string table for this locale.
    #[must_use]
    pub const fn strings(self) -> &'static Strings {
        match self {
            Self::Vi => &vi::STRINGS,
            Self::En => &en::STRINGS,
        }
    }

    /// Maps a stable backend [`ErrorCode`] to a user-friendly localized message (SPEC §11.3).
    #[must_use]
    pub const fn error_message(self, code: ErrorCode) -> &'static str {
        let s = self.strings();
        match code {
            ErrorCode::InvalidInput => s.err_invalid_input,
            ErrorCode::InvalidTicket => s.err_invalid_ticket,
            ErrorCode::PeerNotFound => s.err_peer_not_found,
            ErrorCode::PeerOffline => s.err_peer_offline,
            ErrorCode::TransferNotFound => s.err_transfer_not_found,
            ErrorCode::FileNotFound => s.err_file_not_found,
            ErrorCode::InsufficientDiskSpace => s.err_insufficient_disk_space,
            ErrorCode::FileTooLarge => s.err_file_too_large,
            ErrorCode::PermissionDenied => s.err_permission_denied,
            ErrorCode::StorageError => s.err_storage_error,
            ErrorCode::NetworkError => s.err_network_error,
            ErrorCode::InternalError => s.err_internal_error,
        }
    }

    /// Localized label for [`PeerStatus`].
    #[must_use]
    pub const fn peer_status_label(self, status: PeerStatus) -> &'static str {
        let s = self.strings();
        match status {
            PeerStatus::Lan => s.status_lan,
            PeerStatus::Direct => s.status_direct,
            PeerStatus::Relay => s.status_relay,
            PeerStatus::Offline => s.status_offline,
        }
    }

    /// Localized label for [`TrustLevel`].
    #[must_use]
    pub const fn trust_label(self, trust: TrustLevel) -> &'static str {
        let s = self.strings();
        match trust {
            TrustLevel::Verified => s.trust_verified,
            TrustLevel::Unverified => s.trust_unverified,
        }
    }

    /// Localized label for [`TransferState`].
    #[must_use]
    pub const fn transfer_state_label(self, state: TransferState) -> &'static str {
        let s = self.strings();
        match state {
            TransferState::Preparing => s.tr_preparing,
            TransferState::Offered => s.tr_offered,
            TransferState::Rejected => s.tr_rejected,
            TransferState::Accepted => s.tr_accepted,
            TransferState::Transferring => s.tr_transferring,
            TransferState::Paused => s.tr_paused,
            TransferState::Verifying => s.tr_verifying,
            TransferState::Completed => s.tr_completed,
            TransferState::Failed => s.tr_failed,
            TransferState::Cancelled => s.tr_cancelled,
        }
    }
}

/// Complete localized UI copy table.
pub struct Strings {
    pub app_title: &'static str,
    pub contacts_heading: &'static str,
    pub btn_add_contact: &'static str,
    pub btn_my_ticket: &'static str,
    pub btn_settings: &'static str,
    pub btn_verify_security: &'static str,
    pub btn_attach_file: &'static str,
    pub btn_attach_folder: &'static str,
    pub btn_send_multi: &'static str,
    pub btn_send: &'static str,
    pub btn_retry: &'static str,
    pub btn_load_older: &'static str,
    pub btn_accept: &'static str,
    pub btn_reject: &'static str,
    pub btn_close: &'static str,
    pub btn_save: &'static str,
    pub btn_copy: &'static str,
    pub btn_copied: &'static str,
    pub btn_pause: &'static str,
    pub btn_resume: &'static str,
    pub btn_cancel: &'static str,
    pub btn_open_folder: &'static str,
    pub btn_mark_verified: &'static str,
    pub btn_remove_contact: &'static str,
    pub btn_choose_folder: &'static str,

    pub welcome_title: &'static str,
    pub welcome_body: &'static str,
    pub welcome_step_1: &'static str,
    pub welcome_step_2: &'static str,
    pub welcome_step_3: &'static str,
    pub no_contacts_hint: &'static str,

    pub offline_banner: &'static str,
    pub drop_zone_hint: &'static str,
    pub message_placeholder: &'static str,
    pub no_messages_yet: &'static str,
    pub transfers_heading: &'static str,

    pub status_lan: &'static str,
    pub status_direct: &'static str,
    pub status_relay: &'static str,
    pub status_offline: &'static str,
    pub trust_verified: &'static str,
    pub trust_unverified: &'static str,

    pub msg_pending: &'static str,
    pub msg_sent: &'static str,
    pub msg_delivered: &'static str,
    pub msg_read: &'static str,
    pub msg_failed: &'static str,

    pub tr_preparing: &'static str,
    pub tr_offered: &'static str,
    pub tr_rejected: &'static str,
    pub tr_accepted: &'static str,
    pub tr_transferring: &'static str,
    pub tr_paused: &'static str,
    pub tr_verifying: &'static str,
    pub tr_completed: &'static str,
    pub tr_failed: &'static str,
    pub tr_cancelled: &'static str,

    pub modal_add_contact_title: &'static str,
    pub modal_add_contact_hint: &'static str,
    pub modal_add_contact_placeholder: &'static str,
    pub modal_add_contact_submit: &'static str,

    pub modal_my_ticket_title: &'static str,
    pub modal_my_ticket_include_direct: &'static str,
    pub modal_my_ticket_privacy_warn: &'static str,
    pub modal_my_ticket_regenerate: &'static str,
    pub short_invite_title: &'static str,
    pub short_invite_generate: &'static str,
    pub short_invite_hint: &'static str,
    pub short_invite_need_mailbox: &'static str,

    pub modal_pairing_request_title: &'static str,
    pub modal_pairing_request_body: &'static str,

    pub modal_file_offer_title: &'static str,
    pub modal_file_offer_from: &'static str,
    pub modal_file_offer_size: &'static str,

    pub modal_safety_title: &'static str,
    pub modal_safety_desc: &'static str,

    pub modal_settings_title: &'static str,
    pub settings_display_name: &'static str,
    pub settings_download_dir: &'static str,
    pub settings_mdns: &'static str,
    pub settings_language: &'static str,
    pub settings_lang_system: &'static str,
    pub settings_lang_vi: &'static str,
    pub settings_lang_en: &'static str,
    pub settings_max_concurrent: &'static str,
    pub settings_orphan_days: &'static str,
    pub settings_minimize_tray: &'static str,
    pub settings_upload_limit: &'static str,
    pub settings_download_limit: &'static str,
    pub settings_mailbox_url: &'static str,
    pub bandwidth_unlimited: &'static str,
    pub modal_multi_send_title: &'static str,
    pub multi_send_select_peers: &'static str,
    pub multi_send_pick_files: &'static str,
    pub multi_send_pick_folder: &'static str,
    pub multi_send_selected_label: &'static str,
    pub btn_export_logs: &'static str,
    pub logs_exported_prefix: &'static str,
    pub btn_check_update: &'static str,
    pub btn_install_update: &'static str,
    pub update_checking: &'static str,
    pub update_up_to_date: &'static str,
    pub update_not_configured: &'static str,
    pub update_available_prefix: &'static str,
    pub update_installing: &'static str,

    pub groups_heading: &'static str,
    pub btn_create_group: &'static str,
    pub btn_devices: &'static str,
    pub no_groups_hint: &'static str,
    pub modal_create_group_title: &'static str,
    pub group_name_label: &'static str,
    pub group_members_label: &'static str,
    pub group_members_suffix: &'static str,
    pub modal_devices_title: &'static str,
    pub device_this_label: &'static str,
    pub device_revoked_label: &'static str,
    pub btn_revoke_device: &'static str,
    pub btn_sync_mailbox: &'static str,

    pub btn_open_file: &'static str,
    pub btn_reply: &'static str,
    pub replying_to_prefix: &'static str,
    pub btn_delete_message: &'static str,
    pub btn_scroll_bottom: &'static str,
    pub drop_overlay_title: &'static str,
    pub drop_overlay_sub: &'static str,
    pub auto_accept_toggle: &'static str,
    pub settings_theme: &'static str,
    pub theme_dark: &'static str,
    pub theme_light: &'static str,
    pub theme_system: &'static str,
    pub settings_auto_resume: &'static str,
    pub settings_notifications: &'static str,
    pub settings_lan_nearby: &'static str,
    pub nearby_heading: &'static str,
    pub btn_nearby_connect: &'static str,
    pub nearby_connecting: &'static str,
    pub btn_rescan_lan: &'static str,
    pub nearby_scanning: &'static str,
    pub nearby_empty_hint: &'static str,
    pub modal_quick_search_title: &'static str,
    pub quick_search_placeholder: &'static str,
    pub btn_search: &'static str,
    pub section_settings_general: &'static str,
    pub section_settings_transfers: &'static str,
    pub section_settings_network: &'static str,
    pub node_status_ready: &'static str,
    pub node_mdns_on: &'static str,
    pub node_mdns_off: &'static str,
    pub node_mailbox_on: &'static str,
    pub node_mailbox_off: &'static str,

    pub err_invalid_input: &'static str,
    pub err_invalid_ticket: &'static str,
    pub err_peer_not_found: &'static str,
    pub err_peer_offline: &'static str,
    pub err_transfer_not_found: &'static str,
    pub err_file_not_found: &'static str,
    pub err_insufficient_disk_space: &'static str,
    pub err_file_too_large: &'static str,
    pub err_permission_denied: &'static str,
    pub err_storage_error: &'static str,
    pub err_network_error: &'static str,
    pub err_internal_error: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_system_locale_picks_vi_or_en() {
        assert_eq!(Locale::resolve(Language::System, Some("vi-VN")), Locale::Vi);
        assert_eq!(Locale::resolve(Language::System, Some("vi")), Locale::Vi);
        assert_eq!(Locale::resolve(Language::System, Some("en-US")), Locale::En);
        assert_eq!(Locale::resolve(Language::System, None), Locale::En);
        assert_eq!(Locale::resolve(Language::Vi, Some("en-US")), Locale::Vi);
        assert_eq!(Locale::resolve(Language::En, Some("vi-VN")), Locale::En);
    }

    #[test]
    fn all_error_codes_have_non_empty_messages_in_both_locales() {
        let codes = [
            ErrorCode::InvalidInput,
            ErrorCode::InvalidTicket,
            ErrorCode::PeerNotFound,
            ErrorCode::PeerOffline,
            ErrorCode::TransferNotFound,
            ErrorCode::FileNotFound,
            ErrorCode::InsufficientDiskSpace,
            ErrorCode::FileTooLarge,
            ErrorCode::PermissionDenied,
            ErrorCode::StorageError,
            ErrorCode::NetworkError,
            ErrorCode::InternalError,
        ];
        for code in codes {
            assert!(!Locale::Vi.error_message(code).is_empty());
            assert!(!Locale::En.error_message(code).is_empty());
        }
    }
}
