use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

use adw::prelude::*;
use gtk::glib;
use vault_core::EmbeddedSyncConfig;

use crate::sync::{
    auto_lock_index_to_minutes, auto_lock_minutes_to_index, get_vault_meta, health_check,
    list_vaults, login, resolve_vault_id, save_sync_config, SyncConfig, SyncMode, VaultMeta,
};

pub struct SyncDialogCallbacks {
    pub on_config_changed: Rc<dyn Fn()>,
    pub on_backup_now: Rc<dyn Fn(Rc<dyn Fn()>)>,
    pub on_restore_pull: Rc<dyn Fn(Rc<dyn Fn()>)>,
    pub on_restore_vault_id: Rc<dyn Fn(String, Rc<dyn Fn()>)>,
    pub current_vault_path: Rc<dyn Fn() -> Option<PathBuf>>,
    pub get_embedded_sync: Rc<dyn Fn() -> Option<EmbeddedSyncConfig>>,
    pub set_embedded_sync: Rc<dyn Fn(Option<EmbeddedSyncConfig>)>,
    pub has_open_vault: Rc<dyn Fn() -> bool>,
}

pub fn format_sync_status(cfg: &SyncConfig) -> String {
    if let Some(ref err) = cfg.last_error {
        return format!("Error: {err}");
    }
    match (&cfg.last_sync_at, cfg.last_sync_revision) {
        (Some(ts), Some(rev)) => format!("Last synced: {ts} (rev {rev})"),
        (Some(ts), None) => format!("Last synced: {ts}"),
        (None, _) => {
            if cfg.is_configured() {
                "Never synced".to_string()
            } else {
                "Not configured".to_string()
            }
        }
    }
}

pub fn present_sync_dialog(
    parent: &adw::ApplicationWindow,
    toasts: &adw::ToastOverlay,
    sync_cfg: Rc<RefCell<SyncConfig>>,
    cb: SyncDialogCallbacks,
) {
    let dialog = adw::PreferencesDialog::builder()
        .title("Settings & Sync")
        .content_width(540)
        .content_height(660)
        .build();

    let page = adw::PreferencesPage::new();

    // Group 0: Security & Auto-Lock
    let security_group = adw::PreferencesGroup::builder()
        .title("Security")
        .build();

    let lock_options = gtk::StringList::new(&[
        "Never",
        "1 minute",
        "5 minutes",
        "15 minutes",
        "30 minutes",
        "1 hour",
    ]);
    let auto_lock_row = adw::ComboRow::builder()
        .title("Auto-Lock Vault")
        .subtitle("Lock vault and zeroize keys after inactivity")
        .model(&lock_options)
        .selected(auto_lock_minutes_to_index(sync_cfg.borrow().auto_lock_minutes))
        .build();
    security_group.add(&auto_lock_row);
    page.add(&security_group);

    // Group 1: Server & Account Login
    let conn_group = adw::PreferencesGroup::builder()
        .title("Cipherdeck-Server")
        .description("Sign in with your Sync Password (separate from your Vault Master Password), or paste a bearer token.")
        .build();

    let url_row = adw::EntryRow::builder()
        .title("Server URL")
        .text(&sync_cfg.borrow().server_url)
        .build();
    url_row.set_tooltip_text(Some("e.g. https://vault.example.com or http://127.0.0.1:8443"));

    let user_row = adw::EntryRow::builder()
        .title("Username")
        .text(&sync_cfg.borrow().username)
        .build();

    let sync_pw_row = adw::PasswordEntryRow::builder()
        .title("Sync Password (not saved)")
        .build();

    let login_row = adw::ActionRow::builder()
        .title("Sign In & Fetch Token")
        .subtitle("Authenticate via POST /api/v1/login")
        .activatable(true)
        .build();
    login_row.add_suffix(&gtk::Image::from_icon_name("avatar-default-symbolic"));

    let token_row = adw::PasswordEntryRow::builder()
        .title("Auth Token")
        .text(&sync_cfg.borrow().auth_token)
        .build();

    let vault_id_row = adw::EntryRow::builder()
        .title("Vault ID (leave blank for auto)")
        .text(&sync_cfg.borrow().vault_id)
        .build();

    conn_group.add(&url_row);
    conn_group.add(&user_row);
    conn_group.add(&sync_pw_row);
    conn_group.add(&login_row);
    conn_group.add(&token_row);
    conn_group.add(&vault_id_row);
    page.add(&conn_group);

    // Group 2: Automatic Backup & Vault Embedding
    let auto_group = adw::PreferencesGroup::builder()
        .title("Automatic Backup & Vault Metadata")
        .build();

    let modes = gtk::StringList::new(&[
        "Off / Manual",
        "Daily automatic backup",
        "After every new account or edit",
    ]);
    let mode_row = adw::ComboRow::builder()
        .title("Backup Mode")
        .subtitle("Encrypted .cdeck file is uploaded automatically")
        .model(&modes)
        .selected(sync_cfg.borrow().mode.to_index())
        .build();

    let embed_row = adw::SwitchRow::builder()
        .title("Embed sync config in .cdeck")
        .subtitle("Encrypted inside vault payload (never stores sync password)")
        .active((cb.get_embedded_sync)().is_some())
        .sensitive((cb.has_open_vault)())
        .build();

    auto_group.add(&mode_row);
    auto_group.add(&embed_row);
    page.add(&auto_group);

    // Group 3: Status & Manual Actions
    let actions_group = adw::PreferencesGroup::builder()
        .title("Sync & Restore")
        .build();

    let status_row = adw::ActionRow::builder()
        .title("Status")
        .subtitle(format_sync_status(&sync_cfg.borrow()))
        .build();

    let browse_row = adw::ActionRow::builder()
        .title("Browse Server Vaults…")
        .subtitle("List vaults in your account namespace and restore one")
        .activatable(true)
        .build();
    browse_row.add_suffix(&gtk::Image::from_icon_name("folder-remote-symbolic"));

    let backup_row = adw::ActionRow::builder()
        .title("Backup Now")
        .subtitle("Merge remote changes and upload the .cdeck vault")
        .activatable(true)
        .build();
    backup_row.add_suffix(&gtk::Image::from_icon_name("document-send-symbolic"));

    let restore_row = adw::ActionRow::builder()
        .title("Restore / Pull")
        .subtitle("Merge with open vault, or download .cdeck from server")
        .activatable(true)
        .build();
    restore_row.add_suffix(&gtk::Image::from_icon_name("document-revert-symbolic"));

    let test_row = adw::ActionRow::builder()
        .title("Test Connection")
        .subtitle("Check /health and bearer token authentication")
        .activatable(true)
        .build();
    test_row.add_suffix(&gtk::Image::from_icon_name("network-transmit-receive-symbolic"));

    actions_group.add(&status_row);
    actions_group.add(&browse_row);
    actions_group.add(&backup_row);
    actions_group.add(&restore_row);
    actions_group.add(&test_row);
    page.add(&actions_group);

    dialog.add(&page);

    let refresh_status: Rc<dyn Fn()> = {
        let sync_cfg = sync_cfg.clone();
        let status_row = status_row.clone();
        Rc::new(move || {
            status_row.set_subtitle(&format_sync_status(&sync_cfg.borrow()));
        })
    };

    let persist_cfg: Rc<dyn Fn()> = {
        let sync_cfg = sync_cfg.clone();
        let url_row = url_row.clone();
        let user_row = user_row.clone();
        let token_row = token_row.clone();
        let vault_id_row = vault_id_row.clone();
        let mode_row = mode_row.clone();
        let auto_lock_row = auto_lock_row.clone();
        let on_config_changed = cb.on_config_changed.clone();
        let refresh_status = refresh_status.clone();
        Rc::new(move || {
            {
                let mut cfg = sync_cfg.borrow_mut();
                cfg.server_url = url_row.text().to_string();
                cfg.username = user_row.text().to_string();
                cfg.auth_token = token_row.text().to_string();
                cfg.vault_id = vault_id_row.text().to_string();
                cfg.mode = SyncMode::from_index(mode_row.selected());
                cfg.auto_lock_minutes = auto_lock_index_to_minutes(auto_lock_row.selected());
                let _ = save_sync_config(&cfg);
            }
            refresh_status();
            on_config_changed();
        })
    };

    url_row.connect_changed({
        let persist_cfg = persist_cfg.clone();
        move |_| persist_cfg()
    });
    user_row.connect_changed({
        let persist_cfg = persist_cfg.clone();
        move |_| persist_cfg()
    });
    token_row.connect_changed({
        let persist_cfg = persist_cfg.clone();
        move |_| persist_cfg()
    });
    vault_id_row.connect_changed({
        let persist_cfg = persist_cfg.clone();
        move |_| persist_cfg()
    });
    mode_row.connect_selected_notify({
        let persist_cfg = persist_cfg.clone();
        move |_| persist_cfg()
    });
    auto_lock_row.connect_selected_notify({
        let persist_cfg = persist_cfg.clone();
        move |_| persist_cfg()
    });

    embed_row.connect_active_notify({
        let persist_cfg = persist_cfg.clone();
        let sync_cfg = sync_cfg.clone();
        let current_vault_path = cb.current_vault_path.clone();
        let set_embedded_sync = cb.set_embedded_sync.clone();
        let toasts = toasts.clone();
        move |sw| {
            persist_cfg();
            if sw.is_active() {
                let cfg = sync_cfg.borrow().clone();
                let resolved_id = resolve_vault_id(&cfg.vault_id, current_vault_path().as_deref());
                set_embedded_sync(Some(EmbeddedSyncConfig {
                    server_url: cfg.server_url.trim().to_string(),
                    vault_id: resolved_id,
                    username: cfg.username.trim().to_string(),
                    auth_token: cfg.auth_token.trim().to_string(),
                }));
                crate::window::show_toast(&toasts, "Sync config embedded in .cdeck");
            } else {
                set_embedded_sync(None);
                crate::window::show_toast(&toasts, "Embedded sync config removed from .cdeck");
            }
        }
    });

    login_row.connect_activated({
        let persist_cfg = persist_cfg.clone();
        let sync_cfg = sync_cfg.clone();
        let sync_pw_row = sync_pw_row.clone();
        let token_row = token_row.clone();
        let user_row = user_row.clone();
        let login_row = login_row.clone();
        let toasts = toasts.clone();
        move |_| {
            persist_cfg();
            let cfg = sync_cfg.borrow().clone();
            let password = sync_pw_row.text().to_string();
            if cfg.server_url.trim().is_empty() || cfg.username.trim().is_empty() || password.is_empty() {
                crate::window::show_toast(&toasts, "Enter Server URL, Username, and Sync Password");
                return;
            }
            login_row.set_sensitive(false);
            login_row.set_subtitle("Signing in…");

            let (tx, rx) = mpsc::channel::<Result<crate::sync::LoginResponse, String>>();
            std::thread::spawn(move || {
                let res = login(&cfg.server_url, &cfg.username, &password).map_err(|e| format!("{e:#}"));
                let _ = tx.send(res);
            });

            let token_row_c = token_row.clone();
            let user_row_c = user_row.clone();
            let sync_pw_c = sync_pw_row.clone();
            let login_row_c = login_row.clone();
            let persist_cfg_c = persist_cfg.clone();
            let toasts_c = toasts.clone();
            glib::timeout_add_local(Duration::from_millis(50), move || match rx.try_recv() {
                Ok(Ok(resp)) => {
                    login_row_c.set_sensitive(true);
                    login_row_c.set_subtitle(&format!("Signed in as {} (expires {})", resp.username, resp.expires_at));
                    user_row_c.set_text(&resp.username);
                    token_row_c.set_text(&resp.token);
                    sync_pw_c.set_text("");
                    persist_cfg_c();
                    crate::window::show_toast(&toasts_c, &format!("Signed in as {}", resp.username));
                    glib::ControlFlow::Break
                }
                Ok(Err(err)) => {
                    login_row_c.set_sensitive(true);
                    login_row_c.set_subtitle(&format!("Sign in failed: {err}"));
                    crate::window::show_toast(&toasts_c, &format!("Sign in failed: {err}"));
                    glib::ControlFlow::Break
                }
                Err(mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    login_row_c.set_sensitive(true);
                    glib::ControlFlow::Break
                }
            });
        }
    });

    browse_row.connect_activated({
        let persist_cfg = persist_cfg.clone();
        let sync_cfg = sync_cfg.clone();
        let browse_row = browse_row.clone();
        let vault_id_row = vault_id_row.clone();
        let on_restore_vault_id = cb.on_restore_vault_id.clone();
        let refresh_status = refresh_status.clone();
        let parent_w = parent.clone();
        let toasts = toasts.clone();
        move |_| {
            persist_cfg();
            let cfg = sync_cfg.borrow().clone();
            if !cfg.is_configured() {
                crate::window::show_toast(&toasts, "Sign in or enter Server URL and Auth Token first");
                return;
            }
            browse_row.set_sensitive(false);
            browse_row.set_subtitle("Fetching vault list…");

            let (tx, rx) = mpsc::channel::<Result<Vec<VaultMeta>, String>>();
            std::thread::spawn(move || {
                let res = list_vaults(&cfg.server_url, &cfg.auth_token).map_err(|e| format!("{e:#}"));
                let _ = tx.send(res);
            });

            let browse_row_c = browse_row.clone();
            let vault_id_row_c = vault_id_row.clone();
            let on_restore_vault_id_c = on_restore_vault_id.clone();
            let refresh_status_c = refresh_status.clone();
            let parent_cc = parent_w.clone();
            let toasts_c = toasts.clone();
            glib::timeout_add_local(Duration::from_millis(50), move || match rx.try_recv() {
                Ok(Ok(vaults)) => {
                    browse_row_c.set_sensitive(true);
                    browse_row_c.set_subtitle("List vaults in your account namespace and restore one");
                    if vaults.is_empty() {
                        crate::window::show_toast(&toasts_c, "No vaults found on server for this account");
                        return glib::ControlFlow::Break;
                    }
                    present_vault_picker_dialog(
                        &parent_cc,
                        &vaults,
                        {
                            let vault_id_row_cc = vault_id_row_c.clone();
                            let on_restore_vault_id_cc = on_restore_vault_id_c.clone();
                            let refresh_status_cc = refresh_status_c.clone();
                            Rc::new(move |vid: String| {
                                vault_id_row_cc.set_text(&vid);
                                on_restore_vault_id_cc(vid, refresh_status_cc.clone());
                            })
                        },
                    );
                    glib::ControlFlow::Break
                }
                Ok(Err(err)) => {
                    browse_row_c.set_sensitive(true);
                    browse_row_c.set_subtitle(&format!("Failed: {err}"));
                    crate::window::show_toast(&toasts_c, &format!("Failed to list vaults: {err}"));
                    glib::ControlFlow::Break
                }
                Err(mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    browse_row_c.set_sensitive(true);
                    glib::ControlFlow::Break
                }
            });
        }
    });

    backup_row.connect_activated({
        let persist_cfg = persist_cfg.clone();
        let on_backup_now = cb.on_backup_now.clone();
        let refresh_status = refresh_status.clone();
        move |_| {
            persist_cfg();
            on_backup_now(refresh_status.clone());
        }
    });

    restore_row.connect_activated({
        let persist_cfg = persist_cfg.clone();
        let on_restore_pull = cb.on_restore_pull.clone();
        let refresh_status = refresh_status.clone();
        move |_| {
            persist_cfg();
            on_restore_pull(refresh_status.clone());
        }
    });

    test_row.connect_activated({
        let persist_cfg = persist_cfg.clone();
        let sync_cfg = sync_cfg.clone();
        let current_vault_path = cb.current_vault_path.clone();
        let toasts = toasts.clone();
        let test_row = test_row.clone();
        move |_| {
            persist_cfg();
            let cfg = sync_cfg.borrow().clone();
            if cfg.server_url.trim().is_empty() {
                crate::window::show_toast(&toasts, "Enter a Server URL first");
                return;
            }
            let vault_id = resolve_vault_id(&cfg.vault_id, current_vault_path().as_deref());
            test_row.set_sensitive(false);
            test_row.set_subtitle("Testing connection…");

            let (tx, rx) = mpsc::channel::<Result<String, String>>();
            std::thread::spawn(move || {
                let res = (|| -> anyhow::Result<String> {
                    let health = health_check(&cfg.server_url)?;
                    if cfg.auth_token.trim().is_empty() {
                        return Ok(format!("Health: {health} (no token set)"));
                    }
                    match get_vault_meta(&cfg.server_url, &cfg.auth_token, &vault_id) {
                        Ok(meta) => Ok(format!(
                            "OK ({health}) · Vault '{vault_id}' rev {} ({} B)",
                            meta.revision, meta.size_bytes
                        )),
                        Err(e) => {
                            let msg = e.to_string();
                            if msg.contains("HTTP 404") {
                                Ok(format!(
                                    "Authenticated ({health}) · Vault '{vault_id}' not on server yet"
                                ))
                            } else {
                                Err(e)
                            }
                        }
                    }
                })()
                .map_err(|e| format!("{e:#}"));
                let _ = tx.send(res);
            });

            let toasts_c = toasts.clone();
            let test_row_c = test_row.clone();
            glib::timeout_add_local(Duration::from_millis(50), move || match rx.try_recv() {
                Ok(Ok(msg)) => {
                    test_row_c.set_sensitive(true);
                    test_row_c.set_subtitle(&msg);
                    crate::window::show_toast(&toasts_c, &msg);
                    glib::ControlFlow::Break
                }
                Ok(Err(err)) => {
                    test_row_c.set_sensitive(true);
                    test_row_c.set_subtitle(&format!("Failed: {err}"));
                    crate::window::show_toast(&toasts_c, &format!("Connection failed: {err}"));
                    glib::ControlFlow::Break
                }
                Err(mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    test_row_c.set_sensitive(true);
                    glib::ControlFlow::Break
                }
            });
        }
    });

    dialog.present(Some(parent));
}

pub fn present_vault_picker_dialog(
    parent: &adw::ApplicationWindow,
    vaults: &[VaultMeta],
    on_select: Rc<dyn Fn(String)>,
) {
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());

    let group = adw::PreferencesGroup::builder()
        .title("Server Vaults")
        .description("Select a vault to download & restore.")
        .build();

    let dlg = adw::Dialog::builder()
        .title("Restore from Server")
        .content_width(440)
        .content_height(380)
        .build();

    for v in vaults {
        let row = adw::ActionRow::builder()
            .title(&v.vault_id)
            .subtitle(&format!(
                "rev {} · {} bytes · {}",
                v.revision, v.size_bytes, v.updated_at
            ))
            .activatable(true)
            .build();
        row.add_suffix(&gtk::Image::from_icon_name("document-revert-symbolic"));
        let vid = v.vault_id.clone();
        let on_select = on_select.clone();
        let dlg_c = dlg.clone();
        row.connect_activated(move |_| {
            dlg_c.close();
            on_select(vid.clone());
        });
        group.add(&row);
    }

    let clamp = adw::Clamp::builder()
        .maximum_size(440)
        .margin_top(16)
        .margin_bottom(16)
        .margin_start(12)
        .margin_end(12)
        .build();
    clamp.set_child(Some(&group));

    let scrolled = gtk::ScrolledWindow::builder()
        .vexpand(true)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&clamp)
        .build();
    toolbar.set_content(Some(&scrolled));
    dlg.set_child(Some(&toolbar));
    dlg.present(Some(parent));
}
