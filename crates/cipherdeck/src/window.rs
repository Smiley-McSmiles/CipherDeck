use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

use adw::prelude::*;
use chrono::Utc;
use gtk::{gdk, gio, glib};
use uuid::Uuid;
use vault_core::{
    estimate_entropy_bits, import_kdbx, load_vault_file, save_vault_file, strength_from_entropy,
    Card, CardKind, Credentials, KdfParams, SignatureVerification, StrengthLevel, Vault,
};

use crate::card_row::{CardCallbacks, CardRow};
use crate::donate::{present_about_dialog, present_donation_dialog};
use crate::merge_dialog::present_merge_dialog;
use crate::sync::{
    download_vault_bytes, is_daily_backup_due, load_sync_config, resolve_vault_id,
    save_sync_config, sha256_hex, sync_vault_with_merge, write_vault_atomic, DownloadOutcome,
    SyncAction, SyncMode, SyncOutcome,
};
use crate::sync_dialog::{present_sync_dialog, SyncDialogCallbacks};

/// Displays a plain-text toast without Pango markup parsing so `&`, `<`, and `>`
/// never trigger `Gtk-WARNING` markup errors or render an empty pill.
pub(crate) fn show_toast(toasts: &adw::ToastOverlay, msg: &str) {
    toasts.add_toast(adw::Toast::builder().title(msg).use_markup(false).build());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterKind {
    All,
    Logins,
    Notes,
    Favorites,
    Weak,
    Trash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortKind {
    Modified,
    Title,
    Strength,
}

struct AppState {
    vault: Option<Vault>,
    vault_path: Option<PathBuf>,
    last_vault_path: Option<PathBuf>,
    creds: Option<Credentials>,
    sig_status: Option<SignatureVerification>,
    filter: FilterKind,
    folder_filter: Option<String>,
    search: String,
    sort: SortKind,
    clipboard_gen: u64,
    selection_mode: bool,
    selected_ids: BTreeSet<Uuid>,
    last_selected_id: Option<Uuid>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            vault: None,
            vault_path: None,
            last_vault_path: load_last_vault_path(),
            creds: None,
            sig_status: None,
            filter: FilterKind::All,
            folder_filter: None,
            search: String::new(),
            sort: SortKind::Modified,
            clipboard_gen: 0,
            selection_mode: false,
            selected_ids: BTreeSet::new(),
            last_selected_id: None,
        }
    }
}

fn last_vault_config_path() -> PathBuf {
    glib::user_config_dir()
        .join("cipherdeck")
        .join("last_vault.txt")
}

fn load_last_vault_path() -> Option<PathBuf> {
    let raw = std::fs::read_to_string(last_vault_config_path()).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = PathBuf::from(trimmed);
    if path.is_file() {
        Some(path)
    } else {
        None
    }
}

fn save_last_vault_path(path: &std::path::Path) {
    let cfg = last_vault_config_path();
    if let Some(parent) = cfg.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(cfg, path.to_string_lossy().as_bytes());
}

fn activate_vault(
    state: &Rc<RefCell<AppState>>,
    path: PathBuf,
    mut vault: Vault,
    creds: Credentials,
    sig: SignatureVerification,
) {
    vault.normalize_legacy_email_fields();
    save_last_vault_path(&path);
    let mut st = state.borrow_mut();
    st.vault = Some(vault);
    st.vault_path = Some(path.clone());
    st.last_vault_path = Some(path);
    st.creds = Some(creds);
    st.sig_status = Some(sig);
}

fn fuzzy_match_str(haystack: &str, needle: &str) -> Option<i32> {
    if needle.is_empty() {
        return Some(0);
    }
    if let Some(pos) = haystack.find(needle) {
        let bonus = if pos == 0 { 100 } else { 50 };
        return Some(bonus + (needle.len() as i32 * 4) - (pos as i32).min(40));
    }
    let mut n_chars = needle.chars().peekable();
    let mut score = 0i32;
    let mut consecutive = 0i32;
    for (idx, h) in haystack.chars().enumerate() {
        if let Some(&nc) = n_chars.peek() {
            if h == nc {
                n_chars.next();
                consecutive += 1;
                score += 2 + consecutive * 3;
                if idx == 0 {
                    score += 5;
                }
            } else {
                consecutive = 0;
            }
        } else {
            break;
        }
    }
    if n_chars.peek().is_none() {
        Some(score)
    } else {
        None
    }
}

fn fuzzy_score_card(card: &Card, query: &str) -> Option<i32> {
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(|t| t.to_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return Some(0);
    }

    let title_l = card.title.value.to_lowercase();
    let user_l = card.username.value.to_lowercase();
    let email_l = card.email.value.to_lowercase();
    let url_l = card.url.value.to_lowercase();
    let folder_l = card.folder.value.to_lowercase();
    let tags_l = card.tags.value.join(" ").to_lowercase();
    let notes_l = card.notes_markdown.value.to_lowercase();
    let custom_l = card
        .custom_fields
        .iter()
        .map(|(k, v)| {
            if v.value.secret {
                k.clone()
            } else {
                format!("{k} {}", v.value.value)
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();

    let mut total = 0i32;
    for tok in &tokens {
        let mut best: Option<i32> = None;
        for (field, weight) in [
            (&title_l, 40),
            (&user_l, 25),
            (&email_l, 25),
            (&url_l, 20),
            (&folder_l, 15),
            (&tags_l, 15),
            (&custom_l, 10),
            (&notes_l, 5),
        ] {
            if let Some(s) = fuzzy_match_str(field, tok) {
                let weighted = s + weight;
                best = Some(best.map_or(weighted, |b| b.max(weighted)));
            }
        }
        total += best?;
    }
    Some(total)
}

pub fn build_main_window(app: &adw::Application) -> adw::ApplicationWindow {
    let win = adw::ApplicationWindow::builder()
        .application(app)
        .title("CipherDeck")
        .default_width(980)
        .default_height(740)
        .width_request(380)
        .height_request(460)
        .build();

    let state = Rc::new(RefCell::new(AppState::default()));
    let toasts = adw::ToastOverlay::new();
    win.set_content(Some(&toasts));

    let toolbar = adw::ToolbarView::new();
    toasts.set_child(Some(&toolbar));

    // Header bar
    let hb = adw::HeaderBar::new();
    toolbar.add_top_bar(&hb);

    let title_widget = adw::WindowTitle::new("CipherDeck", "No deck open");
    hb.set_title_widget(Some(&title_widget));

    let add_menu = gio::Menu::new();
    add_menu.append(Some("New Login…"), Some("win.new-login"));
    add_menu.append(Some("New Markdown Note…"), Some("win.new-note"));
    let sec = gio::Menu::new();
    sec.append(Some("Import KeePass (.kdbx)…"), Some("win.import-kdbx"));
    sec.append(Some("Merge Vaults…"), Some("win.merge-vaults"));
    add_menu.append_section(None, &sec);
    let sec2 = gio::Menu::new();
    sec2.append(Some("Open Vault…"), Some("win.open-vault"));
    sec2.append(Some("Create New Vault…"), Some("win.new-vault"));
    add_menu.append_section(None, &sec2);

    let add_btn = adw::SplitButton::builder()
        .icon_name("list-add-symbolic")
        .tooltip_text("New Login (Ctrl+N)")
        .menu_model(&add_menu)
        .action_name("win.new-login")
        .build();
    hb.pack_start(&add_btn);

    let filter_toggle = gtk::ToggleButton::builder()
        .icon_name("view-sort-descending-symbolic")
        .tooltip_text("Toggle Filters")
        .build();
    hb.pack_start(&filter_toggle);

    let lock_btn = gtk::Button::builder()
        .icon_name("system-lock-screen-symbolic")
        .tooltip_text("Lock Vault (Ctrl+L)")
        .action_name("win.lock-vault")
        .visible(false)
        .build();
    hb.pack_end(&lock_btn);

    let app_menu = gio::Menu::new();
    app_menu.append(Some("Settings & Sync…"), Some("win.sync-settings"));
    let help_sec = gio::Menu::new();
    help_sec.append(Some("Donate"), Some("win.donate"));
    help_sec.append(Some("About CipherDeck"), Some("win.about"));
    app_menu.append_section(None, &help_sec);
    let menu_btn = gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .tooltip_text("Main Menu")
        .menu_model(&app_menu)
        .build();
    hb.pack_end(&menu_btn);

    let search_toggle = gtk::ToggleButton::builder()
        .icon_name("system-search-symbolic")
        .tooltip_text("Search (Ctrl+F)")
        .build();
    hb.pack_end(&search_toggle);

    let select_toggle = gtk::ToggleButton::builder()
        .icon_name("selection-mode-symbolic")
        .tooltip_text("Select Cards")
        .visible(false)
        .build();
    hb.pack_end(&select_toggle);

    // Search bar + Roll-down Filter bar
    let search_bar = gtk::SearchBar::new();
    let search_entry = gtk::SearchEntry::builder()
        .placeholder_text("Search titles, usernames, URLs, tags, or notes…")
        .hexpand(true)
        .build();
    search_bar.set_child(Some(&search_entry));
    search_bar.connect_entry(&search_entry);
    search_toggle
        .bind_property("active", &search_bar, "search-mode-enabled")
        .bidirectional()
        .sync_create()
        .build();
    toolbar.add_top_bar(&search_bar);

    let filter_rev = gtk::Revealer::new();
    filter_rev.set_transition_type(gtk::RevealerTransitionType::SlideDown);
    let filter_bar = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    filter_bar.add_css_class("filter-bar");

    let chips_box = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let chip_all = gtk::ToggleButton::with_label("All");
    chip_all.set_active(true);
    let chip_logins = gtk::ToggleButton::with_label("Logins");
    chip_logins.set_group(Some(&chip_all));
    let chip_notes = gtk::ToggleButton::with_label("Notes");
    chip_notes.set_group(Some(&chip_all));
    let chip_fav = gtk::ToggleButton::with_label("Favorites");
    chip_fav.set_group(Some(&chip_all));
    let chip_weak = gtk::ToggleButton::with_label("Weak");
    chip_weak.set_group(Some(&chip_all));
    let chip_trash = gtk::ToggleButton::with_label("Trash");
    chip_trash.set_group(Some(&chip_all));

    for c in [
        &chip_all,
        &chip_logins,
        &chip_notes,
        &chip_fav,
        &chip_weak,
        &chip_trash,
    ] {
        c.add_css_class("filter-chip");
        chips_box.append(c);
    }
    filter_bar.append(&chips_box);

    let f_spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    f_spacer.set_hexpand(true);
    filter_bar.append(&f_spacer);

    let folder_drop = gtk::DropDown::from_strings(&["All Folders"]);
    filter_bar.append(&folder_drop);

    let sort_drop = gtk::DropDown::from_strings(&["Sort: Modified", "Sort: Title", "Sort: Strength"]);
    filter_bar.append(&sort_drop);

    filter_rev.set_child(Some(&filter_bar));
    toolbar.add_top_bar(&filter_rev);

    filter_toggle.connect_toggled({
        let filter_rev = filter_rev.clone();
        move |b| filter_rev.set_reveal_child(b.is_active())
    });

    // Main Stack: Welcome vs Vault List
    let stack = gtk::Stack::new();
    stack.set_transition_type(gtk::StackTransitionType::Crossfade);
    toolbar.set_content(Some(&stack));

    // Welcome / Lock-screen Page
    let welcome_box = gtk::Box::new(gtk::Orientation::Vertical, 16);
    welcome_box.set_valign(gtk::Align::Center);
    welcome_box.set_margin_start(24);
    welcome_box.set_margin_end(24);
    let status_page = adw::StatusPage::builder()
        .icon_name("io.github.woosah.CipherDeck")
        .title("CipherDeck")
        .description("Argon2id · AES-256-GCM + XChaCha20-Poly1305 Cascade · Ed25519 Signed\nField-level CRDT sync with zero-metadata padding")
        .build();

    // Inline password login card for the last-used vault
    let login_clamp = adw::Clamp::builder().maximum_size(400).build();
    let login_box = gtk::Box::new(gtk::Orientation::Vertical, 10);
    login_box.add_css_class("card");
    login_box.set_margin_bottom(4);

    let login_inner = gtk::Box::new(gtk::Orientation::Vertical, 10);
    login_inner.set_margin_top(16);
    login_inner.set_margin_bottom(16);
    login_inner.set_margin_start(16);
    login_inner.set_margin_end(16);

    let login_vault_lbl = gtk::Label::new(None);
    login_vault_lbl.add_css_class("heading");
    login_vault_lbl.set_ellipsize(gtk::pango::EllipsizeMode::Middle);

    let login_path_lbl = gtk::Label::new(None);
    login_path_lbl.add_css_class("caption");
    login_path_lbl.add_css_class("dim-label");
    login_path_lbl.set_ellipsize(gtk::pango::EllipsizeMode::Middle);

    let login_pw_entry = gtk::PasswordEntry::builder()
        .placeholder_text("Master password")
        .show_peek_icon(true)
        .build();

    let login_err_lbl = gtk::Label::new(None);
    login_err_lbl.add_css_class("error");
    login_err_lbl.add_css_class("caption");
    login_err_lbl.set_wrap(true);
    login_err_lbl.set_visible(false);

    let login_btn = gtk::Button::with_label("Unlock Vault");
    login_btn.add_css_class("pill");
    login_btn.add_css_class("suggested-action");

    login_inner.append(&login_vault_lbl);
    login_inner.append(&login_path_lbl);
    login_inner.append(&login_pw_entry);
    login_inner.append(&login_err_lbl);
    login_inner.append(&login_btn);
    login_box.append(&login_inner);
    login_clamp.set_child(Some(&login_box));
    login_clamp.set_visible(false);

    let mode_btns = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    mode_btns.set_halign(gtk::Align::Center);
    let w_sync_server = gtk::Button::with_label("Sync to CipherDeck Sync Server…");
    w_sync_server.add_css_class("pill");
    w_sync_server.add_css_class("suggested-action");
    w_sync_server.set_action_name(Some("win.sync-settings"));

    let w_local_only = gtk::Button::with_label("Use Local .cdeck Files Only");
    w_local_only.add_css_class("pill");
    w_local_only.set_action_name(Some("win.open-vault"));

    mode_btns.append(&w_sync_server);
    mode_btns.append(&w_local_only);

    let welcome_btns = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    welcome_btns.set_halign(gtk::Align::Center);
    let w_open = gtk::Button::with_label("Open .cdeck…");
    w_open.add_css_class("pill");
    w_open.set_action_name(Some("win.open-vault"));

    let w_new = gtk::Button::with_label("Create New Deck…");
    w_new.add_css_class("pill");
    w_new.set_action_name(Some("win.new-vault"));

    let w_import = gtk::Button::with_label("Import .kdbx…");
    w_import.add_css_class("pill");
    w_import.set_action_name(Some("win.import-kdbx"));

    let w_merge = gtk::Button::with_label("Merge Vaults…");
    w_merge.add_css_class("pill");
    w_merge.set_action_name(Some("win.merge-vaults"));

    welcome_btns.append(&w_open);
    welcome_btns.append(&w_new);
    welcome_btns.append(&w_import);
    welcome_btns.append(&w_merge);
    welcome_box.append(&status_page);
    welcome_box.append(&login_clamp);
    welcome_box.append(&mode_btns);
    welcome_box.append(&welcome_btns);
    stack.add_named(&welcome_box, Some("welcome"));

    // Vault Card List
    let scroll = gtk::ScrolledWindow::new();
    scroll.set_vexpand(true);
    let clamp = adw::Clamp::builder().maximum_size(860).build();
    let card_list = gtk::ListBox::new();
    card_list.set_selection_mode(gtk::SelectionMode::None);
    card_list.add_css_class("vault-list");
    clamp.set_child(Some(&card_list));
    scroll.set_child(Some(&clamp));
    stack.add_named(&scroll, Some("vault"));

    // Contextual Selection ActionBar
    let selection_bar = gtk::ActionBar::new();
    selection_bar.add_css_class("selection-bar");
    selection_bar.set_revealed(false);

    let sel_count_lbl = gtk::Label::new(Some("0 selected"));
    sel_count_lbl.add_css_class("heading");
    sel_count_lbl.add_css_class("numeric");
    sel_count_lbl.set_margin_start(6);
    selection_bar.pack_start(&sel_count_lbl);

    let sel_all_btn = gtk::Button::with_label("Select All");
    selection_bar.pack_start(&sel_all_btn);

    let sel_clear_btn = gtk::Button::with_label("Clear");
    sel_clear_btn.set_sensitive(false);
    selection_bar.pack_start(&sel_clear_btn);

    let sel_cancel_btn = gtk::Button::with_label("Cancel");
    selection_bar.pack_start(&sel_cancel_btn);

    let sel_trash_btn = gtk::Button::with_label("Move to Trash");
    sel_trash_btn.add_css_class("destructive-action");
    sel_trash_btn.set_sensitive(false);
    selection_bar.pack_end(&sel_trash_btn);

    let sel_restore_btn = gtk::Button::with_label("Restore");
    sel_restore_btn.add_css_class("suggested-action");
    sel_restore_btn.set_visible(false);
    sel_restore_btn.set_sensitive(false);
    selection_bar.pack_end(&sel_restore_btn);

    let sel_purge_btn = gtk::Button::with_label("Delete Permanently");
    sel_purge_btn.add_css_class("destructive-action");
    sel_purge_btn.set_visible(false);
    sel_purge_btn.set_sensitive(false);
    selection_bar.pack_end(&sel_purge_btn);

    toolbar.add_bottom_bar(&selection_bar);

    // Status bar
    let statusbar = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    statusbar.add_css_class("statusbar");
    let status_icon = gtk::Image::from_icon_name("emblem-ok-symbolic");
    let status_lbl = gtk::Label::new(Some("Argon2id + AES-256-GCM / XChaCha20-Poly1305 · Ed25519"));
    status_lbl.add_css_class("caption");
    status_lbl.add_css_class("dim-label");
    statusbar.append(&status_icon);
    statusbar.append(&status_lbl);

    let sb_spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    sb_spacer.set_hexpand(true);
    statusbar.append(&sb_spacer);

    let clip_lbl = gtk::Label::new(None);
    clip_lbl.add_css_class("caption");
    clip_lbl.add_css_class("numeric");
    statusbar.append(&clip_lbl);

    let sync_sb_btn = gtk::Button::with_label("Sync");
    sync_sb_btn.add_css_class("flat");
    sync_sb_btn.set_action_name(Some("win.sync-settings"));
    statusbar.append(&sync_sb_btn);

    let merge_sb_btn = gtk::Button::with_label("Merge Archives…");
    merge_sb_btn.add_css_class("flat");
    merge_sb_btn.set_action_name(Some("win.merge-vaults"));
    statusbar.append(&merge_sb_btn);

    toolbar.add_bottom_bar(&statusbar);

    // Refresh UI closure
    let refresh_ui: Rc<RefCell<Option<Rc<dyn Fn()>>>> = Rc::new(RefCell::new(None));
    let auto_save_timer: Rc<RefCell<Option<glib::SourceId>>> = Rc::new(RefCell::new(None));
    let active_rows: Rc<RefCell<Vec<(Uuid, CardRow)>>> = Rc::new(RefCell::new(Vec::new()));
    let expanded_card_id: Rc<RefCell<Option<Uuid>>> = Rc::new(RefCell::new(None));
    let pending_expand_id: Rc<RefCell<Option<Uuid>>> = Rc::new(RefCell::new(None));

    let sync_cfg = Rc::new(RefCell::new(load_sync_config()));
    let sync_in_flight = Rc::new(Cell::new(false));
    let sync_debounce_timer: Rc<RefCell<Option<glib::SourceId>>> = Rc::new(RefCell::new(None));

    let update_sync_sb: Rc<dyn Fn()> = {
        let sync_cfg = sync_cfg.clone();
        let sync_in_flight = sync_in_flight.clone();
        let sync_sb_btn = sync_sb_btn.clone();
        Rc::new(move || {
            if sync_in_flight.get() {
                sync_sb_btn.set_label("Syncing…");
                return;
            }
            let cfg = sync_cfg.borrow();
            if !cfg.is_configured() {
                sync_sb_btn.set_label("Sync: Off");
                sync_sb_btn.set_tooltip_text(Some("Configure remote .cdeck backup"));
            } else if let Some(ref err) = cfg.last_error {
                sync_sb_btn.set_label("Sync: Error");
                sync_sb_btn.set_tooltip_text(Some(err));
            } else {
                let mode_tag = match cfg.mode {
                    SyncMode::Manual => "Manual",
                    SyncMode::Daily => "Daily",
                    SyncMode::OnChange => "Auto",
                };
                sync_sb_btn.set_label(&format!("Sync: {mode_tag}"));
                let tip = cfg
                    .last_sync_at
                    .as_deref()
                    .map(|ts| format!("Last backed up: {ts}"))
                    .unwrap_or_else(|| "Ready to sync".to_string());
                sync_sb_btn.set_tooltip_text(Some(&tip));
            }
        })
    };
    update_sync_sb();

    let maybe_prompt_embedded_sync: Rc<dyn Fn()> = {
        let state = state.clone();
        let sync_cfg = sync_cfg.clone();
        let update_sync_sb = update_sync_sb.clone();
        let win_c = win.clone();
        let toasts = toasts.clone();
        Rc::new(move || {
            let Some(emb) = state
                .borrow()
                .vault
                .as_ref()
                .and_then(|v| v.sync_config.clone())
            else {
                return;
            };
            if emb.server_url.trim().is_empty() || emb.auth_token.trim().is_empty() {
                return;
            }
            {
                let cur = sync_cfg.borrow();
                if cur.server_url.trim() == emb.server_url.trim()
                    && cur.vault_id.trim() == emb.vault_id.trim()
                    && cur.username.trim() == emb.username.trim()
                    && cur.auth_token.trim() == emb.auth_token.trim()
                {
                    return;
                }
            }
            let dlg = adw::AlertDialog::builder()
                .heading("Apply Embedded Sync Settings?")
                .body(format!(
                    "This .cdeck vault contains encrypted sync settings:\nServer: {}\nUser: {}\nVault ID: {}\n\nApply these settings to this device?",
                    emb.server_url,
                    if emb.username.is_empty() { "(token)" } else { &emb.username },
                    if emb.vault_id.is_empty() { "default" } else { &emb.vault_id },
                ))
                .build();
            dlg.add_response("ignore", "Ignore");
            dlg.add_response("apply", "Apply Settings");
            dlg.set_response_appearance("apply", adw::ResponseAppearance::Suggested);
            dlg.set_default_response(Some("apply"));

            let sync_cfg_c = sync_cfg.clone();
            let update_sync_sb_c = update_sync_sb.clone();
            let toasts_c = toasts.clone();
            dlg.choose(&win_c, gio::Cancellable::NONE, move |resp| {
                if resp == "apply" {
                    {
                        let mut cfg = sync_cfg_c.borrow_mut();
                        cfg.server_url = emb.server_url.clone();
                        cfg.vault_id = emb.vault_id.clone();
                        cfg.username = emb.username.clone();
                        cfg.auth_token = emb.auth_token.clone();
                        cfg.last_error = None;
                        let _ = save_sync_config(&cfg);
                    }
                    update_sync_sb_c();
                    show_toast(&toasts_c, "Sync settings applied from vault");
                }
            });
        })
    };

    let trigger_upload: Rc<dyn Fn(bool, Option<Rc<dyn Fn()>>)> = {
        let state = state.clone();
        let sync_cfg = sync_cfg.clone();
        let sync_in_flight = sync_in_flight.clone();
        let update_sync_sb = update_sync_sb.clone();
        let refresh_ui = refresh_ui.clone();
        let toasts = toasts.clone();
        Rc::new(move |notify: bool, on_done: Option<Rc<dyn Fn()>>| {
            if sync_in_flight.get() {
                if notify {
                    show_toast(&toasts, "Sync already in progress");
                }
                return;
            }
            let cfg = sync_cfg.borrow().clone();
            if !cfg.is_configured() {
                if notify {
                    show_toast(&toasts, "Configure Server URL and Auth Token first");
                }
                return;
            }
            let (vault_path, local_vault, creds) = {
                let st = state.borrow();
                let path = st.vault_path.clone().or_else(|| st.last_vault_path.clone());
                let is_open = path.is_some() && st.vault_path == path;
                if is_open {
                    (path, st.vault.clone(), st.creds.clone())
                } else {
                    (path, None, None)
                }
            };
            let Some(path) = vault_path else {
                if notify {
                    show_toast(&toasts, "No .cdeck vault file available to back up");
                }
                return;
            };
            if !path.is_file() {
                if notify {
                    show_toast(&toasts, "Vault file not found on disk");
                }
                return;
            }

            sync_in_flight.set(true);
            update_sync_sb();

            let path_bg = path.clone();
            let (tx, rx) = mpsc::channel::<Result<SyncOutcome, String>>();
            std::thread::spawn(move || {
                let res = sync_vault_with_merge(
                    &cfg,
                    &path_bg,
                    local_vault,
                    creds.as_ref(),
                    KdfParams::strong(),
                )
                .map_err(|e| format!("{e:#}"));
                let _ = tx.send(res);
            });

            let state_c = state.clone();
            let sync_cfg_c = sync_cfg.clone();
            let sync_in_flight_c = sync_in_flight.clone();
            let update_sync_sb_c = update_sync_sb.clone();
            let refresh_ui_c = refresh_ui.clone();
            let toasts_c = toasts.clone();
            let path_c = path.clone();
            glib::timeout_add_local(Duration::from_millis(50), move || match rx.try_recv() {
                Ok(Ok(outcome)) => {
                    sync_in_flight_c.set(false);
                    if let Some((merged_vault, sig)) = outcome.merged_vault {
                        let updated_mem = {
                            let mut st = state_c.borrow_mut();
                            if st.vault_path.as_ref() == Some(&path_c) {
                                st.vault = Some(merged_vault);
                                st.sig_status = Some(sig);
                                true
                            } else {
                                false
                            }
                        };
                        if updated_mem {
                            if let Some(f) = refresh_ui_c.borrow().as_ref() {
                                f();
                            }
                        }
                    }
                    {
                        let mut cfg = sync_cfg_c.borrow_mut();
                        cfg.last_sync_at = Some(Utc::now().to_rfc3339());
                        cfg.last_sync_sha256 = Some(outcome.meta.sha256.clone());
                        cfg.last_sync_revision = Some(outcome.meta.revision);
                        cfg.last_error = None;
                        let _ = save_sync_config(&cfg);
                    }
                    update_sync_sb_c();
                    if let Some(ref cb) = on_done {
                        cb();
                    }
                    match outcome.action {
                        SyncAction::MergedAndUploaded { changes_count } => {
                            if notify || changes_count > 0 {
                                show_toast(&toasts_c, &format!(
                                    "Synced & merged '{}' ({changes_count} change(s), rev {})",
                                    outcome.meta.vault_id, outcome.meta.revision
                                ));
                            }
                        }
                        SyncAction::AlreadyUpToDate => {
                            if notify {
                                show_toast(&toasts_c, &format!(
                                    "Already up to date ('{}' rev {})",
                                    outcome.meta.vault_id, outcome.meta.revision
                                ));
                            }
                        }
                        SyncAction::UploadedInitial | SyncAction::UploadedLocal => {
                            if notify {
                                show_toast(&toasts_c, &format!(
                                    "Backed up '{}' (rev {})",
                                    outcome.meta.vault_id, outcome.meta.revision
                                ));
                            }
                        }
                    }
                    glib::ControlFlow::Break
                }
                Ok(Err(err)) => {
                    sync_in_flight_c.set(false);
                    {
                        let mut cfg = sync_cfg_c.borrow_mut();
                        cfg.last_error = Some(err.clone());
                        let _ = save_sync_config(&cfg);
                    }
                    update_sync_sb_c();
                    if let Some(ref cb) = on_done {
                        cb();
                    }
                    show_toast(&toasts_c, &format!("Backup failed: {err}"));
                    glib::ControlFlow::Break
                }
                Err(mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    sync_in_flight_c.set(false);
                    update_sync_sb_c();
                    glib::ControlFlow::Break
                }
            });
        })
    };

    let schedule_sync_on_change: Rc<dyn Fn()> = {
        let sync_cfg = sync_cfg.clone();
        let sync_debounce_timer = sync_debounce_timer.clone();
        let trigger_upload = trigger_upload.clone();
        Rc::new(move || {
            let cfg = sync_cfg.borrow();
            if cfg.mode != SyncMode::OnChange || !cfg.is_configured() {
                return;
            }
            drop(cfg);
            if let Some(src) = sync_debounce_timer.borrow_mut().take() {
                src.remove();
            }
            let timer_ref = sync_debounce_timer.clone();
            let trigger_c = trigger_upload.clone();
            let src = glib::timeout_add_local_once(Duration::from_secs(2), move || {
                *timer_ref.borrow_mut() = None;
                trigger_c(false, None);
            });
            *sync_debounce_timer.borrow_mut() = Some(src);
        })
    };

    let persist_vault: Rc<dyn Fn()> = {
        let state = state.clone();
        let toasts = toasts.clone();
        let auto_save_timer = auto_save_timer.clone();
        let schedule_sync_on_change = schedule_sync_on_change.clone();
        Rc::new(move || {
            if let Some(src) = auto_save_timer.borrow_mut().take() {
                src.remove();
            }
            let saved_ok = {
                let mut st = state.borrow_mut();
                let Some(path) = st.vault_path.clone() else {
                    return;
                };
                let Some(creds) = st.creds.clone() else {
                    return;
                };
                if let Some(vault) = st.vault.as_mut() {
                    if let Err(e) = save_vault_file(&path, vault, &creds, KdfParams::strong()) {
                        show_toast(&toasts, &format!("Save failed: {e}"));
                        false
                    } else {
                        true
                    }
                } else {
                    false
                }
            };
            if saved_ok {
                schedule_sync_on_change();
            }
        })
    };

    let schedule_auto_persist: Rc<dyn Fn()> = {
        let auto_save_timer = auto_save_timer.clone();
        let persist_vault = persist_vault.clone();
        Rc::new(move || {
            if let Some(src) = auto_save_timer.borrow_mut().take() {
                src.remove();
            }
            let timer_ref = auto_save_timer.clone();
            let persist_c = persist_vault.clone();
            let src = glib::timeout_add_local_once(
                std::time::Duration::from_millis(1500),
                move || {
                    *timer_ref.borrow_mut() = None;
                    persist_c();
                },
            );
            *auto_save_timer.borrow_mut() = Some(src);
        })
    };

    let update_selection_bar: Rc<dyn Fn()> = {
        let state = state.clone();
        let selection_bar = selection_bar.clone();
        let sel_count_lbl = sel_count_lbl.clone();
        let sel_clear_btn = sel_clear_btn.clone();
        let sel_trash_btn = sel_trash_btn.clone();
        let sel_restore_btn = sel_restore_btn.clone();
        let sel_purge_btn = sel_purge_btn.clone();
        Rc::new(move || {
            let st = state.borrow();
            let has_vault = st.vault.is_some();
            let sel_mode = has_vault && st.selection_mode;
            let is_trash = st.filter == FilterKind::Trash;
            let count = st.selected_ids.len();
            drop(st);

            selection_bar.set_revealed(sel_mode);
            sel_count_lbl.set_text(&format!("{count} selected"));
            sel_clear_btn.set_sensitive(count > 0);
            sel_trash_btn.set_visible(!is_trash);
            sel_trash_btn.set_sensitive(count > 0);
            sel_restore_btn.set_visible(is_trash);
            sel_restore_btn.set_sensitive(count > 0);
            sel_purge_btn.set_visible(is_trash);
            sel_purge_btn.set_sensitive(count > 0);
        })
    };

    {
        let state = state.clone();
        let stack = stack.clone();
        let card_list = card_list.clone();
        let title_widget = title_widget.clone();
        let lock_btn = lock_btn.clone();
        let select_toggle_outer = select_toggle.clone();
        let sel_all_btn_outer = sel_all_btn.clone();
        let update_selection_bar = update_selection_bar.clone();
        let status_lbl = status_lbl.clone();
        let toasts = toasts.clone();
        let clip_lbl = clip_lbl.clone();
        let win_ref = win.clone();
        let refresh_ref = refresh_ui.clone();
        let persist_vault = persist_vault.clone();
        let schedule_auto_persist = schedule_auto_persist.clone();
        let active_rows = active_rows.clone();
        let expanded_card_id = expanded_card_id.clone();
        let pending_expand_id = pending_expand_id.clone();
        let folder_drop = folder_drop.clone();
        let search_entry_outer = search_entry.clone();
        let search_toggle_outer = search_toggle.clone();
        let filter_toggle_outer = filter_toggle.clone();
        let login_clamp = login_clamp.clone();
        let login_vault_lbl = login_vault_lbl.clone();
        let login_path_lbl = login_path_lbl.clone();
        let login_pw_entry = login_pw_entry.clone();
        let login_err_lbl = login_err_lbl.clone();
        let w_open = w_open.clone();

        let fn_rc: Rc<dyn Fn()> = Rc::new(move || {
            active_rows.borrow_mut().clear();
            *expanded_card_id.borrow_mut() = None;
            while let Some(child) = card_list.first_child() {
                card_list.remove(&child);
            }
            let st = state.borrow();
            let Some(vault) = st.vault.as_ref() else {
                let last_path = st.last_vault_path.clone();
                drop(st);
                stack.set_visible_child_name("welcome");
                title_widget.set_title("CipherDeck");
                lock_btn.set_visible(false);
                select_toggle_outer.set_visible(false);
                if select_toggle_outer.is_active() {
                    select_toggle_outer.set_active(false);
                }
                search_toggle_outer.set_active(false);
                filter_toggle_outer.set_active(false);
                update_selection_bar();
                if let Some(last_path) = last_path.as_ref() {
                    let fname = last_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("vault");
                    title_widget.set_subtitle(&format!("Locked · {fname}"));
                    login_vault_lbl.set_text(&format!("Unlock {fname}"));
                    login_path_lbl.set_text(&last_path.to_string_lossy());
                    login_pw_entry.set_text("");
                    login_err_lbl.set_visible(false);
                    login_clamp.set_visible(true);
                    w_open.remove_css_class("suggested-action");
                    login_pw_entry.grab_focus();
                } else {
                    title_widget.set_subtitle("No deck open");
                    login_clamp.set_visible(false);
                    w_open.add_css_class("suggested-action");
                }
                return;
            };

            let vault_name = vault.vault_name.value.clone();
            let active_total = vault.active_cards().count();
            let login_count = vault
                .active_cards()
                .filter(|c| c.kind.value == CardKind::Login)
                .count();
            let note_count = vault
                .active_cards()
                .filter(|c| c.kind.value == CardKind::Note)
                .count();

            let sig_str = match st.sig_status {
                Some(SignatureVerification::VerifiedTrusted) => {
                    if vault.format_version >= 2 {
                        "PQ Hybrid Verified"
                    } else {
                        "Ed25519 Verified"
                    }
                }
                Some(SignatureVerification::VerifiedUnknownDevice) => "Ed25519 Signed (New Device)",
                Some(SignatureVerification::InvalidSignature) => "INVALID SIGNATURE",
                _ => "Unsigned",
            };

            let mut folders = BTreeSet::new();
            for c in vault.active_cards() {
                if !c.folder.value.trim().is_empty() {
                    folders.insert(c.folder.value.clone());
                }
            }
            let mut folder_items = vec!["All Folders".to_string()];
            folder_items.extend(folders);

            let query = st.search.trim().to_string();
            let filter = st.filter;
            let folder_f = st.folder_filter.clone();
            let sort = st.sort;

            let mut scored: Vec<(i32, Card)> = vault
                .cards
                .values()
                .filter_map(|c| {
                    let deleted = c.is_deleted();
                    if filter == FilterKind::Trash {
                        if !deleted {
                            return None;
                        }
                    } else if deleted {
                        return None;
                    }
                    match filter {
                        FilterKind::Logins => {
                            if c.kind.value != CardKind::Login {
                                return None;
                            }
                        }
                        FilterKind::Notes => {
                            if c.kind.value != CardKind::Note {
                                return None;
                            }
                        }
                        FilterKind::Favorites => {
                            if !c.favorite.value {
                                return None;
                            }
                        }
                        FilterKind::Weak => {
                            if c.kind.value != CardKind::Login || c.password.value.is_empty() {
                                return None;
                            }
                            let bits = estimate_entropy_bits(&c.password.value);
                            if !matches!(strength_from_entropy(bits), StrengthLevel::Weak | StrengthLevel::Fair) {
                                return None;
                            }
                        }
                        _ => {}
                    }
                    if let Some(ref ff) = folder_f {
                        if &c.folder.value != ff {
                            return None;
                        }
                    }
                    let score = if query.is_empty() {
                        0
                    } else {
                        fuzzy_score_card(c, &query)?
                    };
                    Some((score, c.clone()))
                })
                .collect();

            if !query.is_empty() {
                scored.sort_by(|(sa, a), (sb, b)| {
                    sb.cmp(sa).then_with(|| b.max_hlc().cmp(&a.max_hlc()))
                });
            } else {
                match sort {
                    SortKind::Modified => {
                        scored.sort_by(|(_, a), (_, b)| b.max_hlc().cmp(&a.max_hlc()));
                    }
                    SortKind::Title => {
                        scored.sort_by(|(_, a), (_, b)| {
                            a.title
                                .value
                                .to_lowercase()
                                .cmp(&b.title.value.to_lowercase())
                        });
                    }
                    SortKind::Strength => {
                        scored.sort_by(|(_, a), (_, b)| {
                            let ea = estimate_entropy_bits(&a.password.value);
                            let eb = estimate_entropy_bits(&b.password.value);
                            ea.partial_cmp(&eb).unwrap_or(std::cmp::Ordering::Equal)
                        });
                    }
                }
            }
            let visible: Vec<Card> = scored.into_iter().map(|(_, c)| c).collect();
            let selection_mode = st.selection_mode;
            let selected_ids = st.selected_ids.clone();

            drop(st);

            stack.set_visible_child_name("vault");
            lock_btn.set_visible(true);
            select_toggle_outer.set_visible(true);
            if select_toggle_outer.is_active() != selection_mode {
                select_toggle_outer.set_active(selection_mode);
            }
            sel_all_btn_outer.set_sensitive(!visible.is_empty());
            update_selection_bar();
            title_widget.set_title(&vault_name);
            title_widget.set_subtitle(&format!(
                "{active_total} cards · {login_count} logins · {note_count} notes"
            ));
            status_lbl.set_text(&format!(
                "Argon2id + AES-256-GCM / XChaCha20-Poly1305 · {sig_str}"
            ));
            let refs: Vec<&str> = folder_items.iter().map(|s| s.as_str()).collect();
            folder_drop.set_model(Some(&gtk::StringList::new(&refs)));

            let cb = CardCallbacks {
                on_copy_secret: {
                    let win_ref = win_ref.clone();
                    let toasts = toasts.clone();
                    let state = state.clone();
                    let clip_lbl = clip_lbl.clone();
                    Rc::new(move |label, secret| {
                        win_ref.clipboard().set_text(&secret);
                        show_toast(&toasts, &format!(
                            "{label} copied (clears in 20s)"
                        ));
                        let gen = {
                            let mut st = state.borrow_mut();
                            st.clipboard_gen += 1;
                            st.clipboard_gen
                        };
                        clip_lbl.set_text("Clipboard clears in 20s");
                        let win_c = win_ref.clone();
                        let state_c = state.clone();
                        let clip_c = clip_lbl.clone();
                        glib::timeout_add_seconds_local_once(20, move || {
                            if state_c.borrow().clipboard_gen == gen {
                                win_c.clipboard().set_text("");
                                clip_c.set_text("");
                            }
                        });
                    })
                },
                on_copy_text: {
                    let win_ref = win_ref.clone();
                    let toasts = toasts.clone();
                    Rc::new(move |label, text| {
                        win_ref.clipboard().set_text(&text);
                        show_toast(&toasts, &format!("{label} copied"));
                    })
                },
                on_save_card: {
                    let state = state.clone();
                    let persist_vault = persist_vault.clone();
                    let refresh_ref = refresh_ref.clone();
                    let toasts = toasts.clone();
                    Rc::new(move |updated| {
                        {
                            let mut st = state.borrow_mut();
                            if let Some(v) = st.vault.as_mut() {
                                v.cards.insert(updated.id, updated);
                            }
                        }
                        persist_vault();
                        show_toast(&toasts, "Card saved & encrypted");
                        if let Some(f) = refresh_ref.borrow().as_ref() {
                            f();
                        }
                    })
                },
                on_auto_save: {
                    let state = state.clone();
                    let schedule_auto_persist = schedule_auto_persist.clone();
                    Rc::new(move |updated| {
                        {
                            let mut st = state.borrow_mut();
                            if let Some(v) = st.vault.as_mut() {
                                v.cards.insert(updated.id, updated);
                            }
                        }
                        schedule_auto_persist();
                    })
                },
                on_delete_empty: {
                    let state = state.clone();
                    let expanded_card_id = expanded_card_id.clone();
                    let schedule_auto_persist = schedule_auto_persist.clone();
                    let refresh_ref = refresh_ref.clone();
                    Rc::new(move |id| {
                        let removed = {
                            let mut st = state.borrow_mut();
                            st.vault
                                .as_mut()
                                .and_then(|v| v.cards.remove(&id))
                                .is_some()
                        };
                        if *expanded_card_id.borrow() == Some(id) {
                            *expanded_card_id.borrow_mut() = None;
                        }
                        if removed {
                            schedule_auto_persist();
                            if let Some(f) = refresh_ref.borrow().as_ref() {
                                f();
                            }
                        }
                    })
                },
                on_expand_changed: {
                    let expanded_card_id = expanded_card_id.clone();
                    let active_rows = active_rows.clone();
                    Rc::new(move |id, is_expanded| {
                        if is_expanded {
                            let prev = *expanded_card_id.borrow();
                            *expanded_card_id.borrow_mut() = Some(id);
                            if let Some(prev_id) = prev {
                                if prev_id != id {
                                    let prev_card_row = active_rows
                                        .borrow()
                                        .iter()
                                        .find(|(rid, _)| *rid == prev_id)
                                        .map(|(_, r)| r.clone());
                                    if let Some(r) = prev_card_row {
                                        r.set_expanded(false);
                                    }
                                }
                            }
                        } else if *expanded_card_id.borrow() == Some(id) {
                            *expanded_card_id.borrow_mut() = None;
                        }
                    })
                },
                on_toggle_trash: {
                    let state = state.clone();
                    let persist_vault = persist_vault.clone();
                    let refresh_ref = refresh_ref.clone();
                    let toasts = toasts.clone();
                    Rc::new(move |id: Uuid, to_trash: bool| {
                        {
                            let mut st = state.borrow_mut();
                            if let Some(v) = st.vault.as_mut() {
                                let dev_id = v.device_id;
                                let dev_name = v.device_name.clone();
                                if let Some(card) = v.cards.get_mut(&id) {
                                    if to_trash {
                                        card.mark_deleted(dev_id);
                                    } else {
                                        card.restore(dev_id, &dev_name);
                                    }
                                }
                            }
                        }
                        persist_vault();
                        show_toast(&toasts, if to_trash {
                            "Moved to Trash"
                        } else {
                            "Restored from Trash"
                        });
                        if let Some(f) = refresh_ref.borrow().as_ref() {
                            f();
                        }
                    })
                },
                on_purge_card: {
                    let win_ref = win_ref.clone();
                    let state = state.clone();
                    let persist_vault = persist_vault.clone();
                    let refresh_ref = refresh_ref.clone();
                    let toasts = toasts.clone();
                    Rc::new(move |id: Uuid| {
                        let card_title = {
                            let st = state.borrow();
                            st.vault
                                .as_ref()
                                .and_then(|v| v.cards.get(&id))
                                .map(|c| {
                                    let t = c.title.value.trim();
                                    if t.is_empty() {
                                        "(Untitled)".to_string()
                                    } else {
                                        t.to_string()
                                    }
                                })
                                .unwrap_or_else(|| "this card".to_string())
                        };
                        let dlg = adw::AlertDialog::builder()
                            .heading("Delete Permanently?")
                            .body(&format!(
                                "Permanently delete \"{card_title}\"? This cannot be undone and will remove it across synced devices."
                            ))
                            .build();
                        dlg.add_response("cancel", "Cancel");
                        dlg.add_response("purge", "Delete Permanently");
                        dlg.set_response_appearance("purge", adw::ResponseAppearance::Destructive);
                        dlg.set_default_response(Some("cancel"));

                        let state = state.clone();
                        let persist_vault = persist_vault.clone();
                        let refresh_ref = refresh_ref.clone();
                        let toasts = toasts.clone();
                        dlg.choose(&win_ref, gio::Cancellable::NONE, move |resp| {
                            if resp == "purge" {
                                let purged = {
                                    let mut st = state.borrow_mut();
                                    st.selected_ids.remove(&id);
                                    st.vault
                                        .as_mut()
                                        .is_some_and(|v| v.purge_card(id))
                                };
                                if purged {
                                    persist_vault();
                                    show_toast(&toasts, "Card permanently deleted");
                                    if let Some(f) = refresh_ref.borrow().as_ref() {
                                        f();
                                    }
                                }
                            }
                        });
                    })
                },
                on_selection_toggled: {
                    let state = state.clone();
                    let update_selection_bar = update_selection_bar.clone();
                    Rc::new(move |id: Uuid, selected: bool| {
                        {
                            let mut st = state.borrow_mut();
                            if selected {
                                st.selected_ids.insert(id);
                            } else {
                                st.selected_ids.remove(&id);
                            }
                            st.last_selected_id = Some(id);
                        }
                        update_selection_bar();
                    })
                },
                on_modifier_select: {
                    let state = state.clone();
                    let active_rows = active_rows.clone();
                    let refresh_ref = refresh_ref.clone();
                    let update_selection_bar = update_selection_bar.clone();
                    Rc::new(move |id: Uuid, shift: bool, ctrl: bool| {
                        let rows: Vec<(Uuid, CardRow)> = active_rows.borrow().clone();
                        let entered_sel = {
                            let mut st = state.borrow_mut();
                            let was_sel = st.selection_mode;
                            st.selection_mode = true;
                            if shift {
                                let cur_idx = rows.iter().position(|(rid, _)| *rid == id);
                                let anchor_idx = st
                                    .last_selected_id
                                    .and_then(|aid| rows.iter().position(|(rid, _)| *rid == aid))
                                    .or(cur_idx);
                                let target_was_selected = st.selected_ids.contains(&id);
                                if let (Some(a), Some(b)) = (anchor_idx, cur_idx) {
                                    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                                    for (rid, _) in &rows[lo..=hi] {
                                        if target_was_selected {
                                            st.selected_ids.remove(rid);
                                        } else {
                                            st.selected_ids.insert(*rid);
                                        }
                                    }
                                } else if target_was_selected {
                                    st.selected_ids.remove(&id);
                                } else {
                                    st.selected_ids.insert(id);
                                }
                            } else if was_sel {
                                if st.selected_ids.contains(&id) {
                                    st.selected_ids.remove(&id);
                                } else {
                                    st.selected_ids.insert(id);
                                }
                            } else {
                                st.selected_ids.insert(id);
                            }
                            st.last_selected_id = Some(id);
                            !was_sel
                        };
                        if entered_sel {
                            if let Some(f) = refresh_ref.borrow().as_ref() {
                                f();
                            }
                        } else {
                            let selected_snapshot = state.borrow().selected_ids.clone();
                            for (rid, row) in &rows {
                                row.set_selected(selected_snapshot.contains(rid));
                            }
                            update_selection_bar();
                        }
                    })
                },
                on_jump_card: {
                    let state = state.clone();
                    let search_entry = search_entry_outer.clone();
                    let search_toggle = search_toggle_outer.clone();
                    let refresh_ref = refresh_ref.clone();
                    Rc::new(move |target| {
                        state.borrow_mut().search = target.clone();
                        search_toggle.set_active(true);
                        search_entry.set_text(&target);
                        if let Some(f) = refresh_ref.borrow().as_ref() {
                            f();
                        }
                    })
                },
                on_upload_attachment: {
                    let win_ref = win_ref.clone();
                    let state = state.clone();
                    let persist_vault = persist_vault.clone();
                    let refresh_ref = refresh_ref.clone();
                    let pending_expand_id = pending_expand_id.clone();
                    let toasts = toasts.clone();
                    Rc::new(move |card_id: Uuid| {
                        let fd = gtk::FileDialog::builder()
                            .title("Attach File (< 1 MB)")
                            .build();
                        let state = state.clone();
                        let persist_vault = persist_vault.clone();
                        let refresh_ref = refresh_ref.clone();
                        let pending_expand_id = pending_expand_id.clone();
                        let toasts = toasts.clone();
                        fd.open(Some(&win_ref), gio::Cancellable::NONE, move |res| {
                            let Ok(file) = res else {
                                return;
                            };
                            let Some(path) = file.path() else {
                                show_toast(&toasts, "Selected file has no local path");
                                return;
                            };
                            let bytes = match std::fs::read(&path) {
                                Ok(b) => b,
                                Err(e) => {
                                    show_toast(&toasts, &format!("Failed to read file: {e}"));
                                    return;
                                }
                            };
                            if bytes.len() >= vault_core::MAX_ATTACHMENT_BYTES {
                                show_toast(
                                    &toasts,
                                    &format!(
                                        "File is too large ({} bytes). Attachments must be under 1 MB.",
                                        bytes.len()
                                    ),
                                );
                                return;
                            }
                            let filename = path
                                .file_name()
                                .and_then(|s| s.to_str())
                                .filter(|s| !s.is_empty())
                                .unwrap_or("attachment")
                                .to_string();
                            let attach_res = {
                                let mut st = state.borrow_mut();
                                match st.vault.as_mut() {
                                    Some(v) => v.add_attachment(card_id, &filename, bytes),
                                    None => return,
                                }
                            };
                            match attach_res {
                                Ok(_) => {
                                    persist_vault();
                                    show_toast(&toasts, &format!("Attached {filename}"));
                                    *pending_expand_id.borrow_mut() = Some(card_id);
                                    if let Some(f) = refresh_ref.borrow().as_ref() {
                                        f();
                                    }
                                }
                                Err(e) => {
                                    show_toast(&toasts, &format!("Failed to attach file: {e}"));
                                }
                            }
                        });
                    })
                },
                on_save_attachment: {
                    let win_ref = win_ref.clone();
                    let state = state.clone();
                    let toasts = toasts.clone();
                    Rc::new(move |blake3_hex: String, filename: String| {
                        let data = {
                            let st = state.borrow();
                            st.vault
                                .as_ref()
                                .and_then(|v| v.blobs.get(&blake3_hex).cloned())
                        };
                        let Some(data) = data else {
                            show_toast(&toasts, "Attachment data not found in vault");
                            return;
                        };
                        let fd = gtk::FileDialog::builder()
                            .title("Save Attachment")
                            .initial_name(&filename)
                            .build();
                        let toasts = toasts.clone();
                        fd.save(Some(&win_ref), gio::Cancellable::NONE, move |res| {
                            let Ok(file) = res else {
                                return;
                            };
                            let Some(path) = file.path() else {
                                show_toast(&toasts, "Selected destination has no local path");
                                return;
                            };
                            match std::fs::write(&path, &data) {
                                Ok(()) => show_toast(&toasts, &format!("Saved {filename}")),
                                Err(e) => show_toast(&toasts, &format!("Failed to save file: {e}")),
                            }
                        });
                    })
                },
                on_remove_attachment: {
                    let state = state.clone();
                    let persist_vault = persist_vault.clone();
                    let refresh_ref = refresh_ref.clone();
                    let pending_expand_id = pending_expand_id.clone();
                    let toasts = toasts.clone();
                    Rc::new(move |card_id: Uuid, key: String| {
                        let removed = {
                            let mut st = state.borrow_mut();
                            st.vault
                                .as_mut()
                                .is_some_and(|v| v.remove_attachment(card_id, &key))
                        };
                        if removed {
                            persist_vault();
                            show_toast(&toasts, "Attachment removed");
                            *pending_expand_id.borrow_mut() = Some(card_id);
                            if let Some(f) = refresh_ref.borrow().as_ref() {
                                f();
                            }
                        }
                    })
                },
            };

            let expand_target = pending_expand_id.borrow_mut().take();
            for card in visible {
                let cid = card.id;
                let is_sel = selected_ids.contains(&cid);
                let row = CardRow::new(card, cb.clone(), selection_mode, is_sel);
                card_list.append(&row.row);
                let should_expand = expand_target == Some(cid);
                if should_expand {
                    row.set_expanded(true);
                    let t_card_row_title = row.row.clone();
                    let active_rows_c = active_rows.clone();
                    glib::idle_add_local_once(move || {
                        let _ = t_card_row_title;
                        if let Some((_, r)) = active_rows_c.borrow().iter().find(|(id, _)| *id == cid) {
                            r.focus_title();
                        }
                    });
                }
                active_rows.borrow_mut().push((cid, row));
            }
        });
        *refresh_ui.borrow_mut() = Some(fn_rc.clone());
        fn_rc();
    }

    // Multi-selection mode & ActionBar wiring
    select_toggle.connect_toggled({
        let state = state.clone();
        let refresh_ui = refresh_ui.clone();
        move |b| {
            let active = b.is_active();
            let changed = {
                let mut st = state.borrow_mut();
                if st.selection_mode == active {
                    false
                } else {
                    st.selection_mode = active;
                    if !active {
                        st.selected_ids.clear();
                    }
                    true
                }
            };
            if changed {
                if let Some(f) = refresh_ui.borrow().as_ref() {
                    f();
                }
            }
        }
    });

    sel_all_btn.connect_clicked({
        let state = state.clone();
        let active_rows = active_rows.clone();
        let update_selection_bar = update_selection_bar.clone();
        move |_| {
            let rows: Vec<(Uuid, CardRow)> = active_rows.borrow().clone();
            {
                let mut st = state.borrow_mut();
                for (cid, _) in &rows {
                    st.selected_ids.insert(*cid);
                }
            }
            for (_, row) in &rows {
                row.set_selected(true);
            }
            update_selection_bar();
        }
    });

    sel_clear_btn.connect_clicked({
        let state = state.clone();
        let active_rows = active_rows.clone();
        let update_selection_bar = update_selection_bar.clone();
        move |_| {
            state.borrow_mut().selected_ids.clear();
            let rows: Vec<(Uuid, CardRow)> = active_rows.borrow().clone();
            for (_, row) in &rows {
                row.set_selected(false);
            }
            update_selection_bar();
        }
    });

    sel_cancel_btn.connect_clicked({
        let select_toggle = select_toggle.clone();
        move |_| {
            select_toggle.set_active(false);
        }
    });

    sel_trash_btn.connect_clicked({
        let state = state.clone();
        let persist_vault = persist_vault.clone();
        let refresh_ui = refresh_ui.clone();
        let toasts = toasts.clone();
        move |_| {
            let moved = {
                let mut st = state.borrow_mut();
                let ids: Vec<Uuid> = st.selected_ids.iter().copied().collect();
                let mut count = 0usize;
                if let Some(v) = st.vault.as_mut() {
                    let dev_id = v.device_id;
                    for id in ids {
                        if let Some(card) = v.cards.get_mut(&id) {
                            if !card.is_deleted() {
                                card.mark_deleted(dev_id);
                                count += 1;
                            }
                        }
                    }
                }
                st.selected_ids.clear();
                st.selection_mode = false;
                count
            };
            if moved > 0 {
                persist_vault();
                let noun = if moved == 1 { "card" } else { "cards" };
                show_toast(&toasts, &format!("Moved {moved} {noun} to Trash"));
            }
            if let Some(f) = refresh_ui.borrow().as_ref() {
                f();
            }
        }
    });

    sel_restore_btn.connect_clicked({
        let state = state.clone();
        let persist_vault = persist_vault.clone();
        let refresh_ui = refresh_ui.clone();
        let toasts = toasts.clone();
        move |_| {
            let restored = {
                let mut st = state.borrow_mut();
                let ids: Vec<Uuid> = st.selected_ids.iter().copied().collect();
                let mut count = 0usize;
                if let Some(v) = st.vault.as_mut() {
                    let dev_id = v.device_id;
                    let dev_name = v.device_name.clone();
                    for id in ids {
                        if let Some(card) = v.cards.get_mut(&id) {
                            if card.is_deleted() {
                                card.restore(dev_id, &dev_name);
                                count += 1;
                            }
                        }
                    }
                }
                st.selected_ids.clear();
                st.selection_mode = false;
                count
            };
            if restored > 0 {
                persist_vault();
                let noun = if restored == 1 { "card" } else { "cards" };
                show_toast(&toasts, &format!("Restored {restored} {noun} from Trash"));
            }
            if let Some(f) = refresh_ui.borrow().as_ref() {
                f();
            }
        }
    });

    sel_purge_btn.connect_clicked({
        let win_c = win.clone();
        let state = state.clone();
        let persist_vault = persist_vault.clone();
        let refresh_ui = refresh_ui.clone();
        let toasts = toasts.clone();
        move |_| {
            let trashed_ids: Vec<Uuid> = {
                let st = state.borrow();
                let Some(v) = st.vault.as_ref() else {
                    return;
                };
                st.selected_ids
                    .iter()
                    .copied()
                    .filter(|id| v.cards.get(id).is_some_and(|c| c.is_deleted()))
                    .collect()
            };
            if trashed_ids.is_empty() {
                return;
            }
            let count = trashed_ids.len();
            let noun = if count == 1 { "card" } else { "cards" };
            let dlg = adw::AlertDialog::builder()
                .heading("Delete Permanently?")
                .body(&format!(
                    "Permanently delete {count} selected {noun}? This cannot be undone and will remove them across synced devices."
                ))
                .build();
            dlg.add_response("cancel", "Cancel");
            dlg.add_response("purge", "Delete Permanently");
            dlg.set_response_appearance("purge", adw::ResponseAppearance::Destructive);
            dlg.set_default_response(Some("cancel"));

            let state = state.clone();
            let persist_vault = persist_vault.clone();
            let refresh_ui = refresh_ui.clone();
            let toasts = toasts.clone();
            dlg.choose(&win_c, gio::Cancellable::NONE, move |resp| {
                if resp == "purge" {
                    let purged = {
                        let mut st = state.borrow_mut();
                        let mut n = 0usize;
                        if let Some(v) = st.vault.as_mut() {
                            for id in &trashed_ids {
                                if v.purge_card(*id) {
                                    n += 1;
                                }
                            }
                        }
                        st.selected_ids.clear();
                        st.selection_mode = false;
                        n
                    };
                    if purged > 0 {
                        persist_vault();
                        let noun = if purged == 1 { "card" } else { "cards" };
                        show_toast(&toasts, &format!("Permanently deleted {purged} {noun}"));
                    }
                    if let Some(f) = refresh_ui.borrow().as_ref() {
                        f();
                    }
                }
            });
        }
    });

    // Inline login handler for the last-used vault
    let try_unlock_last: Rc<dyn Fn()> = {
        let state = state.clone();
        let refresh_ui = refresh_ui.clone();
        let toasts = toasts.clone();
        let login_pw_entry = login_pw_entry.clone();
        let login_err_lbl = login_err_lbl.clone();
        let maybe_prompt_embedded_sync = maybe_prompt_embedded_sync.clone();
        Rc::new(move || {
            let Some(path) = state.borrow().last_vault_path.clone() else {
                return;
            };
            let pw = login_pw_entry.text().to_string();
            let creds = Credentials::from_password(pw);
            match load_vault_file(&path, &creds) {
                Ok(dec) => {
                    login_pw_entry.set_text("");
                    login_err_lbl.set_visible(false);
                    activate_vault(&state, path, dec.vault, creds, dec.signature);
                    if let Some(f) = refresh_ui.borrow().as_ref() {
                        f();
                    }
                    show_toast(&toasts, "Vault unlocked");
                    maybe_prompt_embedded_sync();
                }
                Err(e) => {
                    login_err_lbl.set_text(&e.to_string());
                    login_err_lbl.set_visible(true);
                    login_pw_entry.grab_focus();
                    login_pw_entry.select_region(0, -1);
                }
            }
        })
    };
    login_btn.connect_clicked({
        let try_unlock_last = try_unlock_last.clone();
        move |_| try_unlock_last()
    });
    login_pw_entry.connect_activate({
        let try_unlock_last = try_unlock_last.clone();
        move |_| try_unlock_last()
    });
    login_pw_entry.connect_changed({
        let login_err_lbl = login_err_lbl.clone();
        move |_| {
            if login_err_lbl.is_visible() {
                login_err_lbl.set_visible(false);
            }
        }
    });

    // Filter chip wiring
    let wire_filter = |btn: &gtk::ToggleButton, kind: FilterKind| {
        let state = state.clone();
        let refresh_ui = refresh_ui.clone();
        btn.connect_toggled(move |b| {
            if b.is_active() {
                state.borrow_mut().filter = kind;
                if let Some(f) = refresh_ui.borrow().as_ref() {
                    f();
                }
            }
        });
    };
    wire_filter(&chip_all, FilterKind::All);
    wire_filter(&chip_logins, FilterKind::Logins);
    wire_filter(&chip_notes, FilterKind::Notes);
    wire_filter(&chip_fav, FilterKind::Favorites);
    wire_filter(&chip_weak, FilterKind::Weak);
    wire_filter(&chip_trash, FilterKind::Trash);

    sort_drop.connect_selected_notify({
        let state = state.clone();
        let refresh_ui = refresh_ui.clone();
        move |d| {
            state.borrow_mut().sort = match d.selected() {
                1 => SortKind::Title,
                2 => SortKind::Strength,
                _ => SortKind::Modified,
            };
            if let Some(f) = refresh_ui.borrow().as_ref() {
                f();
            }
        }
    });

    search_entry.connect_search_changed({
        let state = state.clone();
        let refresh_ui = refresh_ui.clone();
        move |e| {
            state.borrow_mut().search = e.text().to_string();
            if let Some(f) = refresh_ui.borrow().as_ref() {
                f();
            }
        }
    });

    // Helper: unlock an existing .wsafe file
    let open_wsafe_prompt: Rc<dyn Fn(PathBuf)> = {
        let win = win.clone();
        let state = state.clone();
        let refresh_ui = refresh_ui.clone();
        let toasts = toasts.clone();
        let maybe_prompt_embedded_sync = maybe_prompt_embedded_sync.clone();
        Rc::new(move |path: PathBuf| {
            let dialog = adw::AlertDialog::builder()
                .heading("Unlock Vault")
                .body(&format!(
                    "Enter master password for {}",
                    path.file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("vault")
                ))
                .build();
            let bx = gtk::Box::new(gtk::Orientation::Vertical, 8);
            let pw_entry = gtk::PasswordEntry::builder()
                .placeholder_text("Master password")
                .show_peek_icon(true)
                .build();
            bx.append(&pw_entry);
            dialog.set_extra_child(Some(&bx));
            dialog.add_response("cancel", "Cancel");
            dialog.add_response("unlock", "Unlock");
            dialog.set_response_appearance("unlock", adw::ResponseAppearance::Suggested);
            dialog.set_default_response(Some("unlock"));

            let win_c = win.clone();
            let state = state.clone();
            let refresh_ui = refresh_ui.clone();
            let toasts = toasts.clone();
            let maybe_prompt_embedded_sync = maybe_prompt_embedded_sync.clone();
            dialog.choose(&win, gio::Cancellable::NONE, move |resp| {
                if resp == "unlock" {
                    let creds = Credentials::from_password(pw_entry.text().to_string());
                    match load_vault_file(&path, &creds) {
                        Ok(dec) => {
                            activate_vault(&state, path, dec.vault, creds, dec.signature);
                            if let Some(f) = refresh_ui.borrow().as_ref() {
                                f();
                            }
                            show_toast(&toasts, "Vault unlocked");
                            maybe_prompt_embedded_sync();
                        }
                        Err(e) => {
                            let err = adw::AlertDialog::builder()
                                .heading("Unlock Failed")
                                .body(&e.to_string())
                                .build();
                            err.add_response("ok", "OK");
                            err.present(Some(&win_c));
                        }
                    }
                }
            });
        })
    };

    // Window actions
    let act_open = gio::SimpleAction::new("open-vault", None);
    act_open.connect_activate({
        let win = win.clone();
        let open_wsafe_prompt = open_wsafe_prompt.clone();
        move |_, _| {
            let filter = gtk::FileFilter::new();
            filter.set_name(Some("CipherDeck (*.cdeck, *.wsafe)"));
            filter.add_pattern("*.cdeck");
            filter.add_pattern("*.wsafe");
            let filters = gio::ListStore::new::<gtk::FileFilter>();
            filters.append(&filter);
            let fd = gtk::FileDialog::builder()
                .title("Open .cdeck Vault")
                .filters(&filters)
                .build();
            let open_wsafe_prompt = open_wsafe_prompt.clone();
            fd.open(Some(&win), gio::Cancellable::NONE, move |res| {
                if let Ok(file) = res {
                    if let Some(p) = file.path() {
                        open_wsafe_prompt(p);
                    }
                }
            });
        }
    });
    win.add_action(&act_open);

    let act_new_vault = gio::SimpleAction::new("new-vault", None);
    act_new_vault.connect_activate({
        let win = win.clone();
        let state = state.clone();
        let refresh_ui = refresh_ui.clone();
        let toasts = toasts.clone();
        move |_, _| {
            let dialog = adw::AlertDialog::builder()
                .heading("Create New Vault")
                .body("Protected with Argon2id + AES-256-GCM / XChaCha20-Poly1305 & Ed25519")
                .build();
            let bx = gtk::Box::new(gtk::Orientation::Vertical, 8);
            let name_e = gtk::Entry::builder().placeholder_text("Deck name (e.g. Personal Deck)").text("Personal Deck").build();
            let pw_e = gtk::PasswordEntry::builder().placeholder_text("Master password").show_peek_icon(true).build();
            bx.append(&name_e);
            bx.append(&pw_e);
            dialog.set_extra_child(Some(&bx));
            dialog.add_response("cancel", "Cancel");
            dialog.add_response("create", "Choose File & Create");
            dialog.set_response_appearance("create", adw::ResponseAppearance::Suggested);

            let win_c = win.clone();
            let state = state.clone();
            let refresh_ui = refresh_ui.clone();
            let toasts = toasts.clone();
            dialog.choose(&win, gio::Cancellable::NONE, move |resp| {
                if resp == "create" {
                    let pw = pw_e.text().to_string();
                    if pw.is_empty() {
                        show_toast(&toasts, "Master password cannot be empty");
                        return;
                    }
                    let vname = name_e.text().to_string();
                    let fd = gtk::FileDialog::builder()
                        .title("Save New CipherDeck")
                        .initial_name("personal.cdeck")
                        .build();
                    let win_c2 = win_c.clone();
                    let state = state.clone();
                    let refresh_ui = refresh_ui.clone();
                    let toasts = toasts.clone();
                    fd.save(Some(&win_c), gio::Cancellable::NONE, move |res| {
                        if let Ok(file) = res {
                            if let Some(path) = file.path() {
                                let creds = Credentials::from_password(pw);
                                let mut vault = Vault::new(vname, "Desktop");
                                match save_vault_file(&path, &mut vault, &creds, KdfParams::strong()) {
                                    Ok(()) => {
                                        activate_vault(
                                            &state,
                                            path,
                                            vault,
                                            creds,
                                            SignatureVerification::VerifiedTrusted,
                                        );
                                        if let Some(f) = refresh_ui.borrow().as_ref() {
                                            f();
                                        }
                                        show_toast(&toasts, "New vault created (0600)");
                                    }
                                    Err(e) => {
                                        let err = adw::AlertDialog::builder().heading("Error").body(&e.to_string()).build();
                                        err.add_response("ok", "OK");
                                        err.present(Some(&win_c2));
                                    }
                                }
                            }
                        }
                    });
                }
            });
        }
    });
    win.add_action(&act_new_vault);

    // One-Click KDBX Import action
    let act_import_kdbx = gio::SimpleAction::new("import-kdbx", None);
    act_import_kdbx.connect_activate({
        let win = win.clone();
        let state = state.clone();
        let refresh_ui = refresh_ui.clone();
        let toasts = toasts.clone();
        move |_, _| {
            let filter = gtk::FileFilter::new();
            filter.set_name(Some("KeePass Database (*.kdbx)"));
            filter.add_pattern("*.kdbx");
            let filters = gio::ListStore::new::<gtk::FileFilter>();
            filters.append(&filter);
            let fd = gtk::FileDialog::builder()
                .title("Select KeePass .kdbx to Import")
                .filters(&filters)
                .build();
            let win_c = win.clone();
            let state = state.clone();
            let refresh_ui = refresh_ui.clone();
            let toasts = toasts.clone();
            fd.open(Some(&win), gio::Cancellable::NONE, move |res| {
                if let Ok(file) = res {
                    if let Some(kdbx_path) = file.path() {
                        let dialog = adw::AlertDialog::builder()
                            .heading("Import KeePass Database")
                            .body(&format!(
                                "Unlock {} and save as a new .cdeck vault",
                                kdbx_path.file_name().and_then(|s| s.to_str()).unwrap_or("database")
                            ))
                            .build();
                        let bx = gtk::Box::new(gtk::Orientation::Vertical, 8);
                        let kdbx_pw = gtk::PasswordEntry::builder().placeholder_text("KDBX password").show_peek_icon(true).build();
                        let new_pw = gtk::PasswordEntry::builder().placeholder_text("New .cdeck master password (leave blank to reuse)").show_peek_icon(true).build();
                        bx.append(&kdbx_pw);
                        bx.append(&new_pw);
                        dialog.set_extra_child(Some(&bx));
                        dialog.add_response("cancel", "Cancel");
                        dialog.add_response("import", "Import & Save…");
                        dialog.set_response_appearance("import", adw::ResponseAppearance::Suggested);

                        let win_c2 = win_c.clone();
                        let state = state.clone();
                        let refresh_ui = refresh_ui.clone();
                        let toasts = toasts.clone();
                        dialog.choose(&win_c, gio::Cancellable::NONE, move |resp| {
                            if resp == "import" {
                                let kpw = kdbx_pw.text().to_string();
                                let out_pw = {
                                    let p = new_pw.text().to_string();
                                    if p.is_empty() { kpw.clone() } else { p }
                                };
                                match import_kdbx(&kdbx_path, Some(&kpw), None, "Desktop") {
                                    Ok(mut vault) => {
                                        let default_name = format!(
                                            "{}.cdeck",
                                            kdbx_path.file_stem().and_then(|s| s.to_str()).unwrap_or("imported")
                                        );
                                        let fd_save = gtk::FileDialog::builder()
                                            .title("Save Imported .cdeck")
                                            .initial_name(&default_name)
                                            .build();
                                        let win_c3 = win_c2.clone();
                                        let state = state.clone();
                                        let refresh_ui = refresh_ui.clone();
                                        let toasts = toasts.clone();
                                        fd_save.save(Some(&win_c2), gio::Cancellable::NONE, move |sres| {
                                            if let Ok(sfile) = sres {
                                                if let Some(out_path) = sfile.path() {
                                                    let creds = Credentials::from_password(out_pw);
                                                    if let Err(e) = save_vault_file(&out_path, &mut vault, &creds, KdfParams::strong()) {
                                                        let err = adw::AlertDialog::builder().heading("Save Failed").body(&e.to_string()).build();
                                                        err.add_response("ok", "OK");
                                                        err.present(Some(&win_c3));
                                                        return;
                                                    }
                                                    let count = vault.active_cards().count();
                                                    activate_vault(
                                                        &state,
                                                        out_path,
                                                        vault,
                                                        creds,
                                                        SignatureVerification::VerifiedTrusted,
                                                    );
                                                    if let Some(f) = refresh_ui.borrow().as_ref() {
                                                        f();
                                                    }
                                                    show_toast(&toasts, &format!("Imported {count} cards into .cdeck"));
                                                }
                                            }
                                        });
                                    }
                                    Err(e) => {
                                        let err = adw::AlertDialog::builder().heading("Import Failed").body(&e.to_string()).build();
                                        err.add_response("ok", "OK");
                                        err.present(Some(&win_c2));
                                    }
                                }
                            }
                        });
                    }
                }
            });
        }
    });
    win.add_action(&act_import_kdbx);

    // New Login / New Note actions (inline card creation directly in the window)
    let spawn_new_card = {
        let state = state.clone();
        let refresh_ui = refresh_ui.clone();
        let toasts = toasts.clone();
        let expanded_card_id = expanded_card_id.clone();
        let pending_expand_id = pending_expand_id.clone();
        let search_entry = search_entry.clone();
        Rc::new(move |kind: CardKind| {
            let new_id = {
                let mut st = state.borrow_mut();
                let Some(v) = st.vault.as_mut() else {
                    show_toast(&toasts, "Open or create a vault first");
                    return;
                };
                if let Some(prev_id) = expanded_card_id.borrow_mut().take() {
                    if v.cards.get(&prev_id).is_some_and(|c| c.is_completely_empty()) {
                        v.cards.remove(&prev_id);
                    }
                }
                let dev_id = v.device_id;
                let dev_name = v.device_name.clone();
                let card = Card::new(kind, dev_id, &dev_name, "");
                let id = v.add_card(card);
                st.filter = FilterKind::All;
                st.folder_filter = None;
                st.search.clear();
                id
            };
            if !search_entry.text().is_empty() {
                search_entry.set_text("");
            }
            *pending_expand_id.borrow_mut() = Some(new_id);
            if let Some(f) = refresh_ui.borrow().as_ref() {
                f();
            }
        })
    };

    // Clicking off an expanded completely-empty card deletes it
    {
        let win_c = win.clone();
        let active_rows = active_rows.clone();
        let expanded_card_id = expanded_card_id.clone();
        let click_ctrl = gtk::GestureClick::new();
        click_ctrl.set_propagation_phase(gtk::PropagationPhase::Capture);
        click_ctrl.connect_pressed(move |_, _, x, y| {
            let Some(exp_id) = *expanded_card_id.borrow() else {
                return;
            };
            let target_row = active_rows
                .borrow()
                .iter()
                .find(|(rid, _)| *rid == exp_id)
                .map(|(_, r)| r.clone());
            if let Some(r) = target_row {
                if r.card.borrow().is_completely_empty() {
                    if let Some(bounds) = r.row.compute_bounds(&win_c) {
                        let pt = gtk::graphene::Point::new(x as f32, y as f32);
                        if !bounds.contains_point(&pt) {
                            r.set_expanded(false);
                        }
                    }
                }
            }
        });
        win.add_controller(click_ctrl);
    }

    let act_new_login = gio::SimpleAction::new("new-login", None);
    act_new_login.connect_activate({
        let spawn_new_card = spawn_new_card.clone();
        move |_, _| spawn_new_card(CardKind::Login)
    });
    win.add_action(&act_new_login);

    let act_new_note = gio::SimpleAction::new("new-note", None);
    act_new_note.connect_activate({
        let spawn_new_card = spawn_new_card.clone();
        move |_, _| spawn_new_card(CardKind::Note)
    });
    win.add_action(&act_new_note);

    let act_lock = gio::SimpleAction::new("lock-vault", None);
    act_lock.connect_activate({
        let state = state.clone();
        let refresh_ui = refresh_ui.clone();
        let persist_vault = persist_vault.clone();
        let auto_save_timer = auto_save_timer.clone();
        let toasts = toasts.clone();
        let win_c = win.clone();
        let clip_lbl = clip_lbl.clone();
        move |_, _| {
            if state.borrow().vault.is_none() {
                return;
            }
            if auto_save_timer.borrow().is_some() {
                persist_vault();
            }
            {
                let mut st = state.borrow_mut();
                if let Some(p) = st.vault_path.take() {
                    st.last_vault_path = Some(p);
                }
                st.vault = None;
                st.creds = None;
                st.sig_status = None;
                st.clipboard_gen += 1;
                st.selection_mode = false;
                st.selected_ids.clear();
                st.last_selected_id = None;
            }
            win_c.clipboard().set_text("");
            clip_lbl.set_text("");
            if let Some(f) = refresh_ui.borrow().as_ref() {
                f();
            }
            show_toast(&toasts, "Vault locked & keys zeroized");
        }
    });
    win.add_action(&act_lock);

    let act_merge = gio::SimpleAction::new("merge-vaults", None);
    act_merge.connect_activate({
        let win = win.clone();
        let state = state.clone();
        let refresh_ui = refresh_ui.clone();
        let toasts = toasts.clone();
        move |_, _| {
            let initial = state
                .borrow()
                .vault_path
                .iter()
                .cloned()
                .collect::<Vec<_>>();
            let state = state.clone();
            let refresh_ui = refresh_ui.clone();
            let toasts = toasts.clone();
            present_merge_dialog(&win, initial, move |saved_path, creds| {
                if let Ok(dec) = load_vault_file(&saved_path, &creds) {
                    activate_vault(&state, saved_path, dec.vault, creds, dec.signature);
                    if let Some(f) = refresh_ui.borrow().as_ref() {
                        f();
                    }
                    show_toast(&toasts, "Merged vault saved & opened (0600)");
                }
            });
        }
    });
    win.add_action(&act_merge);

    // Drag & Drop .cdeck / .wsafe / .kdbx files onto window
    let drop_target = gtk::DropTarget::new(gdk::FileList::static_type(), gdk::DragAction::COPY);
    drop_target.connect_drop({
        let open_wsafe_prompt = open_wsafe_prompt.clone();
        let win = win.clone();
        let state = state.clone();
        let refresh_ui = refresh_ui.clone();
        let toasts = toasts.clone();
        move |_, val, _, _| {
            if let Ok(fl) = val.get::<gdk::FileList>() {
                let paths: Vec<PathBuf> = fl.files().iter().filter_map(|f| f.path()).collect();
                if paths.len() == 1
                    && matches!(
                        paths[0].extension().and_then(|s| s.to_str()),
                        Some("cdeck" | "wsafe")
                    )
                {
                    open_wsafe_prompt(paths[0].clone());
                    return true;
                } else if !paths.is_empty() {
                    let state = state.clone();
                    let refresh_ui = refresh_ui.clone();
                    let toasts = toasts.clone();
                    present_merge_dialog(&win, paths, move |saved_path, creds| {
                        if let Ok(dec) = load_vault_file(&saved_path, &creds) {
                            activate_vault(&state, saved_path, dec.vault, creds, dec.signature);
                            if let Some(f) = refresh_ui.borrow().as_ref() {
                                f();
                            }
                            show_toast(&toasts, "Merged vault saved & opened");
                        }
                    });
                    return true;
                }
            }
            false
        }
    });
    win.add_controller(drop_target);

    // Save, Quit, and Search actions
    let act_save = gio::SimpleAction::new("save-vault", None);
    act_save.connect_activate({
        let state = state.clone();
        let persist_vault = persist_vault.clone();
        let toasts = toasts.clone();
        move |_, _| {
            if state.borrow().vault.is_some() {
                persist_vault();
                show_toast(&toasts, "Deck saved & encrypted");
            }
        }
    });
    win.add_action(&act_save);

    let act_quit = gio::SimpleAction::new("quit", None);
    act_quit.connect_activate({
        let win_c = win.clone();
        let persist_vault = persist_vault.clone();
        move |_, _| {
            persist_vault();
            win_c.close();
        }
    });
    win.add_action(&act_quit);

    let act_donate = gio::SimpleAction::new("donate", None);
    act_donate.connect_activate({
        let win_c = win.clone();
        let toasts_c = toasts.clone();
        move |_, _| {
            present_donation_dialog(&win_c, &win_c, &toasts_c);
        }
    });
    win.add_action(&act_donate);

    let perform_restore: Rc<dyn Fn(Option<PathBuf>, Option<Rc<dyn Fn()>>)> = {
        let state = state.clone();
        let sync_cfg = sync_cfg.clone();
        let sync_in_flight = sync_in_flight.clone();
        let update_sync_sb = update_sync_sb.clone();
        let refresh_ui = refresh_ui.clone();
        let open_wsafe_prompt = open_wsafe_prompt.clone();
        let win_c = win.clone();
        let toasts = toasts.clone();
        Rc::new(move |explicit_dest: Option<PathBuf>, on_done: Option<Rc<dyn Fn()>>| {
            let cfg = sync_cfg.borrow().clone();
            let active_path = {
                let st = state.borrow();
                st.vault_path.clone().or_else(|| st.last_vault_path.clone())
            };
            let dest_opt = explicit_dest.or(active_path);
            let vault_id = resolve_vault_id(&cfg.vault_id, dest_opt.as_deref());
            let if_none_match = dest_opt
                .as_ref()
                .and_then(|p| std::fs::read(p).ok())
                .map(|b| sha256_hex(&b));

            sync_in_flight.set(true);
            update_sync_sb();

            let (tx, rx) = mpsc::channel::<Result<DownloadOutcome, String>>();
            std::thread::spawn(move || {
                let res = download_vault_bytes(
                    &cfg.server_url,
                    &cfg.auth_token,
                    &vault_id,
                    if_none_match.as_deref(),
                )
                .map_err(|e| format!("{e:#}"));
                let _ = tx.send(res);
            });

            let state_c = state.clone();
            let sync_cfg_c = sync_cfg.clone();
            let sync_in_flight_c = sync_in_flight.clone();
            let update_sync_sb_c = update_sync_sb.clone();
            let refresh_ui_c = refresh_ui.clone();
            let open_wsafe_prompt_c = open_wsafe_prompt.clone();
            let win_cc = win_c.clone();
            let toasts_c = toasts.clone();
            glib::timeout_add_local(Duration::from_millis(50), move || match rx.try_recv() {
                Ok(Ok(DownloadOutcome::NotModified)) => {
                    sync_in_flight_c.set(false);
                    {
                        let mut cfg = sync_cfg_c.borrow_mut();
                        cfg.last_sync_at = Some(Utc::now().to_rfc3339());
                        cfg.last_error = None;
                        let _ = save_sync_config(&cfg);
                    }
                    update_sync_sb_c();
                    if let Some(ref cb) = on_done {
                        cb();
                    }
                    show_toast(&toasts_c, "Local vault is already up to date");
                    glib::ControlFlow::Break
                }
                Ok(Ok(DownloadOutcome::Downloaded {
                    bytes,
                    sha256,
                    revision,
                })) => {
                    sync_in_flight_c.set(false);
                    let finish_with_path = {
                        let state_c = state_c.clone();
                        let sync_cfg_c = sync_cfg_c.clone();
                        let update_sync_sb_c = update_sync_sb_c.clone();
                        let refresh_ui_c = refresh_ui_c.clone();
                        let open_wsafe_prompt_c = open_wsafe_prompt_c.clone();
                        let toasts_c = toasts_c.clone();
                        let on_done_c = on_done.clone();
                        move |dest: PathBuf, bytes: Vec<u8>, sha256: String, revision: Option<u64>| {
                            if let Err(e) = write_vault_atomic(&dest, &bytes) {
                                show_toast(&toasts_c, &format!("Write failed: {e}"));
                                update_sync_sb_c();
                                return;
                            }
                            {
                                let mut cfg = sync_cfg_c.borrow_mut();
                                cfg.last_sync_at = Some(Utc::now().to_rfc3339());
                                cfg.last_sync_sha256 = Some(sha256);
                                if let Some(rev) = revision {
                                    cfg.last_sync_revision = Some(rev);
                                }
                                cfg.last_error = None;
                                let _ = save_sync_config(&cfg);
                            }
                            update_sync_sb_c();
                            if let Some(ref cb) = on_done_c {
                                cb();
                            }

                            let existing_creds = state_c.borrow().creds.clone();
                            if let Some(creds) = existing_creds {
                                match load_vault_file(&dest, &creds) {
                                    Ok(dec) => {
                                        activate_vault(
                                            &state_c,
                                            dest,
                                            dec.vault,
                                            creds,
                                            dec.signature,
                                        );
                                        if let Some(f) = refresh_ui_c.borrow().as_ref() {
                                            f();
                                        }
                                        show_toast(&toasts_c, 
                                            "Vault restored & reloaded from server",
                                        );
                                    }
                                    Err(_) => {
                                        {
                                            let mut st = state_c.borrow_mut();
                                            st.vault = None;
                                            st.vault_path = None;
                                            st.last_vault_path = Some(dest.clone());
                                            st.creds = None;
                                            st.sig_status = None;
                                        }
                                        if let Some(f) = refresh_ui_c.borrow().as_ref() {
                                            f();
                                        }
                                        open_wsafe_prompt_c(dest);
                                    }
                                }
                            } else {
                                save_last_vault_path(&dest);
                                state_c.borrow_mut().last_vault_path = Some(dest.clone());
                                if let Some(f) = refresh_ui_c.borrow().as_ref() {
                                    f();
                                }
                                open_wsafe_prompt_c(dest);
                            }
                        }
                    };

                    if let Some(dest) = dest_opt.clone() {
                        finish_with_path(dest, bytes, sha256, revision);
                    } else {
                        let vid = resolve_vault_id(&sync_cfg_c.borrow().vault_id, None);
                        let fd = gtk::FileDialog::builder()
                            .title("Save Restored .cdeck Vault")
                            .initial_name(format!("{vid}.cdeck"))
                            .build();
                        fd.save(Some(&win_cc), gio::Cancellable::NONE, move |res| {
                            if let Ok(file) = res {
                                if let Some(path) = file.path() {
                                    finish_with_path(path, bytes, sha256, revision);
                                }
                            }
                        });
                    }
                    glib::ControlFlow::Break
                }
                Ok(Err(err)) => {
                    sync_in_flight_c.set(false);
                    {
                        let mut cfg = sync_cfg_c.borrow_mut();
                        cfg.last_error = Some(err.clone());
                        let _ = save_sync_config(&cfg);
                    }
                    update_sync_sb_c();
                    if let Some(ref cb) = on_done {
                        cb();
                    }
                    show_toast(&toasts_c, &format!("Restore failed: {err}"));
                    glib::ControlFlow::Break
                }
                Err(mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    sync_in_flight_c.set(false);
                    update_sync_sb_c();
                    glib::ControlFlow::Break
                }
            });
        })
    };

    let trigger_restore: Rc<dyn Fn(Rc<dyn Fn()>)> = {
        let state = state.clone();
        let sync_cfg = sync_cfg.clone();
        let sync_in_flight = sync_in_flight.clone();
        let perform_restore = perform_restore.clone();
        let trigger_upload = trigger_upload.clone();
        let win_c = win.clone();
        let toasts = toasts.clone();
        Rc::new(move |on_done: Rc<dyn Fn()>| {
            if sync_in_flight.get() {
                show_toast(&toasts, "Sync already in progress");
                return;
            }
            if !sync_cfg.borrow().is_configured() {
                show_toast(&toasts, "Configure Server URL and Auth Token first");
                return;
            }
            let (existing_path, has_unlocked_vault) = {
                let st = state.borrow();
                let path = st.vault_path.clone().or_else(|| st.last_vault_path.clone());
                let unlocked = st.vault.is_some() && st.creds.is_some() && st.vault_path.is_some();
                (path, unlocked)
            };
            if has_unlocked_vault {
                let dlg = adw::AlertDialog::builder()
                    .heading("Merge with Server Vault?")
                    .body("A local vault is currently open. CipherDeck will download the remote vault, merge any changes into your open vault, and upload the merged result.")
                    .build();
                dlg.add_response("cancel", "Cancel");
                dlg.add_response("overwrite", "Overwrite Local");
                dlg.add_response("merge", "Merge & Sync");
                dlg.set_response_appearance("overwrite", adw::ResponseAppearance::Destructive);
                dlg.set_response_appearance("merge", adw::ResponseAppearance::Suggested);
                dlg.set_default_response(Some("merge"));
                let trigger_upload = trigger_upload.clone();
                let perform_restore = perform_restore.clone();
                dlg.choose(&win_c, gio::Cancellable::NONE, move |resp| {
                    if resp == "merge" {
                        trigger_upload(true, Some(on_done.clone()));
                    } else if resp == "overwrite" {
                        perform_restore(existing_path.clone(), Some(on_done.clone()));
                    }
                });
            } else if let Some(path) = existing_path {
                let dlg = adw::AlertDialog::builder()
                    .heading("Restore Vault from Server?")
                    .body(format!(
                        "This will download the remote .cdeck vault and overwrite:\n{}",
                        path.display()
                    ))
                    .build();
                dlg.add_response("cancel", "Cancel");
                dlg.add_response("restore", "Restore & Overwrite");
                dlg.set_response_appearance("restore", adw::ResponseAppearance::Destructive);
                dlg.set_default_response(Some("cancel"));
                let perform_restore = perform_restore.clone();
                dlg.choose(&win_c, gio::Cancellable::NONE, move |resp| {
                    if resp == "restore" {
                        perform_restore(Some(path.clone()), Some(on_done.clone()));
                    }
                });
            } else {
                perform_restore(None, Some(on_done));
            }
        })
    };

    let act_sync_settings = gio::SimpleAction::new("sync-settings", None);
    act_sync_settings.connect_activate({
        let win_c = win.clone();
        let toasts_c = toasts.clone();
        let sync_cfg = sync_cfg.clone();
        let update_sync_sb = update_sync_sb.clone();
        let trigger_upload = trigger_upload.clone();
        let trigger_restore = trigger_restore.clone();
        let persist_vault = persist_vault.clone();
        let state = state.clone();
        move |_, _| {
            let update_sb = update_sync_sb.clone();
            let trigger_up = trigger_upload.clone();
            let trigger_down = trigger_restore.clone();
            let trigger_down_vid = trigger_restore.clone();
            let sync_cfg_vid = sync_cfg.clone();
            let update_sb_vid = update_sync_sb.clone();
            let st_path = state.clone();
            let st_get_emb = state.clone();
            let st_set_emb = state.clone();
            let st_has = state.clone();
            let persist_emb = persist_vault.clone();
            present_sync_dialog(
                &win_c,
                &toasts_c,
                sync_cfg.clone(),
                SyncDialogCallbacks {
                    on_config_changed: Rc::new(move || {
                        update_sb();
                    }),
                    on_backup_now: Rc::new(move |on_done| {
                        trigger_up(true, Some(on_done));
                    }),
                    on_restore_pull: Rc::new(move |on_done| {
                        trigger_down(on_done);
                    }),
                    on_restore_vault_id: Rc::new(move |vid, on_done| {
                        {
                            let mut cfg = sync_cfg_vid.borrow_mut();
                            cfg.vault_id = vid;
                            let _ = save_sync_config(&cfg);
                        }
                        update_sb_vid();
                        trigger_down_vid(on_done);
                    }),
                    current_vault_path: Rc::new(move || {
                        let st = st_path.borrow();
                        st.vault_path.clone().or_else(|| st.last_vault_path.clone())
                    }),
                    get_embedded_sync: Rc::new(move || {
                        st_get_emb
                            .borrow()
                            .vault
                            .as_ref()
                            .and_then(|v| v.sync_config.clone())
                    }),
                    set_embedded_sync: Rc::new(move |emb| {
                        {
                            let mut st = st_set_emb.borrow_mut();
                            if let Some(v) = st.vault.as_mut() {
                                v.sync_config = emb;
                            }
                        }
                        persist_emb();
                    }),
                    has_open_vault: Rc::new(move || st_has.borrow().vault.is_some()),
                },
            );
        }
    });
    win.add_action(&act_sync_settings);

    // Daily automatic backup check (runs on startup after a short delay, and every 15 minutes)
    {
        let sync_cfg = sync_cfg.clone();
        let sync_in_flight = sync_in_flight.clone();
        let trigger_upload = trigger_upload.clone();
        let state = state.clone();
        let check_daily = move || {
            let has_vault = {
                let st = state.borrow();
                st.vault_path
                    .as_ref()
                    .or(st.last_vault_path.as_ref())
                    .is_some_and(|p| p.is_file())
            };
            if has_vault
                && !sync_in_flight.get()
                && is_daily_backup_due(&sync_cfg.borrow(), Utc::now())
            {
                trigger_upload(false, None);
            }
        };
        let check_once = check_daily.clone();
        glib::timeout_add_local_once(Duration::from_secs(5), move || {
            check_once();
        });
        glib::timeout_add_local(Duration::from_secs(15 * 60), move || {
            check_daily();
            glib::ControlFlow::Continue
        });
    }

    let act_about = gio::SimpleAction::new("about", None);
    act_about.connect_activate({
        let win_c = win.clone();
        let toasts_c = toasts.clone();
        move |_, _| {
            present_about_dialog(&win_c, &toasts_c);
        }
    });
    win.add_action(&act_about);

    let act_focus_search = gio::SimpleAction::new("focus-search", None);
    act_focus_search.connect_activate({
        let search_toggle = search_toggle.clone();
        let search_entry = search_entry.clone();
        move |_, _| {
            search_toggle.set_active(true);
            search_entry.grab_focus();
            search_entry.select_region(0, -1);
        }
    });
    win.add_action(&act_focus_search);

    win.connect_close_request({
        let persist_vault = persist_vault.clone();
        move |_| {
            persist_vault();
            glib::Propagation::Proceed
        }
    });

    // Auto-lock inactivity timer + activity tracking
    let last_activity_at = Rc::new(Cell::new(std::time::Instant::now()));

    {
        let last_activity = last_activity_at.clone();
        let motion_ctrl = gtk::EventControllerMotion::new();
        motion_ctrl.set_propagation_phase(gtk::PropagationPhase::Capture);
        motion_ctrl.connect_motion(move |_, _, _| {
            last_activity.set(std::time::Instant::now());
        });
        win.add_controller(motion_ctrl);
    }
    {
        let last_activity = last_activity_at.clone();
        let click_ctrl = gtk::GestureClick::new();
        click_ctrl.set_propagation_phase(gtk::PropagationPhase::Capture);
        click_ctrl.connect_pressed(move |_, _, _, _| {
            last_activity.set(std::time::Instant::now());
        });
        win.add_controller(click_ctrl);
    }
    {
        let win_weak = win.downgrade();
        let state_c = state.clone();
        let sync_cfg_c = sync_cfg.clone();
        let last_activity = last_activity_at.clone();
        glib::timeout_add_seconds_local(5, move || {
            let Some(w) = win_weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            let has_vault = state_c.borrow().vault.is_some();
            if !has_vault {
                last_activity.set(std::time::Instant::now());
                return glib::ControlFlow::Continue;
            }
            let mins = sync_cfg_c.borrow().auto_lock_minutes;
            if mins > 0 && last_activity.get().elapsed() >= Duration::from_secs(mins as u64 * 60) {
                last_activity.set(std::time::Instant::now());
                let _ = gio::prelude::ActionGroupExt::activate_action(&w, "lock-vault", None);
            }
            glib::ControlFlow::Continue
        });
    }

    // Type-to-search & selection shortcuts
    let key_ctrl = gtk::EventControllerKey::new();
    key_ctrl.set_propagation_phase(gtk::PropagationPhase::Bubble);
    key_ctrl.connect_key_pressed({
        let win_c = win.clone();
        let state = state.clone();
        let active_rows = active_rows.clone();
        let refresh_ui = refresh_ui.clone();
        let update_selection_bar = update_selection_bar.clone();
        let sel_trash_btn = sel_trash_btn.clone();
        let sel_purge_btn = sel_purge_btn.clone();
        let search_toggle = search_toggle.clone();
        let search_entry = search_entry.clone();
        let last_activity = last_activity_at.clone();
        move |_, keyval, _, modifiers| {
            last_activity.set(std::time::Instant::now());
            if state.borrow().vault.is_none() {
                return glib::Propagation::Proceed;
            }
            if keyval == gdk::Key::Escape {
                if search_toggle.is_active() {
                    search_entry.set_text("");
                    search_toggle.set_active(false);
                    return glib::Propagation::Stop;
                }
                let was_sel = {
                    let mut st = state.borrow_mut();
                    if st.selection_mode {
                        st.selection_mode = false;
                        st.selected_ids.clear();
                        st.last_selected_id = None;
                        true
                    } else {
                        false
                    }
                };
                if was_sel {
                    if let Some(f) = refresh_ui.borrow().as_ref() {
                        f();
                    }
                    return glib::Propagation::Stop;
                }
            }
            let in_text_input = gtk::prelude::GtkWindowExt::focus(&win_c).is_some_and(|focus| {
                focus.is::<gtk::Editable>()
                    || focus.is::<gtk::TextView>()
                    || focus.is::<gtk::Text>()
            });
            if in_text_input {
                return glib::Propagation::Proceed;
            }
            if modifiers.contains(gdk::ModifierType::CONTROL_MASK)
                && (keyval == gdk::Key::a || keyval == gdk::Key::A)
            {
                let rows: Vec<(Uuid, CardRow)> = active_rows.borrow().clone();
                let entered_sel = {
                    let mut st = state.borrow_mut();
                    let was_sel = st.selection_mode;
                    st.selection_mode = true;
                    for (cid, _) in &rows {
                        st.selected_ids.insert(*cid);
                    }
                    !was_sel
                };
                if entered_sel {
                    if let Some(f) = refresh_ui.borrow().as_ref() {
                        f();
                    }
                } else {
                    for (_, row) in &rows {
                        row.set_selected(true);
                    }
                    update_selection_bar();
                }
                return glib::Propagation::Stop;
            }
            if keyval == gdk::Key::Delete {
                let (sel_mode, has_sel, is_trash) = {
                    let st = state.borrow();
                    (
                        st.selection_mode,
                        !st.selected_ids.is_empty(),
                        st.filter == FilterKind::Trash,
                    )
                };
                if sel_mode && has_sel {
                    if is_trash {
                        sel_purge_btn.emit_clicked();
                    } else {
                        sel_trash_btn.emit_clicked();
                    }
                    return glib::Propagation::Stop;
                }
            }
            let blocked_mods = gdk::ModifierType::CONTROL_MASK
                | gdk::ModifierType::ALT_MASK
                | gdk::ModifierType::SUPER_MASK
                | gdk::ModifierType::META_MASK;
            if modifiers.intersects(blocked_mods) {
                return glib::Propagation::Proceed;
            }
            if let Some(ch) = keyval.to_unicode() {
                if !ch.is_control() {
                    search_toggle.set_active(true);
                    let mut cur = search_entry.text().to_string();
                    cur.push(ch);
                    search_entry.set_text(&cur);
                    search_entry.grab_focus();
                    search_entry.set_position(-1);
                    return glib::Propagation::Stop;
                }
            }
            glib::Propagation::Proceed
        }
    });
    win.add_controller(key_ctrl);

    // Keyboard shortcuts
    app.set_accels_for_action("win.new-login", &["<Ctrl>n"]);
    app.set_accels_for_action("win.new-note", &["<Ctrl><Shift>n"]);
    app.set_accels_for_action("win.save-vault", &["<Ctrl>s"]);
    app.set_accels_for_action("win.open-vault", &["<Ctrl>o"]);
    app.set_accels_for_action("win.lock-vault", &["<Ctrl>l"]);
    app.set_accels_for_action("win.merge-vaults", &["<Ctrl>m"]);
    app.set_accels_for_action("win.focus-search", &["<Ctrl>f"]);
    app.set_accels_for_action("win.sync-settings", &["<Ctrl>comma"]);
    app.set_accels_for_action("win.quit", &["<Ctrl>q"]);

    win
}
