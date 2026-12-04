# CipherDeck Workspace Rules

## GTK4 / Libadwaita Invariants
- **Plain-text toasts:** Never call `adw::Toast::new(...)` directly. Always use `show_toast(&toasts, msg)` (which sets `use_markup(false)`) so `&`, `<`, and `>` never fail Pango markup parsing or render empty toast pills.
- **No `RefCell` borrows across GTK widget mutations:** Always `drop(st)` (or scope `state.borrow()` / `state.borrow_mut()`) before calling GTK mutators (`set_active`, `set_visible`, `grab_focus`, `set_model`), since GTK signal handlers (`search-changed`, `toggled`) can fire synchronously and panic with `BorrowMutError`.
- **`Button` + `GestureClick` modifier clicks:** Do not execute selection actions in `GestureClick::connect_pressed` on a `gtk::Button`. Capture `gdk::ModifierType` in `GestureClick` (`connect_pressed` / `connect_released`) and dispatch once inside `Button::connect_clicked` on release to avoid double-toggling.

## Multi-Select, Trash & CRDT Sync Invariants
- **`Shift+Click` selection:** Preserve existing selections outside `[anchor..=target]`; add the range when the clicked target is unselected, and subtract the range when the clicked target is already selected.
- **Trash safety:** Outside `FilterKind::Trash`, only expose **Move to Trash** (never permanent delete / bypass). Inside `FilterKind::Trash`, expose **Restore** and **Delete Permanently** (with `adw::AlertDialog` confirmation).
- **CRDT permanent deletion:** Always delete permanently via `Vault::purge_card(id)` (which records an `Hlc` tombstone in `purged_cards`), never raw `cards.remove(&id)`, so `merge_vaults` keeps purged cards deleted across synced devices and extensions.
- **Attachments (`< 1 MiB`) & CRDT tombstones:** Enforce `bytes.len() < MAX_ATTACHMENT_BYTES` (`1,048,576` bytes) via `Vault::add_attachment`. Remove attachments via `Vault::remove_attachment` (which writes an empty `AttachmentRef` tombstone `blake3_hex: ""` and runs `gc_blobs()`), never by removing the map key directly, so deletions propagate across `merge_vaults`.
