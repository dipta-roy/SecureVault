"""
Main application window for SecureVault with rich dark-mode UI.
"""

import os
import datetime
from typing import List, Optional

from PyQt5.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QLineEdit, QPushButton, QTableWidget, QTableWidgetItem, QMessageBox,
    QFileDialog, QMenu, QAction, QProgressBar, QApplication,
    QFrame, QShortcut, QSizePolicy, QHeaderView
)
from PyQt5.QtCore import Qt, QTimer, pyqtSignal, QEvent
from PyQt5.QtGui import QPixmap, QFont, QKeySequence, QColor

from app.storage import StorageManager, PasswordEntry
from app.biometric import BiometricManager
from app.browser_import import BrowserImporter
from app import config
from app.ui.dialogs.startup_dialog import StartupDialog
from app.ui.dialogs.login_dialog import LoginDialog
from app.ui.dialogs.entry_dialog import PasswordEntryDialog
from app.ui.dialogs.audit_dialog import DuplicateEntriesDialog
from app.ui.dialogs.settings_dialog import SettingsDialog
from app.ui.dialogs.import_export_dialog import (
    BrowserImportWorker, CSVImportWorker, CSVExportWorker
)
from app.ui.dialogs.category_dialog import BulkCategoryDialog
from app.ui.widgets.toast import ToastNotification
from app.ui.theme import COLORS, CATEGORY_COLORS


# ── helper: apply class property for QSS targeting ───────────────────────────
def _set_class(widget, cls: str):
    widget.setProperty("class", cls)
    widget.style().unpolish(widget)
    widget.style().polish(widget)


class _DashCard(QFrame):
    """A dark glassmorphic stat card for the dashboard header."""

    def __init__(self, icon: str, title: str, accent: str = COLORS["accent"], parent=None):
        super().__init__(parent)
        self._accent = accent
        self.setObjectName("dashCard")
        self.setStyleSheet(f"""
            QFrame#dashCard {{
                background-color: {COLORS['bg_surface']};
                border: 1px solid {COLORS['border']};
                border-left: 3px solid {accent};
                border-radius: 10px;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(4)

        # Title row
        title_row = QHBoxLayout()
        icon_lbl = QLabel(icon)
        icon_lbl.setStyleSheet(f"font-size: 16px; color: {accent};")
        title_row.addWidget(icon_lbl)

        title_lbl = QLabel(title)
        title_lbl.setStyleSheet(f"font-size: 11px; color: {COLORS['text_secondary']}; font-weight: 600; letter-spacing: 0.5px;")
        title_row.addWidget(title_lbl)
        title_row.addStretch()
        layout.addLayout(title_row)

        # Value
        self.value_lbl = QLabel("—")
        f = QFont("Segoe UI", 18, QFont.Bold)
        self.value_lbl.setFont(f)
        self.value_lbl.setStyleSheet(f"color: {COLORS['text_primary']};")
        layout.addWidget(self.value_lbl)

    def set_value(self, text: str, color: Optional[str] = None):
        self.value_lbl.setText(text)
        if color:
            self.value_lbl.setStyleSheet(f"color: {color};")
        else:
            self.value_lbl.setStyleSheet(f"color: {COLORS['text_primary']};")


class MainWindow(QMainWindow):
    """Main application window — premium light mode."""

    return_to_start_screen = pyqtSignal()
    exit_application = pyqtSignal()

    DEFAULT_CATEGORIES = ["All Categories", "General", "Work", "Personal",
                          "Finance", "Social", "Entertainment", "Other"]
    CATEGORIES = list(DEFAULT_CATEGORIES)

    def __init__(self, storage: StorageManager):
        super().__init__()
        self.storage = storage
        self.CATEGORIES = self.get_all_categories()
        self.biometric = BiometricManager()
        self.clipboard_timer = QTimer()
        self.clipboard_timer.timeout.connect(self.clear_clipboard)
        self.auto_lock_timeout = config.AUTO_LOCK_TIMEOUT_DEFAULT
        self.seconds_remaining = self.auto_lock_timeout // 1000
        self.countdown_timer = QTimer(self)
        self.countdown_timer.timeout.connect(self._on_countdown_tick)

        self.current_category_filter = "All Categories"

        self.init_ui()
        self.toast = ToastNotification(self)
        self.load_entries()
        self.start_auto_lock_timer()

    def get_all_categories(self) -> List[str]:
        """Dynamically collect standard and custom categories present in vault entries."""
        cats = list(self.DEFAULT_CATEGORIES)
        existing = set(cats)
        if hasattr(self, 'storage') and self.storage:
            try:
                for entry in self.storage.get_entries():
                    c = getattr(entry, 'category', None)
                    if c and c not in existing:
                        cats.append(c)
                        existing.add(c)
            except Exception:
                pass
        return cats

    # ── UI Construction ───────────────────────────────────────────────────────

    def init_ui(self):
        """Initialize the user interface."""
        self.setWindowTitle(
            f"{config.APP_TITLE_PREFIX} — {os.path.basename(self.storage.filepath)}"
        )
        self.setGeometry(100, 100, 1200, 740)
        self.setMinimumSize(900, 600)

        self.create_menu_bar()

        central = QWidget()
        self.setCentralWidget(central)

        root = QVBoxLayout(central)
        root.setContentsMargins(16, 12, 16, 10)
        root.setSpacing(12)

        # 1. Dashboard header cards
        root.addLayout(self._build_dashboard())

        # 2. Toolbar: search + actions
        root.addWidget(self._build_toolbar_frame())

        # 3. Category pills
        root.addLayout(self._build_pills())

        # 4. Content (table + grid)
        self._build_content(root)

        # 5. Status bar
        self._build_status_bar()

        self.installEventFilter(self)

    # ── Dashboard ─────────────────────────────────────────────────────────────

    def _build_dashboard(self) -> QHBoxLayout:
        layout = QHBoxLayout()
        layout.setSpacing(12)

        self._card_total = _DashCard("#", "VAULT ITEMS", COLORS["accent"])
        layout.addWidget(self._card_total)

        self._card_health = _DashCard("!", "SECURITY HEALTH", COLORS["success"])
        # Make the value clickable as a button
        self._card_health_btn = QPushButton("Checking…")
        _set_class(self._card_health_btn, "ghost")
        self._card_health_btn.setStyleSheet(
            f"color: {COLORS['text_secondary']}; font-size: 13px; text-align: left; padding: 0;"
        )
        self._card_health_btn.clicked.connect(self.show_find_duplicates)
        self._card_health.value_lbl.hide()
        lay = self._card_health.layout()
        if lay:
            lay.addWidget(self._card_health_btn)
        layout.addWidget(self._card_health)

        self._card_lock = _DashCard("T", "AUTO-LOCK", COLORS["accent_2"])
        layout.addWidget(self._card_lock)

        return layout

    def _update_dashboard(self, entries: list):
        self._card_total.set_value(f"{len(entries)}", COLORS["accent_light"])

        duplicates = self.storage.find_duplicate_entries()
        dup_count = sum(len(g) for g in duplicates)
        if dup_count > 0:
            self._card_health_btn.setText(f"{dup_count} Duplicates Found  —  Audit Vault")
            self._card_health_btn.setStyleSheet(
                f"color: {COLORS['warning']}; font-size: 13px; text-align: left; padding: 0; font-weight: 600;"
            )
            self._card_health.setStyleSheet(f"""
                QFrame#dashCard {{
                    background-color: {COLORS['bg_surface']};
                    border: 1px solid {COLORS['border']};
                    border-left: 3px solid {COLORS['warning']};
                    border-radius: 10px;
                }}
            """)
        else:
            self._card_health_btn.setText("Vault Healthy")
            self._card_health_btn.setStyleSheet(
                f"color: {COLORS['success']}; font-size: 13px; text-align: left; padding: 0; font-weight: 600;"
            )
            self._card_health.setStyleSheet(f"""
                QFrame#dashCard {{
                    background-color: {COLORS['bg_surface']};
                    border: 1px solid {COLORS['border']};
                    border-left: 3px solid {COLORS['success']};
                    border-radius: 10px;
                }}
            """)

        self._update_lock_card_display()

    # ── Toolbar ───────────────────────────────────────────────────────────────

    def _build_toolbar_frame(self) -> QFrame:
        frame = QFrame()
        frame.setObjectName("toolbar")
        frame.setStyleSheet(f"""
            QFrame#toolbar {{
                background-color: {COLORS['bg_surface']};
                border: 1px solid {COLORS['border']};
                border-radius: 10px;
                padding: 4px;
            }}
        """)

        row = QHBoxLayout(frame)
        row.setContentsMargins(10, 6, 10, 6)
        row.setSpacing(8)

        # Logo
        logo_lbl = QLabel()
        pix = QPixmap("logo/SecureVault_logo.ico")
        if not pix.isNull():
            logo_lbl.setPixmap(pix.scaledToHeight(28, Qt.TransformationMode.SmoothTransformation))
        row.addWidget(logo_lbl)

        # Search
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("  🔍  Search entries  (Ctrl+F)")
        self.search_input.setClearButtonEnabled(True)
        self.search_input.setFixedHeight(36)
        self.search_input.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.search_input.textChanged.connect(self.filter_entries)
        row.addWidget(self.search_input)

        QShortcut(QKeySequence("Ctrl+F"), self).activated.connect(self.search_input.setFocus)

        row.addSpacing(4)

        # Add Entry (primary)
        self.add_button = QPushButton("+ Add Entry")
        self.add_button.setFixedHeight(36)
        _set_class(self.add_button, "primary")
        self.add_button.clicked.connect(self.add_entry)
        row.addWidget(self.add_button)

        # Change category (ghost, enabled when selection exists)
        self.change_category_button = QPushButton("📁 Change Category")
        self.change_category_button.setFixedHeight(36)
        _set_class(self.change_category_button, "ghost")
        self.change_category_button.clicked.connect(lambda: self.bulk_change_category())
        self.change_category_button.setEnabled(False)
        row.addWidget(self.change_category_button)

        # Delete selected (danger, enabled when selection exists)
        self.delete_selected_button = QPushButton("Delete Selected")
        self.delete_selected_button.setFixedHeight(36)
        _set_class(self.delete_selected_button, "danger")
        self.delete_selected_button.clicked.connect(self.delete_selected_entries)
        self.delete_selected_button.setEnabled(False)
        row.addWidget(self.delete_selected_button)

        return frame

    # ── Category pills ────────────────────────────────────────────────────────

    def _build_pills(self) -> QHBoxLayout:
        layout = QHBoxLayout()
        layout.setSpacing(6)

        lbl = QLabel("Filter:")
        lbl.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 11px; font-weight: 600;")
        layout.addWidget(lbl)

        self.pills_buttons_layout = QHBoxLayout()
        self.pills_buttons_layout.setSpacing(6)
        layout.addLayout(self.pills_buttons_layout)

        self.pill_buttons: dict[str, QPushButton] = {}
        layout.addStretch()

        self.refresh_category_pills()
        return layout

    def refresh_category_pills(self):
        """Dynamically update pill filter tabs when new categories are discovered."""
        if not hasattr(self, 'pills_buttons_layout'):
            return

        self.CATEGORIES = self.get_all_categories()

        # Clear existing pill buttons
        while self.pills_buttons_layout.count():
            item = self.pills_buttons_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        self.pill_buttons.clear()

        if self.current_category_filter not in self.CATEGORIES:
            self.current_category_filter = "All Categories"

        for cat in self.CATEGORIES:
            btn = QPushButton(cat)
            btn.setCheckable(True)
            btn.setAutoExclusive(True)
            if cat == self.current_category_filter:
                btn.setChecked(True)
            _set_class(btn, "pill")
            btn.clicked.connect(lambda checked, c=cat: self.select_category_pill(c))
            self.pills_buttons_layout.addWidget(btn)
            self.pill_buttons[cat] = btn

    # ── Content area ──────────────────────────────────────────────────────────

    def _build_content(self, root: QVBoxLayout):
        # Table view
        self.table = QTableWidget()
        self.table.setColumnCount(8)
        self.table.setHorizontalHeaderLabels([
            "", "Category", "Site / App", "Username", "Password", "Notes", "Date Added", "Actions"
        ])
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        header = self.table.horizontalHeader()
        if header:
            header.setSectionResizeMode(QHeaderView.Interactive)
            header.setSectionResizeMode(2, QHeaderView.Stretch)
            header.setSectionResizeMode(5, QHeaderView.Stretch)
            header.setSectionResizeMode(7, QHeaderView.Fixed)
            header.sectionClicked.connect(self._on_header_clicked)
        item0 = self.table.horizontalHeaderItem(0)
        if item0:
            item0.setToolTip("Click to Select/Deselect All Visible Entries")
        self.table.setColumnWidth(0, 36)
        self.table.setColumnWidth(1, 100)
        self.table.setColumnWidth(2, 190)
        self.table.setColumnWidth(3, 190)
        self.table.setColumnWidth(4, 130)
        self.table.setColumnWidth(5, 200)
        self.table.setColumnWidth(6, 140)
        self.table.setColumnWidth(7, 136)
        v_header = self.table.verticalHeader()
        if v_header:
            v_header.setVisible(False)
        self.table.setShowGrid(False)
        self.table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.table.setColumnHidden(4, True)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_context_menu)
        self.table.itemChanged.connect(self.update_delete_selected_button_state)
        self.table.setRowHeight(0, 44)
        root.addWidget(self.table)

    # ── Status bar ────────────────────────────────────────────────────────────

    def _build_status_bar(self):
        sb = self.statusBar()
        sb.showMessage("  Vault unlocked")

        self.count_label = QLabel()
        self.count_label.setStyleSheet(f"color: {COLORS['text_secondary']}; padding-right: 12px;")
        sb.addPermanentWidget(self.count_label)

        self.progress_bar = QProgressBar()
        self.progress_bar.setMaximumWidth(160)
        self.progress_bar.setFixedHeight(6)
        self.progress_bar.setVisible(False)
        sb.addPermanentWidget(self.progress_bar)

    # ── Entries ───────────────────────────────────────────────────────────────

    def load_entries(self):
        """Load all entries into Table view."""
        self.setUpdatesEnabled(False)
        self.table.blockSignals(True)
        try:
            self.table.setRowCount(0)

            entries = self.storage.get_entries()
            self.refresh_category_pills()
            self._update_dashboard(entries)

            for entry in entries:
                self.add_entry_to_table(entry)

            self.toggle_password_visibility(self.show_passwords_action.isChecked())
            self.update_delete_selected_button_state()
            self.update_entry_count()
            self.filter_entries()
        finally:
            self.table.blockSignals(False)
            self.setUpdatesEnabled(True)

    def add_entry_to_table(self, entry: PasswordEntry):
        """Add a single entry row to the table."""
        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setRowHeight(row, 44)

        # Checkbox col
        chk = QTableWidgetItem()
        chk.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)  # type: ignore[arg-type]
        chk.setCheckState(Qt.CheckState.Unchecked)
        chk.setData(Qt.ItemDataRole.UserRole, entry.id)
        self.table.setItem(row, 0, chk)

        # Category col — colored badge text
        cat = getattr(entry, 'category', 'General')
        cat_item = QTableWidgetItem(cat)
        cat_color = CATEGORY_COLORS.get(cat, COLORS["text_secondary"])
        cat_item.setForeground(QColor(cat_color))
        cat_item.setFont(QFont("Segoe UI", 10))
        self.table.setItem(row, 1, cat_item)

        # Site
        site_item = QTableWidgetItem(entry.site)
        site_item.setData(Qt.ItemDataRole.UserRole, entry)
        site_item.setFont(QFont("Segoe UI", 10))
        self.table.setItem(row, 2, site_item)

        # Username
        user_item = QTableWidgetItem(entry.username)
        user_item.setFont(QFont("Segoe UI", 10))
        self.table.setItem(row, 3, user_item)

        # Password (hidden)
        pw_item = QTableWidgetItem(config.TABLE_PASSWORD_HIDDEN_TEXT)
        pw_item.setFont(QFont("Segoe UI", 10))
        self.table.setItem(row, 4, pw_item)

        # Notes
        notes_text = entry.notes[:50] + "…" if len(entry.notes) > 50 else entry.notes
        notes_item = QTableWidgetItem(notes_text)
        notes_item.setFont(QFont("Segoe UI", 10))
        notes_item.setForeground(QColor(COLORS["text_primary"]))
        self.table.setItem(row, 5, notes_item)

        # Date
        if entry.date_added:
            try:
                date = datetime.datetime.fromisoformat(entry.date_added)
                date_str = date.strftime("%Y-%m-%d  %H:%M")
            except Exception:
                date_str = entry.date_added
        else:
            date_str = ""
        date_item = QTableWidgetItem(date_str)
        date_item.setFont(QFont("Segoe UI", 10))
        date_item.setForeground(QColor(COLORS["text_primary"]))
        self.table.setItem(row, 6, date_item)

        # Actions widget
        actions_widget = QWidget()
        actions_widget.setStyleSheet("background: transparent;")
        al = QHBoxLayout(actions_widget)
        al.setContentsMargins(4, 0, 4, 0)
        al.setSpacing(2)

        for icon, tip, slot in [
            ("👤", "Copy username", lambda _, e=entry: self.copy_username(e)),
            ("🔑", "Copy password", lambda _, e=entry: self.copy_password(e)),
            ("✏️", "Edit entry",    lambda _, e=entry: self.edit_entry(e.id)),
            ("🗑️", "Delete entry",  lambda _, e=entry: self.delete_entry(e.id)),
        ]:
            btn = QPushButton(icon)
            btn.setToolTip(tip)
            btn.setFixedSize(30, 30)
            _set_class(btn, "icon-btn")
            btn.clicked.connect(slot)
            al.addWidget(btn)

        self.table.setCellWidget(row, 7, actions_widget)

    # ── Filtering ─────────────────────────────────────────────────────────────

    def select_category_pill(self, category: str):
        self.current_category_filter = category
        for cat, btn in self.pill_buttons.items():
            btn.setChecked(cat == category)
        self.filter_entries()

    def filter_entries(self):
        search_text = self.search_input.text().lower()
        cat_filter = self.current_category_filter

        self.setUpdatesEnabled(False)
        try:
            for row in range(self.table.rowCount()):
                show = True
                cat_item = self.table.item(row, 1)
                if cat_filter != "All Categories" and cat_item:
                    if cat_item.text() != cat_filter:
                        show = False
                if show and search_text:
                    s_item = self.table.item(row, 2)
                    site = s_item.text().lower() if s_item else ""
                    u_item = self.table.item(row, 3)
                    user = u_item.text().lower() if u_item else ""
                    n_item = self.table.item(row, 5)
                    notes = n_item.text().lower() if n_item else ""
                    show = search_text in site or search_text in user or search_text in notes
                self.table.setRowHidden(row, not show)
        finally:
            self.setUpdatesEnabled(True)

    # ── Count / state helpers ─────────────────────────────────────────────────

    def update_entry_count(self):
        count = self.table.rowCount()
        self.count_label.setText(f"Total: {count} passwords")

    def update_delete_selected_button_state(self):
        has = any(
            self.table.item(r, 0) and self.table.item(r, 0).checkState() == Qt.Checked
            for r in range(self.table.rowCount())
        )
        self.delete_selected_button.setEnabled(has)
        if hasattr(self, "change_category_button"):
            self.change_category_button.setEnabled(has)

    def _on_header_clicked(self, logical_index: int):
        """Toggle check state of all currently visible rows when clicking column 0 header."""
        if logical_index == 0:
            visible_items = [
                self.table.item(r, 0)
                for r in range(self.table.rowCount())
                if not self.table.isRowHidden(r) and self.table.item(r, 0) is not None
            ]
            if not visible_items:
                return

            any_unchecked = any(
                item.checkState() == Qt.CheckState.Unchecked
                for item in visible_items if item is not None
            )
            new_state = Qt.CheckState.Checked if any_unchecked else Qt.CheckState.Unchecked

            self.table.blockSignals(True)
            for item in visible_items:
                if item is not None:
                    item.setCheckState(new_state)
            self.table.blockSignals(False)

            self.update_delete_selected_button_state()

    # ── CRUD ──────────────────────────────────────────────────────────────────

    def add_entry(self):
        dialog = PasswordEntryDialog(categories=self.CATEGORIES[1:], parent=self)
        if dialog.exec_():
            self.storage.add_entry(dialog.get_entry())
            self.load_entries()
            self.toast.show_toast("Entry added")

    def edit_entry(self, entry_id: str):
        entry = next((e for e in self.storage.get_entries() if e.id == entry_id), None)
        if not entry:
            return
        dialog = PasswordEntryDialog(entry, categories=self.CATEGORIES[1:], parent=self)
        if dialog.exec_():
            if self.storage.update_entry(entry_id, dialog.get_entry()):
                self.load_entries()
                self.toast.show_toast("Entry updated")

    def delete_entry(self, entry_id: str):
        reply = QMessageBox.question(
            self, "Confirm Delete", "Delete this entry permanently?",
            QMessageBox.Yes | QMessageBox.No
        )
        if reply == QMessageBox.Yes and self.storage.delete_entry(entry_id):
            self.load_entries()
            self.toast.show_toast("Entry deleted")

    def delete_selected_entries(self):
        ids = [
            self.table.item(r, 0).data(Qt.UserRole)
            for r in range(self.table.rowCount())
            if self.table.item(r, 0) and self.table.item(r, 0).checkState() == Qt.Checked
        ]
        if not ids:
            return
        reply = QMessageBox.question(
            self, "Confirm Deletion",
            f"Delete {len(ids)} selected entries permanently?",
            QMessageBox.Yes | QMessageBox.No
        )
        if reply == QMessageBox.Yes and self.storage.delete_entries(ids):
            self.load_entries()
            self.toast.show_toast(f"Deleted {len(ids)} entries")

    def bulk_change_category(self, target_ids: Optional[List[str]] = None):
        """Bulk update category for selected or explicitly provided entry IDs."""
        if not target_ids:
            target_ids = []
            for r in range(self.table.rowCount()):
                item = self.table.item(r, 0)
                if item and item.checkState() == Qt.CheckState.Checked:
                    entry_id = item.data(Qt.ItemDataRole.UserRole)
                    if entry_id:
                        target_ids.append(str(entry_id))

        if not target_ids:
            self.toast.show_toast("Select entries to change category")
            return

        dialog = BulkCategoryDialog(count=len(target_ids), categories=self.CATEGORIES[1:], parent=self)
        if dialog.exec_():
            new_category = dialog.get_selected_category()
            updated_count = self.storage.bulk_update_category(target_ids, new_category)
            if updated_count > 0:
                self.load_entries()
                self.toast.show_toast(f"Updated category for {updated_count} item(s) to '{new_category}'")

    # ── Clipboard ─────────────────────────────────────────────────────────────

    def copy_username(self, entry: PasswordEntry):
        cb = QApplication.clipboard()
        if cb:
            cb.setText(entry.username)
        self.toast.show_toast("Username copied to clipboard")

    def copy_password(self, entry: PasswordEntry):
        pw = bytearray(entry.password.encode("utf-8"))
        try:
            cb = QApplication.clipboard()
            if cb:
                cb.setText(pw.decode("utf-8"))
            self.clipboard_timer.stop()
            self.clipboard_timer.start(config.CLIPBOARD_CLEAR_TIMEOUT_DEFAULT)
            self.toast.show_toast("Password copied  —  clears in 30s")
        finally:
            for i in range(len(pw)):
                pw[i] = 0

    def copy_username_by_id(self, entry_id: str):
        entry = next((e for e in self.storage.get_entries() if e.id == entry_id), None)
        if entry:
            self.copy_username(entry)

    def copy_password_by_id(self, entry_id: str):
        entry = next((e for e in self.storage.get_entries() if e.id == entry_id), None)
        if entry:
            self.copy_password(entry)

    def clear_clipboard(self):
        QApplication.clipboard().clear()
        self.toast.show_toast("Clipboard cleared")

    # ── Context menu ──────────────────────────────────────────────────────────

    def show_context_menu(self, position):
        item = self.table.itemAt(position)
        if not item:
            return
        row = item.row()
        chk = self.table.item(row, 0)
        if not chk:
            return
        entry_id = chk.data(Qt.UserRole)
        menu = QMenu(self)
        copy_u = menu.addAction("👤  Copy Username")
        copy_p = menu.addAction("🔑  Copy Password")
        menu.addSeparator()
        edit       = menu.addAction("✏️  Edit")
        change_cat = menu.addAction("📁  Change Category")
        delete     = menu.addAction("🗑️  Delete")
        action = menu.exec_(self.table.mapToGlobal(position))
        if action == copy_u:
            self.copy_username_by_id(entry_id)
        elif action == copy_p:
            self.copy_password_by_id(entry_id)
        elif action == edit:
            self.edit_entry(entry_id)
        elif action == change_cat:
            checked_ids = []
            for r in range(self.table.rowCount()):
                item = self.table.item(r, 0)
                if item and item.checkState() == Qt.CheckState.Checked:
                    val = item.data(Qt.ItemDataRole.UserRole)
                    if val:
                        checked_ids.append(str(val))
            target_ids = checked_ids if entry_id in checked_ids else [entry_id]
            self.bulk_change_category(target_ids=target_ids)
        elif action == delete:
            self.delete_entry(entry_id)

    # ── Password visibility ───────────────────────────────────────────────────

    def toggle_password_visibility(self, checked: bool):
        self.table.setColumnHidden(4, not checked)
        for row in range(self.table.rowCount()):
            site_item = self.table.item(row, 2)
            if site_item:
                entry = site_item.data(Qt.ItemDataRole.UserRole)
                if entry:
                    pw_item = QTableWidgetItem(
                        entry.password if checked else config.TABLE_PASSWORD_HIDDEN_TEXT
                    )
                    pw_item.setFont(QFont("Segoe UI", 11))
                    self.table.setItem(row, 4, pw_item)

    # ── Menu bar ──────────────────────────────────────────────────────────────

    def create_menu_bar(self):
        mb = self.menuBar()

        file_menu = mb.addMenu("File")
        act = QAction("Open Vault…", self)
        act.setShortcut("Ctrl+O")
        act.triggered.connect(self.open_vault)
        file_menu.addAction(act)
        act = QAction("Close Vault", self)
        act.setShortcut("Ctrl+W")
        act.triggered.connect(self.close_vault)
        file_menu.addAction(act)
        file_menu.addSeparator()
        act = QAction("Import Passwords…", self)
        act.triggered.connect(self.show_import_menu)
        file_menu.addAction(act)
        act = QAction("Export to CSV…", self)
        act.triggered.connect(self.export_csv)
        file_menu.addAction(act)
        file_menu.addSeparator()
        act = QAction("Exit", self)
        act.setShortcut("Ctrl+Q")
        act.triggered.connect(self._handle_exit_action)
        file_menu.addAction(act)

        edit_menu = mb.addMenu("Edit")
        act = QAction("Add Entry", self)
        act.setShortcut("Ctrl+N")
        act.triggered.connect(self.add_entry)
        edit_menu.addAction(act)

        view_menu = mb.addMenu("View")
        self.show_passwords_action = QAction("Show Passwords", self)
        self.show_passwords_action.setCheckable(True)
        self.show_passwords_action.toggled.connect(self.toggle_password_visibility)
        view_menu.addAction(self.show_passwords_action)

        tools_menu = mb.addMenu("Tools")
        act = QAction("Find Duplicates…", self)
        act.triggered.connect(self.show_find_duplicates)
        tools_menu.addAction(act)
        act = QAction("Settings…", self)
        act.setShortcut("Ctrl+,")
        act.triggered.connect(self.show_settings)
        tools_menu.addAction(act)

        # Titlebar / top menu bar corner widget (Import, Export, Settings)
        corner_widget = QWidget(self)
        corner_layout = QHBoxLayout(corner_widget)
        corner_layout.setContentsMargins(0, 0, 8, 0)
        corner_layout.setSpacing(4)

        self.import_button = QPushButton("Import", self)
        _set_class(self.import_button, "ghost")
        self.import_button.setToolTip("Import passwords from file or browser")
        self.import_button.clicked.connect(self.show_import_menu)
        corner_layout.addWidget(self.import_button)

        self.export_button = QPushButton("Export", self)
        _set_class(self.export_button, "ghost")
        self.export_button.setToolTip("Export passwords to CSV")
        self.export_button.clicked.connect(self.export_csv)
        corner_layout.addWidget(self.export_button)

        self.settings_button = QPushButton("⚙ Settings", self)
        _set_class(self.settings_button, "ghost")
        self.settings_button.setToolTip("Open Vault Settings (Ctrl+,)")
        self.settings_button.clicked.connect(self.show_settings)
        corner_layout.addWidget(self.settings_button)

        mb.setCornerWidget(corner_widget, Qt.Corner.TopRightCorner)

    # ── Vault management ──────────────────────────────────────────────────────

    def show_find_duplicates(self):
        dialog = DuplicateEntriesDialog(self.storage, self)
        dialog.exec_()
        self.load_entries()

    def open_vault(self):
        dialog = StartupDialog(self.storage.filepath, self)
        if dialog.exec_() and dialog.selected_path:
            self.close_vault(switch_vault=True, new_vault_path=dialog.selected_path)

    def close_vault(self, switch_vault=False, new_vault_path=None):
        self.clipboard_timer.stop()
        self.countdown_timer.stop()
        clipboard = QApplication.clipboard()
        if clipboard.text():
            clipboard.clear()
        self.storage.lock()
        if switch_vault and new_vault_path:
            self.storage = StorageManager(new_vault_path)
            login_dialog = LoginDialog(self.storage)
            if login_dialog.exec_():
                self.setWindowTitle(
                    f"{config.APP_TITLE_PREFIX} — {os.path.basename(new_vault_path)}"
                )
                self.load_entries()
                self.start_auto_lock_timer()
                self.statusBar().showMessage("  🔓  Vault switched")
            else:
                self.close()
        else:
            self.return_to_start_screen.emit()
            self.close()

    def _handle_exit_action(self):
        self.exit_application.emit()
        self.close()

    # ── Auto-lock ─────────────────────────────────────────────────────────────

    def _update_lock_card_display(self):
        if self.auto_lock_timeout <= 0:
            self._card_lock.set_value("Disabled", COLORS["text_secondary"])
            return

        m, s = divmod(max(0, self.seconds_remaining), 60)
        time_str = f"{m:02d}:{s:02d}"

        if self.seconds_remaining <= 30:
            self._card_lock.set_value(f"{time_str} remaining", COLORS["danger"])
        else:
            self._card_lock.set_value(f"{time_str} remaining", COLORS["accent_2"])

    def _on_countdown_tick(self):
        if self.auto_lock_timeout <= 0:
            self.countdown_timer.stop()
            self._update_lock_card_display()
            return

        self.seconds_remaining -= 1
        if self.seconds_remaining <= 0:
            self.countdown_timer.stop()
            self._update_lock_card_display()
            self.auto_lock()
        else:
            self._update_lock_card_display()

    def eventFilter(self, obj, event):
        if event.type() in [QEvent.MouseButtonPress, QEvent.KeyPress, QEvent.MouseMove, QEvent.Wheel]:
            if self.auto_lock_timeout > 0:
                full_seconds = self.auto_lock_timeout // 1000
                if self.seconds_remaining != full_seconds:
                    self.seconds_remaining = full_seconds
                    self._update_lock_card_display()
        return super().eventFilter(obj, event)

    def start_auto_lock_timer(self):
        self.countdown_timer.stop()
        if self.auto_lock_timeout > 0:
            self.seconds_remaining = self.auto_lock_timeout // 1000
            self._update_lock_card_display()
            self.countdown_timer.start(1000)
        else:
            self._update_lock_card_display()

    def auto_lock(self):
        reply = QMessageBox.question(
            self, "Auto-Lock",
            "The vault will be locked due to inactivity. Continue?",
            QMessageBox.Yes | QMessageBox.No
        )
        if reply == QMessageBox.Yes:
            self.start_auto_lock_timer()
        else:
            self.close_vault()

    # ── Import / Export ───────────────────────────────────────────────────────

    def show_import_menu(self):
        menu = QMenu(self)
        csv_action = menu.addAction("Import from CSV file…")
        menu.addSeparator()
        browser_menu = menu.addMenu("Import from browser")
        importer = BrowserImporter()
        detected = importer._detect_installed_browsers()
        if not detected:
            browser_menu.addAction("No supported browsers found").setEnabled(False)
        else:
            for browser in detected:
                act = browser_menu.addAction(browser.replace("_", " ").title())
                act.triggered.connect(lambda checked, b=browser: self.import_from_browser(b))
        action = menu.exec_(self.import_button.mapToGlobal(self.import_button.rect().bottomLeft()))
        if action == csv_action:
            self.import_csv()

    def import_csv(self):
        filename, _ = QFileDialog.getOpenFileName(self, "Import CSV", "", "CSV Files (*.csv)")
        if filename:
            self.show_progress("Importing CSV…")
            self.csv_import_worker = CSVImportWorker(filename)
            self.csv_import_worker.progress.connect(self.update_progress)
            self.csv_import_worker.finished.connect(
                lambda entries: self._handle_csv_import_finished(entries, filename)
            )
            self.csv_import_worker.error.connect(self._handle_csv_import_error)
            self.csv_import_worker.start()

    def _handle_csv_import_finished(self, entries: List[PasswordEntry], filename: str):
        self.hide_progress()
        if not entries:
            QMessageBox.information(self, "No Entries Found", "No valid entries in the CSV file.")
            return
        for entry in entries:
            self.storage.add_entry(entry)
        self.load_entries()
        self.toast.show_toast(f"✔  Imported {len(entries)} entries")
        self._log_action("CSV_IMPORT", f"Imported {len(entries)} entries from {filename}")

    def _handle_csv_import_error(self, error: str):
        self.hide_progress()
        QMessageBox.critical(self, "Import Error", f"Failed to import CSV:\n{error}")

    def import_from_browser(self, browser: str):
        consent = QMessageBox(self)
        consent.setWindowTitle("Browser Import Consent")
        consent.setText(config.BROWSER_IMPORT_CONSENT_TEXT.format(browser=browser))
        consent.setStandardButtons(QMessageBox.Yes | QMessageBox.No)
        consent.setDefaultButton(QMessageBox.No)
        if consent.exec_() != QMessageBox.Yes:
            return
        self._log_action("BROWSER_IMPORT_CONSENT", f"User consented to import from {browser}")
        self.show_progress("Importing browser passwords…")
        self.import_worker = BrowserImportWorker(browser)
        self.import_worker.progress.connect(self.update_progress)
        self.import_worker.finished.connect(self._handle_browser_import_finished)
        self.import_worker.error.connect(lambda err: self._handle_browser_import_error(err, browser))
        self.import_worker.start()

    def _handle_browser_import_finished(self, entries: List[PasswordEntry]):
        self.hide_progress()
        if not entries:
            QMessageBox.information(self, "No Passwords Found", "No passwords found in browser profile.")
            return
        for entry in entries:
            self.storage.add_entry(entry)
        self.load_entries()
        self.toast.show_toast(f"✔  Imported {len(entries)} browser passwords")
        self._log_action("BROWSER_IMPORT_SUCCESS", f"Imported {len(entries)} entries")

    def _handle_browser_import_error(self, error: str, browser: str):
        self.hide_progress()
        QMessageBox.critical(self, "Import Error", f"Failed to import from {browser}:\n{error}")

    def export_csv(self):
        reply = QMessageBox.warning(
            self, "Export Warning",
            "This will export all passwords UNENCRYPTED.\n\n"
            "Anyone with access to this file can see all passwords.\n\n"
            "Continue?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No
        )
        if reply != QMessageBox.Yes:
            return
        filename, _ = QFileDialog.getSaveFileName(
            self, "Export Passwords", "passwords.csv",
            "CSV Files (*.csv);;JSON Files (*.json)"
        )
        if filename:
            entries = self.storage.get_entries()
            self.show_progress("Exporting…")
            self.csv_export_worker = CSVExportWorker(filename, entries)
            self.csv_export_worker.progress.connect(self.update_progress)
            self.csv_export_worker.finished.connect(
                lambda fname: self._handle_csv_export_finished(fname, len(entries))
            )
            self.csv_export_worker.error.connect(self._handle_csv_export_error)
            self.csv_export_worker.start()

    def _handle_csv_export_finished(self, filename: str, count: int):
        self.hide_progress()
        self.toast.show_toast(f"✔  Exported {count} entries")
        self._log_action("EXPORT", f"Exported {count} entries to {filename}")

    def _handle_csv_export_error(self, error: str):
        self.hide_progress()
        QMessageBox.critical(self, "Export Error", f"Failed to export:\n{error}")

    # ── Progress helpers ──────────────────────────────────────────────────────

    def show_progress(self, message: str):
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(True)
        sb = self.statusBar()
        if sb:
            sb.showMessage(f"  {message}")

    def update_progress(self, value: int, message: str):
        self.progress_bar.setValue(value)
        sb = self.statusBar()
        if sb:
            sb.showMessage(f"  {message}")

    def hide_progress(self):
        self.progress_bar.setVisible(False)
        sb = self.statusBar()
        if sb:
            sb.showMessage("  Vault unlocked")

    # ── Settings ──────────────────────────────────────────────────────────────

    def show_settings(self):
        dialog = SettingsDialog(self.storage, self.auto_lock_timeout, self)
        if dialog.exec_():
            self.auto_lock_timeout = dialog.get_auto_lock_timeout()
            self.start_auto_lock_timer()
            self.load_entries()   # refresh dashboard lock card

    # ── Audit log ─────────────────────────────────────────────────────────────

    def _log_action(self, action: str, details: str):
        log_dir = os.path.join(os.path.expanduser("~"), config.CONFIG_DIR_NAME, "logs")
        os.makedirs(log_dir, exist_ok=True)
        log_file = os.path.join(log_dir, config.AUDIT_LOG_FILE)
        timestamp = datetime.datetime.now().isoformat()
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(f"{timestamp} | {action} | {details}\n")

    # ── Close ─────────────────────────────────────────────────────────────────

    def closeEvent(self, event):
        self.clipboard_timer.stop()
        self.countdown_timer.stop()
        clipboard = QApplication.clipboard()
        if clipboard.text():
            clipboard.clear()
        self.storage.lock()
        event.accept()
