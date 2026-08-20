"""
Password entry creation and editing dialog.
"""

import uuid
from typing import Optional
from PyQt5.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QFormLayout, QLineEdit,
    QPushButton, QTextEdit, QComboBox, QDialogButtonBox, QMessageBox,
    QTabWidget, QWidget, QListWidget, QListWidgetItem
)

from app.storage import PasswordEntry
from app.ui.dialogs.generator_dialog import PasswordGeneratorDialog
from app.ui.widgets.strength_bar import StrengthBarWidget


class PasswordEntryDialog(QDialog):
    """Dialog for adding/editing password entries with category and history support."""
    
    CATEGORIES = ["General", "Work", "Personal", "Finance", "Social", "Entertainment", "Other"]
    
    def __init__(self, entry: Optional[PasswordEntry] = None, categories: Optional[list] = None, parent=None):
        super().__init__(parent)
        self.entry = entry
        self.categories_list = list(categories) if categories else list(self.CATEGORIES)
        self.init_ui()
    
    def init_ui(self):
        """Initialize the user interface."""
        self.setWindowTitle("Edit Entry" if self.entry else "Add Entry")
        self.setModal(True)
        self.setMinimumWidth(550)
        
        main_layout = QVBoxLayout()
        
        self.tabs = QTabWidget()
        
        # Details Tab
        details_widget = QWidget()
        layout = QFormLayout()
        
        # Site/App name
        self.site_input = QLineEdit()
        if self.entry:
            self.site_input.setText(self.entry.site)
        layout.addRow("Site/App Name:", self.site_input)
        
        # Username
        self.username_input = QLineEdit()
        if self.entry:
            self.username_input.setText(self.entry.username)
        layout.addRow("Username:", self.username_input)
        
        # Password
        password_layout = QHBoxLayout()
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        if self.entry:
            self.password_input.setText(self.entry.password)
        password_layout.addWidget(self.password_input)
        
        self.show_password_button = QPushButton("Show")
        self.show_password_button.setCheckable(True)
        self.show_password_button.toggled.connect(self.toggle_password_visibility)
        password_layout.addWidget(self.show_password_button)
        
        self.generate_button = QPushButton("Generate")
        self.generate_button.clicked.connect(self.generate_password)
        password_layout.addWidget(self.generate_button)
        
        layout.addRow("Password:", password_layout)
        
        self.strength_bar = StrengthBarWidget()
        self.password_input.textChanged.connect(self.strength_bar.update_strength)
        if self.entry:
            self.strength_bar.update_strength(self.entry.password)
        layout.addRow("", self.strength_bar)
        
        # Category
        self.category_combo = QComboBox()
        self.category_combo.setEditable(True)
        self.category_combo.addItems(getattr(self, 'categories_list', self.CATEGORIES))
        if self.entry and hasattr(self.entry, 'category') and self.entry.category:
            if self.category_combo.findText(self.entry.category) == -1:
                self.category_combo.addItem(self.entry.category)
            self.category_combo.setCurrentText(self.entry.category)
        layout.addRow("Category:", self.category_combo)
        
        # URL
        self.url_input = QLineEdit()
        if self.entry:
            self.url_input.setText(self.entry.url)
        layout.addRow("URL:", self.url_input)
        
        # Notes
        self.notes_input = QTextEdit()
        self.notes_input.setMaximumHeight(100)
        if self.entry:
            self.notes_input.setPlainText(self.entry.notes)
        layout.addRow("Notes:", self.notes_input)
        
        details_widget.setLayout(layout)
        self.tabs.addTab(details_widget, "Details")
        
        # Password History Tab (if editing existing entry with history)
        if self.entry and getattr(self.entry, 'password_history', None):
            history_widget = QWidget()
            h_layout = QVBoxLayout()
            h_list = QListWidget()
            for hist in reversed(self.entry.password_history):
                pwd = hist.get('password', '••••••••')
                dt = hist.get('date', 'Unknown date')
                item = QListWidgetItem(f"[{dt}]  {pwd}")
                h_list.addItem(item)
            h_layout.addWidget(h_list)
            history_widget.setLayout(h_layout)
            self.tabs.addTab(history_widget, f"Password History ({len(self.entry.password_history)})")
        
        main_layout.addWidget(self.tabs)
        
        # Dialog Buttons
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.validate_and_accept)
        buttons.rejected.connect(self.reject)
        main_layout.addWidget(buttons)
        
        self.setLayout(main_layout)
    
    def toggle_password_visibility(self, checked: bool):
        """Toggle password visibility."""
        if checked:
            self.password_input.setEchoMode(QLineEdit.Normal)
            self.show_password_button.setText("Hide")
        else:
            self.password_input.setEchoMode(QLineEdit.Password)
            self.show_password_button.setText("Show")
    
    def generate_password(self):
        """Open password generator dialog."""
        dialog = PasswordGeneratorDialog(self)
        if dialog.exec_():
            self.password_input.setText(dialog.get_password())
    
    def validate_and_accept(self):
        """Validate input and accept dialog."""
        if not self.site_input.text().strip():
            QMessageBox.warning(self, "Validation Error", "Site/App name is required")
            return
        
        if not self.username_input.text().strip():
            QMessageBox.warning(self, "Validation Error", "Username is required")
            return
        
        if not self.password_input.text():
            QMessageBox.warning(self, "Validation Error", "Password is required")
            return
        
        self.accept()
    
    def get_entry(self) -> PasswordEntry:
        """Get the password entry from the dialog."""
        history = getattr(self.entry, 'password_history', []) if self.entry else []
        custom = getattr(self.entry, 'custom_fields', {}) if self.entry else {}
        return PasswordEntry(
            id=self.entry.id if self.entry else str(uuid.uuid4()),
            site=self.site_input.text().strip(),
            username=self.username_input.text().strip(),
            password=self.password_input.text(),
            category=self.category_combo.currentText(),
            url=self.url_input.text().strip(),
            notes=self.notes_input.toPlainText().strip(),
            password_history=history,
            custom_fields=custom
        )
