"""
Password generator dialog for SecureVault.
"""

import string
import secrets
from PyQt5.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel,
    QLineEdit, QPushButton, QGroupBox, QCheckBox, QSpinBox,
    QDialogButtonBox, QApplication
)
from PyQt5.QtCore import QTimer
from PyQt5.QtGui import QFont

from app import config


class PasswordGeneratorDialog(QDialog):
    """Dialog for generating secure passwords."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.generated_password = ""
        self.init_ui()
    
    def init_ui(self):
        """Initialize the user interface."""
        self.setWindowTitle("Password Generator")
        self.setModal(True)
        
        layout = QVBoxLayout()
        
        # Options
        options_group = QGroupBox("Options")
        options_layout = QGridLayout()
        
        options_layout.addWidget(QLabel("Length:"), 0, 0)
        self.length_spin = QSpinBox()
        self.length_spin.setMinimum(config.PASSWORD_GENERATOR_MIN_LENGTH)
        self.length_spin.setMaximum(config.PASSWORD_GENERATOR_MAX_LENGTH)
        self.length_spin.setValue(config.PASSWORD_GENERATOR_DEFAULT_LENGTH)
        self.length_spin.valueChanged.connect(self.generate_password)
        options_layout.addWidget(self.length_spin, 0, 1)
        
        self.uppercase_check = QCheckBox("Uppercase (A-Z)")
        self.uppercase_check.setChecked(True)
        self.uppercase_check.toggled.connect(self.generate_password)
        options_layout.addWidget(self.uppercase_check, 1, 0)
        
        self.lowercase_check = QCheckBox("Lowercase (a-z)")
        self.lowercase_check.setChecked(True)
        self.lowercase_check.toggled.connect(self.generate_password)
        options_layout.addWidget(self.lowercase_check, 1, 1)
        
        self.digits_check = QCheckBox("Digits (0-9)")
        self.digits_check.setChecked(True)
        self.digits_check.toggled.connect(self.generate_password)
        options_layout.addWidget(self.digits_check, 2, 0)
        
        self.symbols_check = QCheckBox("Symbols (!@#$...)")
        self.symbols_check.setChecked(True)
        self.symbols_check.toggled.connect(self.generate_password)
        options_layout.addWidget(self.symbols_check, 2, 1)
        
        self.exclude_ambiguous_check = QCheckBox("Exclude ambiguous (0O1lI)")
        self.exclude_ambiguous_check.toggled.connect(self.generate_password)
        options_layout.addWidget(self.exclude_ambiguous_check, 3, 0, 1, 2)
        
        options_group.setLayout(options_layout)
        layout.addWidget(options_group)
        
        # Generated password display
        password_group = QGroupBox("Generated Password")
        password_layout = QVBoxLayout()
        
        self.password_display = QLineEdit()
        self.password_display.setReadOnly(True)
        self.password_display.setFont(QFont("Consolas", 12))
        password_layout.addWidget(self.password_display)
        
        button_layout = QHBoxLayout()
        self.regenerate_button = QPushButton("Regenerate")
        self.regenerate_button.clicked.connect(self.generate_password)
        button_layout.addWidget(self.regenerate_button)
        
        self.copy_button = QPushButton("Copy to Clipboard")
        self.copy_button.clicked.connect(self.copy_password)
        button_layout.addWidget(self.copy_button)
        
        password_layout.addLayout(button_layout)
        password_group.setLayout(password_layout)
        layout.addWidget(password_group)
        
        # Dialog buttons
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        
        self.setLayout(layout)
        self.generate_password()
    
    def generate_password(self):
        """Generate a new password based on selected options."""
        length = self.length_spin.value()
        
        chars = ""
        if self.uppercase_check.isChecked():
            chars += string.ascii_uppercase
        if self.lowercase_check.isChecked():
            chars += string.ascii_lowercase
        if self.digits_check.isChecked():
            chars += string.digits
        if self.symbols_check.isChecked():
            chars += string.punctuation
        
        if not chars:
            self.password_display.setText("Select at least one character type")
            return
        
        if self.exclude_ambiguous_check.isChecked():
            ambiguous = config.PASSWORD_GENERATOR_AMBIGUOUS_CHARS
            chars = ''.join(c for c in chars if c not in ambiguous)
        
        self.generated_password = ''.join(secrets.choice(chars) for _ in range(length))
        self.password_display.setText(self.generated_password)
    
    def copy_password(self):
        """Copy generated password to clipboard."""
        clipboard = QApplication.clipboard()
        clipboard.setText(self.generated_password)
        self.copy_button.setText("Copied!")
        QTimer.singleShot(1000, lambda: self.copy_button.setText("Copy to Clipboard"))
    
    def get_password(self) -> str:
        """Get the generated password."""
        return self.generated_password
