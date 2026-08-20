"""
Settings dialog for SecureVault.
"""

import os
import datetime
from PyQt5.QtWidgets import (
    QDialog, QVBoxLayout, QFormLayout, QLabel, QLineEdit, QPushButton,
    QGroupBox, QCheckBox, QSpinBox, QTabWidget, QWidget, QDialogButtonBox,
    QMessageBox, QFileDialog, QInputDialog
)

from app.storage import StorageManager
from app.biometric import BiometricManager
from app.strength import PasswordStrengthEvaluator
from app import config
from app.ui.dialogs.startup_dialog import StartupDialog


class ChangeMasterPasswordDialog(QDialog):
    """Dialog for changing master password."""
    
    def __init__(self, storage: StorageManager, parent=None):
        super().__init__(parent)
        self.storage = storage
        self.init_ui()
    
    def init_ui(self):
        """Initialize the user interface."""
        self.setWindowTitle("Change Master Password")
        self.setModal(True)
        self.setFixedWidth(400)
        
        layout = QFormLayout()
        
        # Current password
        self.current_input = QLineEdit()
        self.current_input.setEchoMode(QLineEdit.Password)
        layout.addRow("Current Password:", self.current_input)
        
        # New password
        self.new_input = QLineEdit()
        self.new_input.setEchoMode(QLineEdit.Password)
        self.new_input.textChanged.connect(self.check_password_strength)
        layout.addRow("New Password:", self.new_input)
        
        # Confirm new password
        self.confirm_input = QLineEdit()
        self.confirm_input.setEchoMode(QLineEdit.Password)
        layout.addRow("Confirm Password:", self.confirm_input)
        
        # Strength indicator
        self.strength_label = QLabel("")
        layout.addRow("", self.strength_label)
        
        # Buttons
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.change_password)
        buttons.rejected.connect(self.reject)
        buttons.button(QDialogButtonBox.Ok).setEnabled(False)
        self.ok_button = buttons.button(QDialogButtonBox.Ok)
        layout.addRow(buttons)
        
        self.setLayout(layout)
    
    def check_password_strength(self):
        """Check and display password strength."""
        password = self.new_input.text()
        res = PasswordStrengthEvaluator.evaluate(password)
        
        if res["score"] >= 50 and len(password) >= config.PASSWORD_MIN_LENGTH:
            self.strength_label.setStyleSheet("color: green")
            self.ok_button.setEnabled(True)
            self.strength_label.setText(f"Strength: {res['rating']} ({res['score']}/100)")
        else:
            self.strength_label.setStyleSheet("color: red")
            self.ok_button.setEnabled(False)
            msg = res["suggestions"][0] if res["suggestions"] else "Password is too weak"
            self.strength_label.setText(f"Strength: {res['rating']} - {msg}")
    
    def change_password(self):
        """Change the master password."""
        current = self.current_input.text()
        new = self.new_input.text()
        confirm = self.confirm_input.text()
        
        if new != confirm:
            QMessageBox.warning(self, "Error", "New passwords do not match")
            return
        
        res = PasswordStrengthEvaluator.evaluate(new)
        if len(new) < config.PASSWORD_MIN_LENGTH or res["score"] < 40:
            QMessageBox.warning(self, "Weak Password", "Please choose a stronger master password.")
            return
        
        if self.storage.change_master_password(current, new):
            if self.storage.has_biometric_data():
                reply = QMessageBox.question(
                    self, "Update PIN",
                    "Would you like to update PIN authentication with the new password?",
                    QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes
                )
                if reply == QMessageBox.Yes:
                    biometric = BiometricManager()
                    if biometric.authenticate(config.BIOMETRIC_AUTH_MESSAGE_UPDATE):
                        self.storage.enable_biometric(new)

            QMessageBox.information(
                self, "Success", 
                "Master password changed successfully!"
            )
            self.accept()
        else:
            QMessageBox.critical(
                self, "Error",
                "Failed to change password. Please check your current password."
            )


class SettingsDialog(QDialog):
    """Settings dialog."""
    
    def __init__(self, storage: StorageManager, current_timeout: int, parent=None):
        super().__init__(parent)
        self.storage = storage
        self.biometric = BiometricManager()
        self.current_timeout = current_timeout
        self.init_ui()
    
    def init_ui(self):
        """Initialize the user interface."""
        self.setWindowTitle("Settings")
        self.setModal(True)
        self.setMinimumWidth(400)
        
        layout = QVBoxLayout()
        tabs = QTabWidget()
        
        # Security tab
        security_tab = QWidget()
        security_layout = QFormLayout()
        
        change_password_btn = QPushButton("Change Master Password")
        change_password_btn.clicked.connect(self.change_master_password)
        security_layout.addRow("Master Password:", change_password_btn)
        
        if self.biometric.is_available():
            biometric_group = QGroupBox("PIN Authentication")
            biometric_layout = QVBoxLayout()

            self.biometric_enabled = QCheckBox("Enable PIN unlock")
            self.biometric_enabled.setChecked(self.storage.has_biometric_data())
            self.biometric_enabled.toggled.connect(self.toggle_biometric)
            biometric_layout.addWidget(self.biometric_enabled)

            self.change_pin_button = QPushButton("Change PIN")
            self.change_pin_button.clicked.connect(self.change_biometric_pin)
            self.change_pin_button.setEnabled(self.storage.has_biometric_data())
            biometric_layout.addWidget(self.change_pin_button)

            biometric_info = QLabel(f"Device: {self.biometric.get_device_info()}")
            biometric_info.setWordWrap(True)
            biometric_layout.addWidget(biometric_info)

            biometric_group.setLayout(biometric_layout)
            security_layout.addRow(biometric_group)        
        
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setMinimum(0)
        self.timeout_spin.setMaximum(config.AUTO_LOCK_TIMEOUT_MAX_MINUTES)
        self.timeout_spin.setValue(self.current_timeout // 60000)
        self.timeout_spin.setSuffix(" minutes")
        self.timeout_spin.setSpecialValueText("Disabled")
        security_layout.addRow("Auto-lock timeout:", self.timeout_spin)
        
        self.clipboard_spin = QSpinBox()
        self.clipboard_spin.setMinimum(config.CLIPBOARD_CLEAR_TIMEOUT_MIN_SECONDS)
        self.clipboard_spin.setMaximum(config.CLIPBOARD_CLEAR_TIMEOUT_MAX_SECONDS)
        self.clipboard_spin.setValue(config.CLIPBOARD_CLEAR_TIMEOUT_DEFAULT_SECONDS)
        self.clipboard_spin.setSuffix(" seconds")
        security_layout.addRow("Clear clipboard after:", self.clipboard_spin)
        
        security_tab.setLayout(security_layout)
        tabs.addTab(security_tab, "Security")
        
        # Vault tab
        vault_tab = QWidget()
        vault_layout = QFormLayout()
        
        vault_location = QLabel(self.storage.filepath)
        vault_location.setWordWrap(True)
        vault_layout.addRow("Current location:", vault_location)
        
        change_location_btn = QPushButton("Change Vault Location")
        change_location_btn.clicked.connect(self.change_vault_location)
        vault_layout.addRow("", change_location_btn)
        
        vault_tab.setLayout(vault_layout)
        tabs.addTab(vault_tab, "Vault")
        
        # Backup tab
        backup_tab = QWidget()
        backup_layout = QVBoxLayout()
        
        backup_info = QLabel(
            "Regular backups are recommended to prevent data loss.\n"
            "The backup file is encrypted with your master password."
        )
        backup_info.setWordWrap(True)
        backup_layout.addWidget(backup_info)
        
        backup_btn = QPushButton("Create Backup")
        backup_btn.clicked.connect(self.create_backup)
        backup_layout.addWidget(backup_btn)
        
        restore_btn = QPushButton("Restore from Backup")
        restore_btn.clicked.connect(self.restore_backup)
        backup_layout.addWidget(restore_btn)
        
        backup_layout.addStretch()
        backup_tab.setLayout(backup_layout)
        tabs.addTab(backup_tab, "Backup")
        
        # About tab
        about_tab = QWidget()
        about_layout = QVBoxLayout()
        
        about_text = QLabel(
            f"<h3>{config.APP_NAME}</h3>"
            f"<p>Version {config.APP_VERSION}</p>"
            f"<p><b>Legal Notice:</b><br>{config.APP_DISCLAIMER}</p>"
        )
        about_text.setWordWrap(True)
        about_layout.addWidget(about_text)
        about_layout.addStretch()
        
        about_tab.setLayout(about_layout)
        tabs.addTab(about_tab, "About")
        
        layout.addWidget(tabs)
        
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        
        self.setLayout(layout)
    
    def toggle_biometric(self, enabled: bool):
        if enabled:
            password, ok = QInputDialog.getText(
                self, "Enable PIN",
                "Enter your master password to enable PIN unlock:",
                QLineEdit.Password, ""
            )
            if ok and password:
                if self.biometric.authenticate(config.BIOMETRIC_AUTH_MESSAGE_ENABLE):
                    if self.storage.enable_biometric(password):
                        QMessageBox.information(self, "Success", "PIN unlock enabled successfully!")
                    else:
                        QMessageBox.warning(self, "Error", "Failed to enable PIN unlock.")
                        self.biometric_enabled.setChecked(False)
                else:
                    QMessageBox.warning(self, "Error", "PIN authentication failed.")
                    self.biometric_enabled.setChecked(False)
            else:
                self.biometric_enabled.setChecked(False)
        else:
            if self.storage.disable_biometric():
                QMessageBox.information(self, "Success", "PIN unlock disabled.")
            else:
                QMessageBox.warning(self, "Error", "Failed to disable PIN unlock.")
                self.biometric_enabled.setChecked(True)
    
    def change_master_password(self):
        dialog = ChangeMasterPasswordDialog(self.storage, self)
        dialog.exec_()

    def change_biometric_pin(self):
        if self.biometric.change_pin():
            QMessageBox.information(self, "Success", "PIN changed successfully!")
        else:
            QMessageBox.warning(self, "Cancelled", "PIN change cancelled or failed.")

    def change_vault_location(self):
        new_location, _ = QFileDialog.getSaveFileName(
            self, "Select New Vault Location", 
            os.path.basename(self.storage.filepath),
            "Encrypted Files (*.enc)"
        )
        
        if new_location:
            try:
                import shutil
                old_biometric_key_id = None
                old_biometric_secret = None

                if self.storage.has_biometric_data():
                    old_biometric_key_id = self.storage._biometric_key_id
                    old_biometric_secret = self.biometric.retrieve_secret(old_biometric_key_id)

                shutil.move(self.storage.filepath, new_location)
                
                self.storage.filepath = new_location
                self.storage.update_vault_id()

                if old_biometric_secret and old_biometric_key_id:
                    self.biometric.store_secret(self.storage._biometric_key_id, old_biometric_secret)
                    self.biometric.delete_secret(old_biometric_key_id)

                dialog = StartupDialog("", self)
                dialog.save_to_recent(new_location)
                
                QMessageBox.information(self, "Success", f"Vault moved to:\n{new_location}")
                
                if self.parent():
                    self.parent().setWindowTitle(f"SecureVault Password Manager - {os.path.basename(new_location)}")
                
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to move vault: {str(e)}")
    
    def create_backup(self):
        filename, _ = QFileDialog.getSaveFileName(
            self, "Create Backup", 
            f"securevault_backup_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.enc",
            "Encrypted Files (*.enc)"
        )
        
        if filename:
            try:
                import shutil
                shutil.copy2(self.storage.filepath, filename)
                QMessageBox.information(self, "Backup Created", f"Backup saved to: {filename}")
            except Exception as e:
                QMessageBox.critical(self, "Backup Error", f"Failed to create backup: {str(e)}")
    
    def restore_backup(self):
        reply = QMessageBox.warning(
            self, "Restore Warning",
            "Restoring from backup will REPLACE all current data.\nAre you sure?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No
        )
        
        if reply != QMessageBox.Yes:
            return
        
        filename, _ = QFileDialog.getOpenFileName(
            self, "Select Backup File", "", "Encrypted Files (*.enc)"
        )
        
        if filename:
            QMessageBox.information(
                self, "Restart Required",
                "Please restart the application and use your backup's master password to unlock."
            )
    
    def get_auto_lock_timeout(self) -> int:
        return self.timeout_spin.value() * 60000
