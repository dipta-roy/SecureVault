"""
Login dialog for vault authentication — premium dark mode.
No emoji in labels/buttons (Windows renders them with black box backgrounds).
"""

import os
from PyQt5.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QMessageBox, QApplication, QFrame
)
from PyQt5.QtCore import Qt, pyqtSignal
from PyQt5.QtGui import QPixmap, QFont

from app.storage import StorageManager
from app.biometric import BiometricManager
from app.strength import PasswordStrengthEvaluator
from app.ui.widgets.strength_bar import StrengthBarWidget
from app.ui.theme import COLORS
from app import config


class LoginDialog(QDialog):
    """Premium dark login dialog."""

    return_to_start_screen = pyqtSignal()

    def __init__(self, storage: StorageManager, parent=None):
        super().__init__(parent)
        self.storage = storage
        self.biometric = BiometricManager()
        self.attempts = 0
        self.max_attempts = config.MAX_LOGIN_ATTEMPTS
        self.returned_to_start = False
        self._pw_visible = False
        self.init_ui()

    # ── UI ────────────────────────────────────────────────────────────────────

    def init_ui(self):
        self.setWindowTitle(f"{config.APP_TITLE_PREFIX}  —  Login")
        self.setModal(True)
        self.setFixedWidth(460)
        self.setStyleSheet(f"QDialog {{ background-color: {COLORS['bg_base']}; }}")

        outer = QVBoxLayout(self)
        outer.setContentsMargins(28, 28, 28, 20)
        outer.setSpacing(14)

        # ── Logo + title ──────────────────────────────────────────────────────
        header = QHBoxLayout()
        header.setAlignment(Qt.AlignCenter)
        header.setSpacing(14)

        logo_lbl = QLabel()
        pix = QPixmap("logo/SecureVault_logo.ico")
        if not pix.isNull():
            logo_lbl.setPixmap(pix.scaledToHeight(44, Qt.SmoothTransformation))
        else:
            logo_lbl.setText("SV")
            logo_lbl.setFixedSize(44, 44)
            logo_lbl.setAlignment(Qt.AlignCenter)
            logo_lbl.setStyleSheet(f"""
                background-color: {COLORS['accent']};
                color: white; border-radius: 8px;
                font-size: 16px; font-weight: bold;
            """)
        header.addWidget(logo_lbl)

        name_col = QVBoxLayout()
        name_col.setSpacing(2)
        title_lbl = QLabel(config.APP_NAME)
        title_lbl.setFont(QFont("Segoe UI", 16, QFont.Bold))
        title_lbl.setStyleSheet(f"color: {COLORS['text_primary']};")
        name_col.addWidget(title_lbl)

        vault_lbl = QLabel(os.path.basename(self.storage.filepath))
        vault_lbl.setStyleSheet(f"color: {COLORS['text_muted']}; font-size: 11px;")
        name_col.addWidget(vault_lbl)
        header.addLayout(name_col)
        outer.addLayout(header)

        # ── Divider ───────────────────────────────────────────────────────────
        div = QFrame()
        div.setFrameShape(QFrame.HLine)
        div.setStyleSheet(f"border: none; border-top: 1px solid {COLORS['border']};")
        outer.addWidget(div)

        # ── Mode label ────────────────────────────────────────────────────────
        self.is_new_vault = (
            not os.path.exists(self.storage.filepath)
            or os.path.getsize(self.storage.filepath) == 0
        )

        mode_lbl = QLabel(
            "Create a master password for this vault:"
            if self.is_new_vault else
            "Enter your master password:"
        )
        mode_lbl.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 12px;")
        outer.addWidget(mode_lbl)

        # ── Password field ────────────────────────────────────────────────────
        pw_row = QHBoxLayout()
        pw_row.setSpacing(8)

        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setPlaceholderText("Master password")
        self.password_input.setFixedHeight(42)
        self.password_input.returnPressed.connect(self.login)
        pw_row.addWidget(self.password_input, 1)

        # Eye toggle — plain text, no emoji
        self._eye_btn = QPushButton("Show")
        self._eye_btn.setFixedSize(72, 42)
        self._eye_btn.setCheckable(True)
        self._eye_btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['bg_elevated']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                border-radius: 8px;
                font-size: 12px;
                font-weight: 600;
                padding: 0 10px;
            }}
            QPushButton:checked {{
                background-color: {COLORS['accent']};
                color: white;
                border-color: {COLORS['accent']};
            }}
            QPushButton:hover {{
                background-color: {COLORS['bg_hover']};
            }}
        """)
        self._eye_btn.toggled.connect(self._toggle_pw_visibility)
        pw_row.addWidget(self._eye_btn)
        outer.addLayout(pw_row)

        # ── New vault extras ──────────────────────────────────────────────────
        if self.is_new_vault:
            self.strength_bar = StrengthBarWidget()
            self.password_input.textChanged.connect(self.strength_bar.update_strength)
            outer.addWidget(self.strength_bar)

            confirm_lbl = QLabel("Confirm password:")
            confirm_lbl.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 12px;")
            outer.addWidget(confirm_lbl)

            self.confirm_input = QLineEdit()
            self.confirm_input.setEchoMode(QLineEdit.Password)
            self.confirm_input.setPlaceholderText("Repeat master password")
            self.confirm_input.setFixedHeight(42)
            self.confirm_input.textChanged.connect(self.check_password_strength)
            outer.addWidget(self.confirm_input)

            self.strength_label = QLabel("")
            self.strength_label.setStyleSheet("font-size: 11px;")
            outer.addWidget(self.strength_label)

        # ── Status ────────────────────────────────────────────────────────────
        self.status_label = QLabel("")
        self.status_label.setStyleSheet(
            f"color: {COLORS['danger']}; font-size: 12px; padding: 2px 0;"
        )
        self.status_label.setAlignment(Qt.AlignCenter)
        outer.addWidget(self.status_label)

        # ── Buttons ───────────────────────────────────────────────────────────
        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)

        self.back_button = QPushButton("Back")
        self.back_button.setFixedHeight(42)
        self.back_button.setStyleSheet(f"""
            QPushButton {{
                background-color: transparent;
                color: {COLORS['text_secondary']};
                border: 1px solid {COLORS['border']};
                border-radius: 8px;
                font-size: 13px;
            }}
            QPushButton:hover {{
                background-color: {COLORS['bg_elevated']};
                color: {COLORS['text_primary']};
            }}
        """)
        self.back_button.clicked.connect(self.go_to_start_screen)
        btn_row.addWidget(self.back_button)

        btn_text = "Set Master Password" if self.is_new_vault else "Unlock Vault"
        self.login_button = QPushButton(btn_text)
        self.login_button.setFixedHeight(42)
        self.login_button.setEnabled(not self.is_new_vault)
        self.login_button.setStyleSheet(f"""
            QPushButton {{
                background-color: {COLORS['accent']};
                color: white;
                border: none;
                border-radius: 8px;
                font-size: 13px;
                font-weight: 700;
            }}
            QPushButton:hover {{
                background-color: {COLORS['accent_hover']};
            }}
            QPushButton:pressed {{
                background-color: #5B21B6;
            }}
            QPushButton:disabled {{
                background-color: {COLORS['bg_elevated']};
                color: {COLORS['text_muted']};
            }}
        """)
        self.login_button.clicked.connect(self.login)
        btn_row.addWidget(self.login_button, 1)
        outer.addLayout(btn_row)

        # ── Biometric (PIN) ───────────────────────────────────────────────────
        if (not self.is_new_vault
                and self.biometric.is_available()
                and self.storage.has_biometric_data()):
            bio_btn = QPushButton("Unlock with PIN")
            bio_btn.setFixedHeight(38)
            bio_btn.setStyleSheet(f"""
                QPushButton {{
                    background-color: transparent;
                    color: {COLORS['accent_light']};
                    border: 1px solid {COLORS['accent']};
                    border-radius: 8px;
                    font-size: 13px;
                    font-weight: 600;
                }}
                QPushButton:hover {{
                    background-color: {COLORS['accent']};
                    color: white;
                }}
            """)
            bio_btn.clicked.connect(self.biometric_login)
            outer.addWidget(bio_btn)

        self.password_input.setFocus()
        self.adjustSize()
        screen = QApplication.primaryScreen().availableGeometry()
        self.move(
            (screen.width() - self.width()) // 2,
            (screen.height() - self.height()) // 2,
        )

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _toggle_pw_visibility(self, show: bool):
        self._eye_btn.setText("Hide" if show else "Show")
        self.password_input.setEchoMode(
            QLineEdit.Normal if show else QLineEdit.Password
        )

    def go_to_start_screen(self):
        self.returned_to_start = True
        self.reject()

    def check_password_strength(self):
        password = self.password_input.text()
        confirm  = self.confirm_input.text()
        if self.is_new_vault:
            if password != confirm:
                self.strength_label.setStyleSheet(
                    f"color: {COLORS['danger']}; font-size: 11px;"
                )
                self.strength_label.setText("Passwords do not match")
                self.login_button.setEnabled(False)
                return
            res = PasswordStrengthEvaluator.evaluate(password)
            if res["score"] >= 50 and len(password) >= config.PASSWORD_MIN_LENGTH:
                self.strength_label.setStyleSheet(
                    f"color: {COLORS['success']}; font-size: 11px;"
                )
                self.strength_label.setText(
                    f"Strong  ({res['rating']}  •  {res['score']}/100)"
                )
                self.login_button.setEnabled(True)
            else:
                self.strength_label.setStyleSheet(
                    f"color: {COLORS['warning']}; font-size: 11px;"
                )
                msg = res["suggestions"][0] if res["suggestions"] else "Password is too weak"
                self.strength_label.setText(f"{res['rating']}  —  {msg}")
                self.login_button.setEnabled(False)

    def login(self):
        password = self.password_input.text()
        if self.is_new_vault:
            confirm = self.confirm_input.text()
            if password != confirm:
                QMessageBox.warning(self, "Error", "Passwords do not match.")
                return
            res = PasswordStrengthEvaluator.evaluate(password)
            if len(password) < config.PASSWORD_MIN_LENGTH or res["score"] < 50:
                QMessageBox.warning(
                    self, "Weak Password",
                    "Please choose a stronger password (at least 12 characters)."
                )
                return
            try:
                self.storage.create_new_vault(password)
                if self.biometric.is_available():
                    reply = QMessageBox.question(
                        self, "PIN Setup",
                        "Enable PIN unlock for quick access?",
                        QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes
                    )
                    if reply == QMessageBox.Yes:
                        if self.biometric.authenticate(config.BIOMETRIC_AUTH_MESSAGE_ENABLE):
                            self.storage.enable_biometric(password)
                            QMessageBox.information(
                                self, "Vault Created", "Vault created with PIN unlock enabled!"
                            )
                        else:
                            QMessageBox.warning(self, "PIN Setup Failed", "PIN authentication failed.")
                    else:
                        QMessageBox.information(self, "Success", "Vault created successfully!")
                else:
                    QMessageBox.information(self, "Success", "Vault created successfully!")
                self.accept()
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to create vault:\n{e}")
        else:
            try:
                if self.storage.unlock(password):
                    self.accept()
                else:
                    self.attempts += 1
                    remaining = self.max_attempts - self.attempts
                    if remaining > 0:
                        self.status_label.setText(
                            f"Invalid password. {remaining} attempt(s) remaining."
                        )
                        self.password_input.clear()
                        self.password_input.setFocus()
                    else:
                        QMessageBox.critical(self, "Locked Out", "Maximum login attempts reached.")
                        self.returned_to_start = True
                        self.return_to_start_screen.emit()
                        self.reject()
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to unlock vault:\n{e}")

    def biometric_login(self):
        if self.biometric.authenticate(config.BIOMETRIC_AUTH_MESSAGE_UNLOCK):
            try:
                if self.storage.unlock_with_biometric():
                    self.accept()
                else:
                    self.attempts += 1
                    remaining = self.max_attempts - self.attempts
                    if remaining > 0:
                        self.status_label.setText(
                            f"PIN unlock failed. {remaining} attempt(s) remaining."
                        )
                    else:
                        QMessageBox.critical(self, "Locked Out", "Maximum login attempts reached.")
                        self.returned_to_start = True
                        self.return_to_start_screen.emit()
                        self.reject()
            except Exception as e:
                QMessageBox.critical(self, "Error", f"PIN unlock error:\n{e}")
        else:
            self.attempts += 1
            remaining = self.max_attempts - self.attempts
            if remaining > 0:
                self.status_label.setText(
                    f"Authentication cancelled. {remaining} attempt(s) remaining."
                )
            else:
                self.returned_to_start = True
                self.return_to_start_screen.emit()
                self.reject()

    def _clear_inputs(self):
        """Clear sensitive password text from input widgets."""
        if hasattr(self, 'password_input'):
            self.password_input.clear()
        if hasattr(self, 'confirm_input'):
            self.confirm_input.clear()

    def accept(self):
        self._clear_inputs()
        super().accept()

    def reject(self):
        self._clear_inputs()
        super().reject()
