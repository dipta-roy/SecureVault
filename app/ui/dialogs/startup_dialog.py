"""
Startup dialog for selecting or creating a vault — premium dark mode.
No emoji used (Windows renders them as ugly black capsules in QLabel/QPushButton).
"""

import os
from PyQt5.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QPushButton, QComboBox, QFileDialog, QMessageBox,
    QSizePolicy, QApplication
)
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QPixmap, QFont, QCursor

from app import config
from app import vault_manager
from app.ui.theme import COLORS


class _CardButton(QFrame):
    """
    A full-row clickable card with a colored left-strip, title, and subtitle.
    Avoids emoji completely — uses plain Unicode box-drawing and arrows.
    """

    def __init__(self, symbol: str, title: str, subtitle: str,
                 accent: str, callback, parent=None):
        super().__init__(parent)
        self._callback = callback
        self.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.setObjectName("cardBtn")
        self._accent = accent
        self._set_style(False)

        row = QHBoxLayout(self)
        row.setContentsMargins(20, 16, 20, 16)
        row.setSpacing(16)

        # Symbol column (no emoji — just a bold letter/symbol in a circle-ish label)
        sym_lbl = QLabel(symbol)
        sym_lbl.setFixedSize(40, 40)
        sym_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sym_lbl.setStyleSheet(f"""
            QLabel {{
                background-color: {accent}22;
                color: {accent};
                border: 1px solid {accent}66;
                border-radius: 8px;
                font-size: 18px;
                font-weight: bold;
                font-family: "Segoe UI Symbol", "Arial";
            }}
        """)
        row.addWidget(sym_lbl)

        # Text column
        text_col = QVBoxLayout()
        text_col.setSpacing(3)

        title_lbl = QLabel(title)
        title_lbl.setStyleSheet(f"""
            color: {COLORS['text_primary']};
            font-size: 14px;
            font-weight: 700;
            font-family: "Segoe UI", Arial;
            background: transparent;
        """)
        text_col.addWidget(title_lbl)

        sub_lbl = QLabel(subtitle)
        sub_lbl.setStyleSheet(f"""
            color: {COLORS['text_secondary']};
            font-size: 12px;
            font-family: "Segoe UI", Arial;
            background: transparent;
        """)
        text_col.addWidget(sub_lbl)
        row.addLayout(text_col, 1)

        # Arrow
        arrow_lbl = QLabel(">")
        arrow_lbl.setStyleSheet(f"""
            color: {accent};
            font-size: 18px;
            font-weight: bold;
            background: transparent;
        """)
        row.addWidget(arrow_lbl)

    def _set_style(self, hovered: bool):
        bg = COLORS['bg_hover'] if hovered else COLORS['bg_elevated']
        self.setStyleSheet(f"""
            QFrame#cardBtn {{
                background-color: {bg};
                border: 1px solid {self._accent if hovered else COLORS['border']};
                border-left: 3px solid {self._accent};
                border-radius: 10px;
            }}
        """)

    def enterEvent(self, event):
        self._set_style(True)
        super().enterEvent(event)

    def leaveEvent(self, event):
        self._set_style(False)
        super().leaveEvent(event)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton and callable(self._callback):
            self._callback()
        super().mousePressEvent(event)


class StartupDialog(QDialog):
    """Dark startup dialog for selecting or creating a vault."""

    def __init__(self, default_path: str, parent=None):
        super().__init__(parent)
        self.default_path = default_path
        self.selected_path = None
        self.init_ui()

    def init_ui(self):
        self.setWindowTitle(f"{config.APP_TITLE_PREFIX}  -  Welcome")
        self.setModal(True)
        self.setFixedWidth(520)
        self.setStyleSheet(f"QDialog {{ background-color: {COLORS['bg_base']}; }}")

        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 24, 24, 16)
        outer.setSpacing(0)

        # ── Header: logo + name ───────────────────────────────────────────────
        header = QHBoxLayout()
        header.setAlignment(Qt.AlignCenter)
        header.setSpacing(14)

        logo_lbl = QLabel()
        pix = QPixmap("logo/SecureVault_logo.ico")
        if not pix.isNull():
            logo_lbl.setPixmap(pix.scaledToHeight(44, Qt.SmoothTransformation))
        else:
            # Fallback: text badge
            logo_lbl.setText("SV")
            logo_lbl.setFixedSize(44, 44)
            logo_lbl.setAlignment(Qt.AlignCenter)
            logo_lbl.setStyleSheet(f"""
                background-color: {COLORS['accent']};
                color: white;
                border-radius: 8px;
                font-size: 16px;
                font-weight: bold;
            """)
        header.addWidget(logo_lbl)

        name_col = QVBoxLayout()
        name_col.setSpacing(2)
        app_lbl = QLabel(config.APP_NAME)
        app_lbl.setFont(QFont("Segoe UI", 17, QFont.Bold))
        app_lbl.setStyleSheet(f"color: {COLORS['text_primary']};")
        name_col.addWidget(app_lbl)
        ver_lbl = QLabel(f"Version {config.APP_VERSION}  •  by {config.APP_AUTHOR}")
        ver_lbl.setStyleSheet(f"color: {COLORS['text_secondary']}; font-size: 11px;")
        name_col.addWidget(ver_lbl)
        header.addLayout(name_col)
        outer.addLayout(header)

        outer.addSpacing(10)

        # Tagline
        tag = QLabel("Your passwords, encrypted and private on this device.")
        tag.setAlignment(Qt.AlignCenter)
        tag.setStyleSheet(f"color: {COLORS['text_muted']}; font-size: 12px;")
        outer.addWidget(tag)

        outer.addSpacing(20)

        # ── Divider ───────────────────────────────────────────────────────────
        div = QFrame()
        div.setFrameShape(QFrame.HLine)
        div.setStyleSheet(f"border: none; border-top: 1px solid {COLORS['border']};")
        outer.addWidget(div)
        outer.addSpacing(16)

        # ── Recent vaults ─────────────────────────────────────────────────────
        recent_paths = vault_manager.get_recent_vault_paths()
        if recent_paths:
            sec_lbl = QLabel("RECENT VAULTS")
            sec_lbl.setStyleSheet(f"""
                color: {COLORS['text_muted']};
                font-size: 10px;
                font-weight: 700;
                letter-spacing: 1px;
            """)
            outer.addWidget(sec_lbl)
            outer.addSpacing(6)

            recent_row = QHBoxLayout()
            recent_row.setSpacing(8)

            self.recent_combo = QComboBox()
            self.recent_combo.setFixedHeight(38)
            self.recent_combo.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
            for path in recent_paths:
                self.recent_combo.addItem(path)
            recent_row.addWidget(self.recent_combo, 1)

            open_recent_btn = QPushButton("Open")
            open_recent_btn.setFixedSize(80, 38)
            open_recent_btn.setStyleSheet(f"""
                QPushButton {{
                    background-color: {COLORS['accent']};
                    color: white;
                    border: none;
                    border-radius: 8px;
                    font-size: 13px;
                    font-weight: 600;
                }}
                QPushButton:hover {{
                    background-color: {COLORS['accent_hover']};
                }}
                QPushButton:pressed {{
                    background-color: #5B21B6;
                }}
            """)
            open_recent_btn.clicked.connect(self.open_recent_vault)
            recent_row.addWidget(open_recent_btn)
            outer.addLayout(recent_row)

            outer.addSpacing(16)

            div2 = QFrame()
            div2.setFrameShape(QFrame.HLine)
            div2.setStyleSheet(f"border: none; border-top: 1px solid {COLORS['border']};")
            outer.addWidget(div2)
            outer.addSpacing(16)
        else:
            self.recent_combo = None

        # ── Section label ─────────────────────────────────────────────────────
        or_lbl = QLabel("OR CHOOSE AN OPTION")
        or_lbl.setStyleSheet(f"""
            color: {COLORS['text_muted']};
            font-size: 10px;
            font-weight: 700;
            letter-spacing: 1px;
        """)
        outer.addWidget(or_lbl)
        outer.addSpacing(10)

        # ── Action cards ──────────────────────────────────────────────────────
        browse_card = _CardButton(
            symbol="+",
            title="Open Existing Vault",
            subtitle="Browse for an encrypted .enc vault file",
            accent=COLORS["accent_2"],
            callback=self.open_existing_vault,
        )
        outer.addWidget(browse_card)
        outer.addSpacing(10)

        create_card = _CardButton(
            symbol="*",
            title="Create New Vault",
            subtitle="Set up a fresh vault with a master password",
            accent=COLORS["accent"],
            callback=self.create_new_vault,
        )
        outer.addWidget(create_card)

        outer.addSpacing(20)

        # Close button
        close_btn = QPushButton("Close")
        close_btn.setFixedHeight(36)
        close_btn.setStyleSheet(f"""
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
        close_btn.clicked.connect(self.reject)
        outer.addWidget(close_btn)

        self.adjustSize()
        screen = QApplication.primaryScreen().availableGeometry()
        self.move(
            (screen.width() - self.width()) // 2,
            (screen.height() - self.height()) // 2,
        )

    # ── Actions ───────────────────────────────────────────────────────────────

    def open_existing_vault(self):
        filename, _ = QFileDialog.getOpenFileName(
            self, "Open Vault", "", "Encrypted Vault Files (*.enc)"
        )
        if filename:
            self.selected_path = filename
            vault_manager.save_recent_vault_path(filename)
            self.accept()

    def create_new_vault(self):
        filename, _ = QFileDialog.getSaveFileName(
            self, "Create New Vault", "vault.enc", "Encrypted Vault Files (*.enc)"
        )
        if filename:
            self.selected_path = filename
            vault_manager.save_recent_vault_path(filename)
            self.accept()

    def open_recent_vault(self):
        if not self.recent_combo:
            return
        path = self.recent_combo.currentText()
        if path:
            if os.path.exists(path):
                self.selected_path = path
                vault_manager.save_recent_vault_path(path)
                self.accept()
            else:
                QMessageBox.warning(
                    self, "Vault Not Found",
                    f"The vault file was not found:\n{path}"
                )
