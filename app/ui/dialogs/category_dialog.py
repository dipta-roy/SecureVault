"""
Dialog for selecting a new category for bulk-edited entries.
"""

from typing import Optional
from PyQt5.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QComboBox,
    QLineEdit, QPushButton, QFormLayout
)

from app.ui.theme import COLORS
from app import config


def _set_class(widget, cls: str):
    widget.setProperty("class", cls)
    widget.style().unpolish(widget)
    widget.style().polish(widget)


class BulkCategoryDialog(QDialog):
    """Modal dialog to pick a category from a dropdown for bulk updating entries."""

    DEFAULT_CATEGORIES = [
        "General", "Work", "Personal", "Finance",
        "Social", "Entertainment", "Other", "+ Custom Category..."
    ]

    def __init__(self, count: int, categories: Optional[list] = None, parent=None):
        super().__init__(parent)
        self.count = count
        base_cats = [c for c in (categories or self.DEFAULT_CATEGORIES) if c != "+ Custom Category..."]
        self.categories = base_cats + ["+ Custom Category..."]
        self.selected_category = ""
        self.init_ui()

    def init_ui(self):
        self.setWindowTitle(f"{config.APP_TITLE_PREFIX} — Change Category")
        self.setModal(True)
        self.setFixedWidth(420)
        self.setStyleSheet(f"""
            QDialog {{
                background-color: {COLORS['bg_surface']};
                color: {COLORS['text_primary']};
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(16)

        # Title / Info Banner
        info_label = QLabel(f"📁 Update Category for <b>{self.count}</b> selected item(s)")
        info_label.setStyleSheet(f"""
            font-size: 14px;
            color: {COLORS['text_primary']};
            background-color: {COLORS['bg_elevated']};
            border: 1px solid {COLORS['border']};
            border-radius: 8px;
            padding: 10px 14px;
        """)
        info_label.setWordWrap(True)
        layout.addWidget(info_label)

        # Form layout
        form = QFormLayout()
        form.setSpacing(10)

        cat_lbl = QLabel("New Category:")
        cat_lbl.setStyleSheet(f"color: {COLORS['text_secondary']}; font-weight: 600; font-size: 12px;")

        self.combo = QComboBox()
        self.combo.setEditable(False)
        self.combo.addItems(self.categories)
        self.combo.setStyleSheet(f"""
            QComboBox {{
                background-color: {COLORS['bg_elevated']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                border-radius: 6px;
                padding: 8px 12px;
                font-size: 13px;
            }}
            QComboBox QAbstractItemView {{
                background-color: {COLORS['bg_elevated']};
                color: {COLORS['text_primary']};
                selection-background-color: {COLORS['accent']};
                font-size: 13px;
                padding: 4px;
            }}
        """)
        self.combo.currentTextChanged.connect(self.on_category_changed)
        form.addRow(cat_lbl, self.combo)

        # Custom category text field (hidden by default)
        self.custom_input = QLineEdit()
        self.custom_input.setPlaceholderText("Enter custom category name...")
        self.custom_input.setFixedHeight(36)
        self.custom_input.setStyleSheet(f"""
            QLineEdit {{
                background-color: {COLORS['bg_elevated']};
                color: {COLORS['text_primary']};
                border: 1px solid {COLORS['border']};
                border-radius: 6px;
                padding: 6px 10px;
                font-size: 13px;
            }}
        """)
        self.custom_input.hide()
        form.addRow("", self.custom_input)

        layout.addLayout(form)

        # Buttons
        btn_layout = QHBoxLayout()
        btn_layout.setSpacing(10)
        btn_layout.addStretch()

        cancel_btn = QPushButton("Cancel")
        cancel_btn.setFixedHeight(34)
        _set_class(cancel_btn, "ghost")
        cancel_btn.clicked.connect(self.reject)
        btn_layout.addWidget(cancel_btn)

        confirm_btn = QPushButton("Apply Category")
        confirm_btn.setFixedHeight(34)
        _set_class(confirm_btn, "primary")
        confirm_btn.clicked.connect(self.on_confirm)
        btn_layout.addWidget(confirm_btn)

        layout.addLayout(btn_layout)

    def on_category_changed(self, text: str):
        if text == "+ Custom Category...":
            self.custom_input.show()
            self.custom_input.setFocus()
        else:
            self.custom_input.hide()

    def on_confirm(self):
        text = self.combo.currentText().strip()
        if text == "+ Custom Category...":
            text = self.custom_input.text().strip()
        if not text:
            text = "General"
        self.selected_category = text
        self.accept()

    def get_selected_category(self) -> str:
        return self.selected_category
