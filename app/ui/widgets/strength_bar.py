"""
Visual Password Strength Bar widget for SecureVault — dark mode.
"""

from PyQt5.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QProgressBar, QLabel
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QFont

from app.strength import PasswordStrengthEvaluator
from app.ui.theme import COLORS


class StrengthBarWidget(QWidget):
    """Widget displaying password strength progress bar and rating."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.init_ui()

    def init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 4, 0, 4)
        layout.setSpacing(4)

        info_row = QHBoxLayout()
        self.rating_label = QLabel("Strength: —")
        f = QFont("Segoe UI", 11, QFont.Bold)
        self.rating_label.setFont(f)
        info_row.addWidget(self.rating_label)

        self.entropy_label = QLabel("")
        self.entropy_label.setAlignment(Qt.AlignRight)
        self.entropy_label.setStyleSheet(f"color: {COLORS['text_muted']}; font-size: 11px;")
        info_row.addWidget(self.entropy_label)
        layout.addLayout(info_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedHeight(6)
        layout.addWidget(self.progress_bar)

        self.update_strength("")

    def update_strength(self, password: str):
        """Evaluate password and update bar color and labels."""
        res = PasswordStrengthEvaluator.evaluate(password)
        score = res["score"]
        rating = res["rating"]
        entropy = res["entropy"]

        self.progress_bar.setValue(score)
        self.entropy_label.setText(f"{entropy} bits")

        if score < 25:
            color = "#EF4444"    # red
        elif score < 50:
            color = "#F59E0B"    # amber
        elif score < 75:
            color = "#FBBF24"    # yellow
        elif score < 90:
            color = "#34D399"    # teal
        else:
            color = "#10B981"    # green

        self.rating_label.setText(f"Strength: {rating}")
        self.rating_label.setStyleSheet(f"color: {color}; font-weight: bold; font-size: 11px;")
        self.progress_bar.setStyleSheet(f"""
            QProgressBar {{
                background-color: {COLORS['bg_elevated']};
                border: none;
                border-radius: 3px;
            }}
            QProgressBar::chunk {{
                background-color: {color};
                border-radius: 3px;
            }}
        """)
