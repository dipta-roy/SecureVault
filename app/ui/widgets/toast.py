"""
Toast notification widget for non-blocking UI alerts in SecureVault — dark mode.
"""

from PyQt5.QtWidgets import QWidget, QLabel, QHBoxLayout, QGraphicsOpacityEffect
from PyQt5.QtCore import Qt, QTimer, QPropertyAnimation, QPoint
from PyQt5.QtGui import QFont

from app.ui.theme import COLORS


class ToastNotification(QWidget):
    """Floating fade-in/out toast notification."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.SubWindow | Qt.ToolTip)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setAttribute(Qt.WA_ShowWithoutActivating)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 10, 16, 10)

        self.label = QLabel("")
        f = QFont("Segoe UI", 11, QFont.Bold)
        self.label.setFont(f)
        self.label.setStyleSheet(f"color: {COLORS['text_primary']};")
        layout.addWidget(self.label)

        self.setStyleSheet(f"""
            QWidget {{
                background-color: {COLORS['bg_elevated']};
                border: 1px solid {COLORS['border']};
                border-left: 3px solid {COLORS['accent']};
                border-radius: 10px;
            }}
        """)

        self.opacity_effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self.opacity_effect)

        self.hide_timer = QTimer(self)
        self.hide_timer.setSingleShot(True)
        self.hide_timer.timeout.connect(self.fade_out)

    def show_toast(self, message: str, duration_ms: int = 2500):
        """Display toast with animated fade-in and automatic fade-out."""
        self.label.setText(message)
        self.adjustSize()

        p = self.parent()
        if isinstance(p, QWidget):
            pr = p.rect()
            x = pr.width() - self.width() - 28
            y = pr.height() - self.height() - 48
            self.move(p.mapToGlobal(pr.topLeft()) + QPoint(x, y))

        self.show()
        self.raise_()

        self.anim = QPropertyAnimation(self.opacity_effect, b"opacity")
        self.anim.setDuration(200)
        self.anim.setStartValue(0.0)
        self.anim.setEndValue(1.0)
        self.anim.start()

        self.hide_timer.start(duration_ms)

    def fade_out(self):
        """Fade out and hide."""
        self.anim = QPropertyAnimation(self.opacity_effect, b"opacity")
        self.anim.setDuration(300)
        self.anim.setStartValue(1.0)
        self.anim.setEndValue(0.0)
        self.anim.finished.connect(self.hide)
        self.anim.start()
