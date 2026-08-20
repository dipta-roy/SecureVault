"""
Unit tests for new UI widgets (StrengthBarWidget, ToastNotification).
"""

import sys
import pytest
from PyQt5.QtWidgets import QApplication

# Ensure single QApplication instance
app = QApplication.instance() or QApplication(sys.argv)

from app.ui.widgets.strength_bar import StrengthBarWidget
from app.ui.widgets.toast import ToastNotification


def test_strength_bar_widget_update():
    widget = StrengthBarWidget()
    widget.update_strength("weak")
    assert widget.progress_bar.value() < 50
    
    widget.update_strength("SuperStrongKey!2026#Vault")
    assert widget.progress_bar.value() >= 75


def test_toast_notification_init():
    toast = ToastNotification()
    assert toast is not None
    assert toast.label.text() == ""
