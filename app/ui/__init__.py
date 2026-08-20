"""
UI package initialization re-exporting core windows and dialogs for backwards compatibility.
"""

from app.ui.main_window import MainWindow
from app.ui.dialogs.startup_dialog import StartupDialog
from app.ui.dialogs.login_dialog import LoginDialog
from app.ui.dialogs.entry_dialog import PasswordEntryDialog
from app.ui.dialogs.generator_dialog import PasswordGeneratorDialog
from app.ui.dialogs.audit_dialog import DuplicateEntriesDialog
from app.ui.dialogs.settings_dialog import SettingsDialog, ChangeMasterPasswordDialog
from app.ui.dialogs.import_export_dialog import (
    BrowserImportWorker, CSVImportWorker, CSVExportWorker
)
from app.ui.dialogs.category_dialog import BulkCategoryDialog
from app.strength import PasswordStrengthEvaluator as PasswordStrengthValidator

__all__ = [
    'MainWindow',
    'StartupDialog',
    'LoginDialog',
    'PasswordEntryDialog',
    'PasswordGeneratorDialog',
    'DuplicateEntriesDialog',
    'SettingsDialog',
    'ChangeMasterPasswordDialog',
    'BulkCategoryDialog',
    'BrowserImportWorker',
    'CSVImportWorker',
    'CSVExportWorker',
    'PasswordStrengthValidator'
]
