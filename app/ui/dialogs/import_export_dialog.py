"""
Import and Export background worker threads for SecureVault.
"""

import os
from typing import List
from PyQt5.QtCore import QThread, pyqtSignal

from app.storage import PasswordEntry
from app.browser_import import BrowserImporter


class BrowserImportWorker(QThread):
    """Worker thread for browser import."""
    
    progress = pyqtSignal(int, str)
    finished = pyqtSignal(list)
    error = pyqtSignal(str)
    
    def __init__(self, browser: str):
        super().__init__()
        self.browser = browser
        self.importer = BrowserImporter()
    
    def run(self):
        """Run the import process."""
        try:
            self.progress.emit(0, f"Importing from {self.browser}...")
            entries = self.importer.import_from_browser(self.browser)
            self.finished.emit(entries)
        except Exception as e:
            self.error.emit(str(e))


class CSVImportWorker(QThread):
    """Worker thread for CSV import."""
    
    progress = pyqtSignal(int, str)
    finished = pyqtSignal(list)
    error = pyqtSignal(str)
    
    def __init__(self, filepath: str):
        super().__init__()
        self.filepath = filepath
        self.importer = BrowserImporter()
    
    def run(self):
        """Run the import process."""
        try:
            self.progress.emit(0, f"Importing from {os.path.basename(self.filepath)}...")
            entries = self.importer.import_from_file(self.filepath)
            self.finished.emit(entries)
        except Exception as e:
            self.error.emit(str(e))


class CSVExportWorker(QThread):
    """Worker thread for CSV / JSON export."""
    
    progress = pyqtSignal(int, str)
    finished = pyqtSignal(str)
    error = pyqtSignal(str)
    
    def __init__(self, filename: str, entries: List[PasswordEntry]):
        super().__init__()
        self.filename = filename
        self.entries = entries
        self.importer = BrowserImporter()
    
    def run(self):
        """Run the export process."""
        try:
            self.progress.emit(0, "Starting export...")
            
            if self.filename.endswith('.json'):
                self.importer.export_to_json(self.entries, self.filename)
            else:
                self.importer.export_to_csv(self.entries, self.filename)
            
            self.progress.emit(100, "Export completed!")
            self.finished.emit(self.filename)
        except Exception as e:
            self.error.emit(str(e))
