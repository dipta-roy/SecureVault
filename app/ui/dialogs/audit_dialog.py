"""
Duplicate entries and security audit dialog.
"""

from PyQt5.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QTableWidget, QTableWidgetItem,
    QPushButton, QMessageBox, QHeaderView
)
from PyQt5.QtCore import Qt

from app.storage import StorageManager
from app import config


class DuplicateEntriesDialog(QDialog):
    """Dialog for managing duplicate entries."""
    
    def __init__(self, storage: StorageManager, parent=None):
        super().__init__(parent)
        self.storage = storage
        self.init_ui()
        self.load_duplicates()
    
    def init_ui(self):
        self.setWindowTitle(f"{config.APP_TITLE_PREFIX} - Duplicate Entries")
        self.setModal(True)
        self.setMinimumWidth(900)
        self.setWindowFlags(self.windowFlags() | Qt.WindowMaximizeButtonHint)
        
        layout = QVBoxLayout()
        
        self.table = QTableWidget()
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels([
            "Select", "Site/App", "Username", "Password", "URL", "Notes", "Date Added"
        ])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        layout.addWidget(self.table)
        
        button_layout = QHBoxLayout()
        self.delete_button = QPushButton("Delete Selected")
        self.delete_button.clicked.connect(self.delete_selected)
        button_layout.addWidget(self.delete_button)

        self.keep_one_button = QPushButton("Keep One Selected")
        self.keep_one_button.clicked.connect(self.keep_one_selected)
        self.keep_one_button.setEnabled(False)
        button_layout.addWidget(self.keep_one_button)
        
        self.close_button = QPushButton("Close")
        self.close_button.clicked.connect(self.accept)
        button_layout.addWidget(self.close_button)
        
        layout.addLayout(button_layout)
        self.setLayout(layout)

        self.table.itemChanged.connect(self.update_button_states)
    
    def load_duplicates(self):
        self.table.setRowCount(0)
        duplicates = self.storage.find_duplicate_entries()
        
        row = 0
        for group_idx, group in enumerate(duplicates):
            for entry in group:
                self.table.insertRow(row)
                
                checkbox_item = QTableWidgetItem()
                checkbox_item.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled)
                checkbox_item.setCheckState(Qt.Unchecked)
                checkbox_item.setData(Qt.UserRole, {'id': entry.id, 'group_id': group_idx})
                self.table.setItem(row, 0, checkbox_item)
                
                self.table.setItem(row, 1, QTableWidgetItem(entry.site))
                self.table.setItem(row, 2, QTableWidgetItem(entry.username))
                self.table.setItem(row, 3, QTableWidgetItem(entry.password))
                self.table.setItem(row, 4, QTableWidgetItem(entry.url))
                self.table.setItem(row, 5, QTableWidgetItem(entry.notes))
                self.table.setItem(row, 6, QTableWidgetItem(entry.date_added))
                row += 1
        self.update_button_states()

    def update_button_states(self):
        """Update the enabled state of the delete and keep one buttons."""
        checked_count = 0
        for row in range(self.table.rowCount()):
            checkbox_item = self.table.item(row, 0)
            if checkbox_item and checkbox_item.checkState() == Qt.Checked:
                checked_count += 1
        
        self.delete_button.setEnabled(checked_count > 0)
        self.keep_one_button.setEnabled(checked_count == 1)

    def delete_selected(self):
        """Delete selected duplicate entries."""
        ids_to_delete = []
        for row in range(self.table.rowCount()):
            checkbox_item = self.table.item(row, 0)
            if checkbox_item and checkbox_item.checkState() == Qt.Checked:
                data = checkbox_item.data(Qt.UserRole)
                if data and 'id' in data:
                    ids_to_delete.append(data['id'])
        
        if not ids_to_delete:
            QMessageBox.information(self, "No Selection", "No entries selected for deletion.")
            return

        reply = QMessageBox.question(
            self, "Confirm Deletion",
            f"Are you sure you want to delete {len(ids_to_delete)} selected entries?",
            QMessageBox.Yes | QMessageBox.No
        )
        
        if reply == QMessageBox.Yes:
            if self.storage.delete_entries(ids_to_delete):
                self.table.clearContents()
                self.load_duplicates()
                QMessageBox.information(self, "Success", "Selected entries have been deleted.")
                if self.parent() and hasattr(self.parent(), 'load_entries'):
                    self.parent().load_entries()
            else:
                QMessageBox.warning(self, "Error", "Failed to delete entries.")

    def keep_one_selected(self):
        """Keep one selected entry and delete all other duplicates in its group."""
        selected_entry_id = None
        selected_group_id = None
        
        for row in range(self.table.rowCount()):
            checkbox_item = self.table.item(row, 0)
            if checkbox_item and checkbox_item.checkState() == Qt.Checked:
                data = checkbox_item.data(Qt.UserRole)
                if data and 'id' in data and 'group_id' in data:
                    selected_entry_id = data['id']
                    selected_group_id = data['group_id']
                    break
        
        if not selected_entry_id:
            QMessageBox.information(self, "No Selection", "Please select exactly one entry to keep.")
            return

        ids_to_delete = []
        for row in range(self.table.rowCount()):
            checkbox_item = self.table.item(row, 0)
            if checkbox_item:
                data = checkbox_item.data(Qt.UserRole)
                if data and 'id' in data and 'group_id' in data and data['group_id'] == selected_group_id and data['id'] != selected_entry_id:
                    ids_to_delete.append(data['id'])
        
        if not ids_to_delete:
            QMessageBox.information(self, "No Duplicates", "No other duplicates found in this group to delete.")
            return

        reply = QMessageBox.question(
            self, "Confirm Resolution",
            f"Are you sure you want to keep the selected entry and delete {len(ids_to_delete)} other duplicates in this group?",
            QMessageBox.Yes | QMessageBox.No
        )
        
        if reply == QMessageBox.Yes:
            if self.storage.delete_entries(ids_to_delete):
                self.table.clearContents()
                self.load_duplicates()
                QMessageBox.information(self, "Success", "Duplicates resolved.")
                if self.parent() and hasattr(self.parent(), 'load_entries'):
                    self.parent().load_entries()
            else:
                QMessageBox.warning(self, "Error", "Failed to resolve duplicates.")
