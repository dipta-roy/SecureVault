"""
Unit tests for app/storage.py including backward compatibility checks.
"""

import os
import tempfile
import pytest
from app.storage import StorageManager, PasswordEntry


def test_password_entry_serialization():
    entry = PasswordEntry(
        id="123",
        site="example.com",
        username="user1",
        password="secretpassword",
        url="https://example.com",
        notes="sample note",
        category="Work"
    )
    
    data = entry.to_dict()
    assert data["category"] == "Work"
    assert data["site"] == "example.com"
    
    reconstructed = PasswordEntry.from_dict(data)
    assert reconstructed.id == "123"
    assert reconstructed.category == "Work"


def test_legacy_v1_dict_deserialization():
    """Verify legacy v1 JSON dicts without category/history load with proper defaults."""
    legacy_data = {
        "id": "legacy-id",
        "site": "old-site.com",
        "username": "old_user",
        "password": "old_password",
        "url": "http://old-site.com",
        "notes": "legacy entry",
        "date_added": "2024-01-01T00:00:00",
        "date_modified": "2024-01-01T00:00:00"
    }
    
    entry = PasswordEntry.from_dict(legacy_data)
    assert entry.id == "legacy-id"
    assert entry.category == "General"
    assert entry.password_history == []
    assert entry.custom_fields == {}


def test_vault_lifecycle():
    with tempfile.NamedTemporaryFile(suffix=".enc", delete=False) as f:
        vault_path = f.name
    
    try:
        manager = StorageManager(vault_path)
        master_pw = "SecureMasterPassword123!"
        
        # Create vault
        manager.create_new_vault(master_pw)
        assert manager.is_unlocked()
        
        # Add entries
        entry1 = PasswordEntry(id="e1", site="github.com", username="dev", password="pass1", category="Work")
        manager.add_entry(entry1)
        
        entries = manager.get_entries()
        assert len(entries) == 1
        assert entries[0].site == "github.com"
        
        # Lock & Unlock
        manager.lock()
        assert not manager.is_unlocked()
        
        # Unlock with correct password
        unlocked = manager.unlock(master_pw)
        assert unlocked is True
        assert len(manager.get_entries()) == 1
        
        # Unlock with wrong password should fail
        manager.lock()
        assert manager.unlock("WrongPassword") is False
        
    finally:
        if os.path.exists(vault_path):
            os.unlink(vault_path)


def test_password_history_tracking():
    with tempfile.NamedTemporaryFile(suffix=".enc", delete=False) as f:
        vault_path = f.name
    
    try:
        manager = StorageManager(vault_path)
        master_pw = "MasterPassword123!"
        manager.create_new_vault(master_pw)
        
        entry = PasswordEntry(id="h1", site="bank.com", username="user", password="OriginalPassword")
        manager.add_entry(entry)
        
        # Update entry with new password
        updated = PasswordEntry(id="h1", site="bank.com", username="user", password="NewPassword123!")
        manager.update_entry("h1", updated)
        
        saved_entries = manager.get_entries()
        assert saved_entries[0].password == "NewPassword123!"
        assert len(saved_entries[0].password_history) == 1
        assert saved_entries[0].password_history[0]["password"] == "OriginalPassword"
        
    finally:
        if os.path.exists(vault_path):
            os.unlink(vault_path)


def test_duplicate_entries_detection():
    with tempfile.NamedTemporaryFile(suffix=".enc", delete=False) as f:
        vault_path = f.name
    
    try:
        manager = StorageManager(vault_path)
        manager.create_new_vault("MasterPassword123!")
        
        e1 = PasswordEntry(id="1", site="google.com", username="test@gmail.com", password="pw1")
        e2 = PasswordEntry(id="2", site="google.com", username="test@gmail.com", password="pw2")
        e3 = PasswordEntry(id="3", site="github.com", username="dev", password="pw3")
        
        manager.add_entry(e1)
        manager.add_entry(e2)
        manager.add_entry(e3)
        
        duplicates = manager.find_duplicate_entries()
        assert len(duplicates) == 1
        assert len(duplicates[0]) == 2
        
    finally:
        if os.path.exists(vault_path):
            os.unlink(vault_path)
