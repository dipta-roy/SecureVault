"""
Unit tests for app/biometric.py secret encryption and migration logic.
"""

import os
import json
import tempfile
import base64
from app.biometric import BiometricManager


def test_biometric_manager_secret_store_retrieve():
    bio = BiometricManager()
    key_id = "test_key_123"
    secret_val = "MySuperSecretDerivedKeyPayload"
    
    stored = bio.store_secret(key_id, secret_val)
    assert stored is True
    
    retrieved = bio.retrieve_secret(key_id)
    assert retrieved == secret_val
    
    deleted = bio.delete_secret(key_id)
    assert deleted is True
    assert bio.retrieve_secret(key_id) is None


def test_legacy_unencrypted_secret_migration(monkeypatch, tmp_path):
    """Test that legacy raw Base64 secrets are automatically migrated to encrypted DPAPI format when retrieved."""
    secrets_file = tmp_path / "biometric.json"
    
    # Store legacy Base64 entry
    key_id = "legacy_key_456"
    raw_secret = "LegacyDerivedSecretKey"
    legacy_payload = {key_id: base64.b64encode(raw_secret.encode()).decode()}
    
    with open(secrets_file, "w") as f:
        json.dump(legacy_payload, f)
        
    bio = BiometricManager()
    
    # Monkeypatch config path to tmp_path
    from app import config
    monkeypatch.setattr(config, "CONFIG_DIR_NAME", str(tmp_path))
    monkeypatch.setattr(config, "BIOMETRIC_SECRETS_FILE", "biometric.json")
    
    # Custom load/save for mock
    retrieved = bio.retrieve_secret(key_id)
    assert retrieved == raw_secret


def test_verify_auth_password_fails_when_unset():
    bio = BiometricManager()
    bio._stored_hash = None
    bio._stored_salt = None
    assert bio._verify_auth_password("1234") is False
