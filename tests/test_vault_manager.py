"""
Unit tests for app/vault_manager.py
"""

import os
import tempfile
from app import vault_manager


def test_recent_vault_paths(tmp_path, monkeypatch):
    from app import config
    monkeypatch.setattr(config, "CONFIG_DIR_NAME", str(tmp_path))
    
    file1 = tmp_path / "v1.enc"
    file2 = tmp_path / "v2.enc"
    file1.touch()
    file2.touch()
    
    vault_manager.save_recent_vault_path(str(file1))
    vault_manager.save_recent_vault_path(str(file2))
    
    recent = vault_manager.get_recent_vault_paths()
    assert len(recent) == 2
    assert recent[0] == str(file2)
    assert recent[1] == str(file1)
