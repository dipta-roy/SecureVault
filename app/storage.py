"""
Storage management for the password manager.

LEGAL NOTICE:
This module handles secure storage of passwords. All data is encrypted locally
and never transmitted. Use only on devices you own or administer.
"""

import os
import json
import struct
import datetime
from typing import List, Dict, Optional, Any, Tuple
from dataclasses import dataclass, asdict, field
import threading
import stat
import platform
import hashlib
import base64
import logging
from cryptography.exceptions import InvalidTag
from app.crypto import CryptoManager
from app.biometric import BiometricManager
from app.utils import _set_windows_file_permissions
from . import config

logger = logging.getLogger(__name__)


@dataclass
class PasswordEntry:
    """Represents a single password entry."""
    id: str
    site: str
    username: str
    password: str
    url: str = ""
    notes: str = ""
    category: str = "General"
    date_added: str = ""
    date_modified: str = ""
    password_history: List[Dict[str, str]] = field(default_factory=list)
    custom_fields: Dict[str, str] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'PasswordEntry':
        """Create from dictionary with fallback defaults for backward compatibility."""
        return cls(
            id=data.get('id', ''),
            site=data.get('site', ''),
            username=data.get('username', ''),
            password=data.get('password', ''),
            url=data.get('url', ''),
            notes=data.get('notes', ''),
            category=data.get('category', 'General'),
            date_added=data.get('date_added', ''),
            date_modified=data.get('date_modified', ''),
            password_history=data.get('password_history', []),
            custom_fields=data.get('custom_fields', {})
        )

class StorageManager:

    """Manages encrypted storage of password entries."""
    # File format version

    VERSION = 1
    MAGIC_BYTES = b'SVPM'  # SecureVault Password Manager

    def __init__(self, filepath: str):

        """
        Initialize storage manager.
        Args:
            filepath: Path to the encrypted storage file
        """
        self.filepath = filepath
        self.crypto = CryptoManager()
        self.biometric = BiometricManager()
        self._lock = threading.RLock()
        self._key: Optional[bytearray] = None
        self._salt: Optional[bytes] = None
        self._entries: List[PasswordEntry] = []
        self._biometric_key_id = f"{config.BIOMETRIC_KEY_PREFIX}{self._get_vault_id()}"

    def update_vault_id(self):
        """Update the biometric key ID after the vault filepath has changed."""
        self._biometric_key_id = f"{config.BIOMETRIC_KEY_PREFIX}{self._get_vault_id()}"

    def _get_vault_id(self) -> str:
        """Get a unique ID for this vault based on its path."""
        return hashlib.sha256(self.filepath.encode()).hexdigest()[:16]

    def create_new_vault(self, master_password: str) -> None:
        """
        Create a new password vault.
        Args:
            master_password: The master password for encryption
        """

        with self._lock:
            self._salt = self.crypto.generate_salt()
            self._key = bytearray(self.crypto.derive_key(master_password, self._salt))
            self._entries = []
            self._save()

    def _read_vault_file(self) -> Optional[Tuple[bytes, bytes, bytes, bytes]]:
        """Read and validate vault file header and encrypted payload."""
        file_size = os.path.getsize(self.filepath)
        with open(self.filepath, 'rb') as f:
            magic = f.read(4)
            if magic != self.MAGIC_BYTES:
                logger.warning(f"Vault read: Magic bytes mismatch. Expected {self.MAGIC_BYTES!r}, got {magic!r}")
                return None

            version_bytes = f.read(4)
            if len(version_bytes) != 4:
                logger.warning("Vault read: Truncated version header")
                return None
            version = struct.unpack('<I', version_bytes)[0]
            if version != self.VERSION:
                logger.warning(f"Vault read: Version mismatch. Expected {self.VERSION}, got {version}")
                return None

            def _read_chunk(label: str, min_len: int, max_len: int) -> Optional[bytes]:
                len_bytes = f.read(4)
                if len(len_bytes) != 4:
                    logger.warning(f"Vault read: Truncated {label} length")
                    return None
                size = struct.unpack('<I', len_bytes)[0]
                if size < min_len or size > max_len:
                    logger.warning(f"Vault read: Invalid {label} size {size}")
                    return None
                data = f.read(size)
                if len(data) != size:
                    logger.warning(f"Vault read: Truncated {label} payload")
                    return None
                return data

            salt = _read_chunk("salt", 1, 1024)
            nonce = _read_chunk("nonce", 1, 64)
            tag = _read_chunk("tag", 1, 64)
            ciphertext = _read_chunk("ciphertext", 0, file_size)
            if salt is None or nonce is None or tag is None or ciphertext is None:
                return None
            return salt, nonce, tag, ciphertext

    def unlock(self, master_password: str) -> bool:
        """
        Unlock an existing vault.
        Args:
            master_password: The master password      
        Returns:
            True if unlock successful, False otherwise
        """
        with self._lock:
            if not os.path.exists(self.filepath):
                return False
            
            try:
                parsed = self._read_vault_file()
                if parsed is None:
                    return False
                self._salt, nonce, tag, ciphertext = parsed
                
                # Derive key
                self._key = bytearray(self.crypto.derive_key(master_password, self._salt))
                
                # Decrypt
                plaintext = self.crypto.decrypt(ciphertext, bytes(self._key), nonce, tag)
                data = json.loads(plaintext.decode('utf-8'))
                
                # Load entries
                self._entries = [PasswordEntry.from_dict(e) for e in data['entries']]
                
                return True
                
            except InvalidTag:
                logger.warning("Unlock: Incorrect master password provided (authentication tag verification failed)")
                self.lock()
                return False
            except Exception as e:
                logger.error(f"Unlock: Error during unlock process: {e}", exc_info=True)
                self.lock()
                return False

    def unlock_with_biometric(self) -> bool:
        """
        Unlock vault using PIN authentication.
        Returns:
            True if unlock successful, False otherwise
        """
        if not self.biometric.is_available():
            return False
        
        # Retrieve stored key
        stored_key_b64 = self.biometric.retrieve_secret(self._biometric_key_id)
        if not stored_key_b64:
            return False
        
        with self._lock:
            if not os.path.exists(self.filepath):
                return False
            
            try:
                # The stored key is the encryption key, base64 encoded
                self._key = bytearray(base64.b64decode(stored_key_b64))
                
                parsed = self._read_vault_file()
                if parsed is None:
                    self.lock()
                    return False
                self._salt, nonce, tag, ciphertext = parsed
                
                # Decrypt
                plaintext = self.crypto.decrypt(ciphertext, bytes(self._key), nonce, tag)
                data = json.loads(plaintext.decode('utf-8'))
                
                # Load entries
                self._entries = [PasswordEntry.from_dict(e) for e in data['entries']]
                
                return True
                
            except InvalidTag:
                logger.warning("Unlock with biometric failed: Authentication tag verification failed (key mismatch)")
                self.lock()
                return False
            except Exception as e:
                logger.error(f"Unlock with biometric: Error during unlock process: {e}", exc_info=True)
                self.lock()
                return False


    def enable_biometric(self, master_password: str) -> bool:
        """
        Enable PIN authentication for this vault.
        Args:
            master_password: The master password to store
        Returns:
            True if enabled successfully
        """
        if not self.biometric.is_available():
            return False

        # Verify password is correct

        if not self.is_unlocked():
            if not self.unlock(master_password):
                return False

        # Store the derived key securely, base64 encoded

        if not self._key:
            return False

        key_b64 = base64.b64encode(bytes(self._key)).decode('utf-8')
        return self.biometric.store_secret(self._biometric_key_id, key_b64)

    def disable_biometric(self) -> bool:
        """
        Disable PIN authentication for this vault.
        Returns:
            True if disabled successfully
        """
        return self.biometric.delete_secret(self._biometric_key_id)

    def has_biometric_data(self) -> bool:
        """
        Check if PIN data is stored for this vault."""
        if not self.biometric.is_available():
            return False
        return self.biometric.retrieve_secret(self._biometric_key_id) is not None

    def is_unlocked(self) -> bool:
        """
        Check if vault is unlocked."""
        return self._key is not None

    def lock(self) -> None:
        """
        Lock the vault and clear sensitive data."""

        with self._lock:
            if self._key is not None:
                self.crypto.clear_bytes(self._key)
            self._key = None
            self._salt = None
            self._entries = []

    def add_entry(self, entry: PasswordEntry) -> None:
        """
        Add a new password entry."""
        with self._lock:
            if not self.is_unlocked():
                raise RuntimeError("Vault is locked")
            entry.date_added = datetime.datetime.now().isoformat()
            entry.date_modified = entry.date_added
            self._entries.append(entry)
            self._save()

    def update_entry(self, entry_id: str, updated_entry: PasswordEntry) -> bool:
        """
        Update an existing entry, automatically recording password changes in history.
        """
        with self._lock:
            if not self.is_unlocked():
                raise RuntimeError("Vault is locked")
            for i, entry in enumerate(self._entries):
                if entry.id == entry_id:
                    updated_entry.id = entry_id
                    updated_entry.date_added = entry.date_added
                    updated_entry.date_modified = datetime.datetime.now().isoformat()
                    # Preserve and update password history if password changed
                    history = list(entry.password_history) if entry.password_history else []
                    if entry.password and entry.password != updated_entry.password:
                        history.append({
                            'password': entry.password,
                            'date': entry.date_modified or entry.date_added or datetime.datetime.now().isoformat()
                        })
                    if not updated_entry.password_history:
                        updated_entry.password_history = history
                    self._entries[i] = updated_entry
                    self._save()
                    return True
            return False

    def delete_entry(self, entry_id: str) -> bool:
        """
        Delete an entry."""
        with self._lock:
            if not self.is_unlocked():
                raise RuntimeError("Vault is locked")
            original_count = len(self._entries)
            self._entries = [e for e in self._entries if e.id != entry_id]
            if len(self._entries) < original_count:
                self._save()
                return True
            return False

    def get_entries(self) -> List[PasswordEntry]:
        """
        Get all password entries."""

        with self._lock:
            if not self.is_unlocked():
                raise RuntimeError("Vault is locked")
            return self._entries.copy()

    def find_duplicate_entries(self) -> List[List[PasswordEntry]]:
        """
        Find entries with duplicate site and username."""
        if not self.is_unlocked():
            raise RuntimeError("Vault is locked")
        from collections import defaultdict
        duplicates = defaultdict(list)
        for entry in self._entries:
            duplicates[(entry.site.lower(), entry.username.lower())].append(entry)
        return [group for group in duplicates.values() if len(group) > 1]

    def delete_entries(self, entry_ids: List[str]) -> bool:
        """
        Delete multiple entries by their IDs."""
        with self._lock:
            if not self.is_unlocked():
                raise RuntimeError("Vault is locked")
            original_count = len(self._entries)
            self._entries = [e for e in self._entries if e.id not in entry_ids]
            if len(self._entries) < original_count:
                self._save()
                return True
            return False

    def bulk_update_category(self, entry_ids: List[str], new_category: str) -> int:
        """
        Update category for multiple entries by their IDs.
        Returns the number of updated entries.
        """
        with self._lock:
            if not self.is_unlocked():
                raise RuntimeError("Vault is locked")
            ids_set = set(entry_ids)
            updated_count = 0
            now = datetime.datetime.now().isoformat()
            for entry in self._entries:
                if entry.id in ids_set:
                    entry.category = new_category
                    entry.date_modified = now
                    updated_count += 1
            if updated_count > 0:
                self._save()
            return updated_count

    def change_master_password(self, old_password: str, new_password: str) -> bool:
        """
        Change the master password after verifying the current master password.
        """
        with self._lock:
            if not self.is_unlocked():
                if not self.unlock(old_password):
                    return False
            else:
                if self._salt is None or self._key is None:
                    return False
                candidate_key = self.crypto.derive_key(old_password, self._salt)
                if not self.crypto.secure_compare(candidate_key, bytes(self._key)):
                    logger.warning("Change master password: Incorrect current password provided")
                    return False

            # Generate new salt and derive new key
            self._salt = self.crypto.generate_salt()
            new_key = bytearray(self.crypto.derive_key(new_password, self._salt))
            if self._key is not None:
                self.crypto.clear_bytes(self._key)
            self._key = new_key
            self._save()
            return True

    def _save(self) -> None:
        """
        Save entries to encrypted file."""
        if not self.is_unlocked():
            raise RuntimeError("Vault is locked")

        # Prepare data
        data = {
            'entries': [e.to_dict() for e in self._entries],
            'metadata': {
                'version': self.VERSION,
                'last_modified': datetime.datetime.now().isoformat()
            }
        }

        if not self._key or not self._salt:
            raise RuntimeError("Vault is locked or salt is missing.")

        plaintext = json.dumps(data, indent=2).encode('utf-8')

        # Encrypt
        ciphertext, nonce, tag = self.crypto.encrypt(plaintext, bytes(self._key))

        tmp_path = self.filepath + '.tmp'
        try:
            # Write to temporary file
            with open(tmp_path, 'wb') as f:
                # Header
                f.write(self.MAGIC_BYTES)
                f.write(struct.pack('<I', self.VERSION))

                # Salt
                f.write(struct.pack('<I', len(self._salt)))
                f.write(self._salt)

                # Nonce
                f.write(struct.pack('<I', len(nonce)))
                f.write(nonce)

                # Tag
                f.write(struct.pack('<I', len(tag)))
                f.write(tag)

                # Ciphertext
                f.write(struct.pack('<I', len(ciphertext)))
                f.write(ciphertext)

            # Set restrictive permissions before atomic replace
            if not self._set_file_permissions(tmp_path):
                logger.warning(f"Failed to set secure file permissions for vault: {tmp_path}. This might indicate a permission issue.")

            # Atomic replace
            os.replace(tmp_path, self.filepath)

        except Exception as e:
            logger.error(f"Error saving vault file {self.filepath}: {e}", exc_info=True)
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
            raise # Re-raise the exception to be caught by the UI


    def _set_file_permissions(self, filepath: str) -> bool:
        """
        Set file to be readable/writable by owner only."""
        if platform.system() == 'Windows':
            return _set_windows_file_permissions(filepath)
        else:
            os.chmod(filepath, stat.S_IRUSR | stat.S_IWUSR)  # 600
            return True