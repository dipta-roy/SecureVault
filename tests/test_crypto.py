"""
Unit tests for app/crypto.py
"""

import pytest
from app.crypto import CryptoManager


def test_crypto_key_derivation():
    crypto = CryptoManager()
    password = "TestMasterPassword123!"
    salt = crypto.generate_salt()
    
    assert len(salt) == 16
    key1 = crypto.derive_key(password, salt)
    key2 = crypto.derive_key(password, salt)
    
    assert len(key1) == 32
    assert key1 == key2
    
    # Different salt -> different key
    other_salt = crypto.generate_salt()
    key3 = crypto.derive_key(password, other_salt)
    assert key1 != key3


def test_crypto_encryption_decryption():
    crypto = CryptoManager()
    key = crypto.generate_salt() + crypto.generate_salt()  # 32 bytes
    plaintext = b"Sensitive Vault Data Payload 123"
    
    ciphertext, nonce, tag = crypto.encrypt(plaintext, key)
    assert len(nonce) == 12
    assert len(tag) == 16
    assert ciphertext != plaintext
    
    decrypted = crypto.decrypt(ciphertext, key, nonce, tag)
    assert decrypted == plaintext


def test_crypto_tamper_rejection():
    crypto = CryptoManager()
    key = crypto.generate_salt() + crypto.generate_salt()
    plaintext = b"Secret data"
    
    ciphertext, nonce, tag = crypto.encrypt(plaintext, key)
    
    # Tamper with ciphertext
    tampered = bytearray(ciphertext)
    tampered[0] ^= 0xFF
    
    with pytest.raises(Exception):
        crypto.decrypt(bytes(tampered), key, nonce, tag)


def test_constant_time_compare():
    crypto = CryptoManager()
    assert crypto.secure_compare(b"password", b"password") is True
    assert crypto.secure_compare(b"password", b"wrongpass") is False
