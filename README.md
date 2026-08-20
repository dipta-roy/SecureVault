# SecureVault Password Manager

SecureVault is a secure, local-only password manager built in Python with a modern PyQt5-based GUI. It enables users to store, manage, and import passwords on their devices, with all data encrypted using AES-256-GCM and key derivation via Argon2id (preferred) or PBKDF2. No data is transmitted over the network, ensuring complete privacy. The application is designed for personal use and requires explicit user consent for sensitive operations like browser imports and biometric authentication.

**Legal Notice**: Use SecureVault only on devices you own or administer, with explicit consent. It is not intended for extracting passwords from unauthorized devices. Consent dialogs are shown before browser imports or biometric setup.

- **Purpose**: Local password management with strong encryption, modern light-theme UI, and optional biometric authentication with zero network access.
- **Version**: 1.5.
- **Author**: Dipta Roy.

## Threat Model
SecureVault is designed for personal, local-only password management. Its primary goal is to protect against unauthorized access to the vault file on a secure device. It operates under the following assumptions and limitations:
- **Local-Only**: No data is transmitted over the network. The application does not protect against network-based attacks as it has no network functionality.
- **Device Security**: Assumes the underlying operating system and device are secure. It does not protect against keyloggers, memory dumps, or a compromised operating system.
- **User Consent**: Sensitive operations like browser imports and biometric authentication require explicit user consent. The application is not intended for extracting passwords from unauthorized devices.
- **File System Access**: While file permissions are set to be restrictive, a highly privileged attacker with full file system access could potentially bypass these controls.

## Table of Contents
- [Features](#features)
- [Getting Started](#getting-started)
  - [Installation](#installation)
  - [Usage](#usage)
- [How Encryption Works](#how-encryption-works)
- [Security](#security)
  - [Chromium App-Bound Encryption Handling](#chromium-app-bound-encryption-handling)
  - [False Positive Antivirus Warnings](#false-positive-antivirus-warnings)
  - [Biometric Authentication Security](#biometric-authentication-security)
  - [Backup and Export Safety](#backup-and-export-safety)
- [Troubleshooting](#troubleshooting)
- [Technical Details](#technical-details)
  - [Application Structure](#application-structure)
  - [Build Process](#build-process)
  - [Static Analysis & Code Quality](#static-analysis--code-quality)
- [Notice](#notice)

## Features
- **Secure Storage**: Passwords are stored in an encrypted vault file (`~/.securevault/vault.enc`) using AES-256-GCM authenticated encryption.
- **Modern Light Theme & Streamlined UI**: Clean light-mode palette, unified typography across all table columns (`Segoe UI`), dynamic column auto-resizing (`Site / App` column stretch), and titlebar top-corner header controls (`Import`, `Export`, `⚙ Settings`).
- **Password Management & Categories**: Add, edit, delete, search, and categorize entries (*General*, *Work*, *Personal*, *Finance*, *Social*, *Entertainment*, *Other*) with an interactive category pill filter.
- **Password History**: Automatically tracks past passwords and modification timestamps per entry when updated.
- **Entropy Password Strength Evaluator**: Built-in entropy estimator (bits) and pattern vulnerability scanner in `app/strength.py`.
- **Imports & Exports**:
  - **Browser Import**: Supports Chrome, Edge, Brave, Firefox password imports via DPAPI key decryption; handles modern Chromium 127+ App-Bound Encryption (`v20` prefix) with clear CSV export instructions.
  - **CSV / JSON Import & Export**: Full import and export adapters for standard CSV (Bitwarden / 1Password) and JSON vault backups.
- **Biometric & PIN Authentication**: Windows Hello (fingerprint/PIN), Touch ID (macOS), or fingerprint (Linux) for quick unlocking, with DPAPI-encrypted secret key storage (`biometric.json`) and automatic legacy secret migration.
- **Auto-Lock & Clipboard Clear**: Configurable inactivity lock timeout (default 5 minutes) and 30-second automatic clipboard clearing.
- **Password Generator**: Customizable passwords (8–128 characters, configurable character sets, exclusion of ambiguous characters) using cryptographically secure random numbers (`secrets` module).
- **Export/Backup**: Encrypted backups (`.enc`) or unencrypted CSV/JSON exports (with warning).
- **Automated Test Suite**: 100% passing `pytest` unit test suite covering cryptography, vault storage, biometric migration, and password strength evaluation.
- **Static Analysis Compliance**: 100% clean reports on `ruff` linting, `mypy` strict type checking, and `bandit` security vulnerability auditing.

## Getting Started

### Installation
1. **Clone the Repository**:
   ```bash
   git clone https://github.com/dipta-roy/SecureVault.git
   cd SecureVault
   ```
2. **Create and Activate a Virtual Environment**:
   ```bash
   python -m venv venv
   source venv/bin/activate  # Unix-like
   # Or: venv\Scripts\activate (Windows)
   ```
3. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   ```
   - Requires Python 3.10+ (tested on 3.11 / 3.12).
   - Dependencies: `PyQt5`, `cryptography`, `argon2-cffi`, `pywin32` (Windows), `keyring` (macOS/Linux), `pytest`, `pyinstaller`.
   - No internet required post-installation.

4. **Run Automated Tests**:
   - On Windows:
     ```cmd
     run_tests.bat
     ```
   - On macOS/Linux:
     ```bash
     chmod +x run_tests.sh
     ./run_tests.sh
     ```

5. **Run Security & Code Quality Audits**:
   - On Windows:
     ```cmd
     run_security_scans.bat
     ```

6. **Run from Source**:
   ```bash
   python -m app.main
   ```

7. **Build Executable**:
   - On Windows:
     ```cmd
     build_windows.bat
     ```
   - On macOS/Linux:
     ```bash
     chmod +x build_unix.sh
     ./build_unix.sh
     ```
   - Outputs `dist\SecureVault.exe` or `dist/SecureVault`.

8. **Repository Cleanup**:
   - On Windows:
     ```cmd
     clean.bat
     ```
   - On macOS/Linux:
     ```bash
     chmod +x clean.sh
     ./clean.sh
     ```

### Usage
1. **First Launch**:
   - Set a strong master password (12+ characters, mixed case, numbers, symbols).
   - Optionally enable biometric authentication (e.g., Windows Hello fingerprint/PIN) via Settings (`Ctrl+,`).
2. **Managing Passwords**:
   - **Add**: Click "+ Add Entry" to input site, username, password, category, URL, and notes.
   - **Edit/Delete**: Select an entry to modify it or view its Password History tab.
   - **Search & Filter**: Filter by category pills or use search input (`Ctrl+F`).
   - **Generate**: Use the password generator (customizable length/types); copies to clipboard.
3. **Imports & Exports**:
   - Click "Import" or "Export" in the titlebar menu right corner.
   - Import passwords from supported browsers or CSV/JSON files.
   - Export passwords to CSV or JSON (unencrypted; warning shown).
4. **Biometric Setup**:
   - In Settings (`Ctrl+,`), enable PIN/biometrics. Secrets are encrypted on disk via Windows DPAPI.
5. **Locking**: Click the lock button or wait for the auto-lock timer (default 5 minutes).

The vault is stored at `~/.securevault/vault.enc` by default.

## How Encryption Works
SecureVault protects your passwords by scrambling them (encryption) and only unscrambling them with your master password or biometrics (decryption). Here’s a simple explanation:

1. **Creating the Encryption Key**:
   - Your **master password** is combined with a **salt** (a unique 16-byte random value) using **Argon2id** (preferred) or **PBKDF2-HMAC-SHA256** (fallback).
   - **Argon2id Parameters**: `time_cost=2`, `memory_cost=64 MiB`, `parallelism=4`, `hash_len=32` bytes.
   - **PBKDF2 Parameters**: `310,000` iterations with SHA256 (fallback if Argon2 is unavailable).
   - The result is a 256-bit (32-byte) key used for encryption, never stored directly on disk.

2. **Storing Passwords**:
   - Passwords are saved as JSON and encrypted with **AES-256-GCM**.
   - The vault file (`~/.securevault/vault.enc`) contains:
     - **Magic Bytes**: `SVPM` (4 bytes).
     - **Version**: 4 bytes uint32 (current: 1).
     - **Salt**: 16 bytes.
     - **Nonce**: 12 bytes (random per encryption).
     - **Tag**: 16 bytes (128-bit GCM authentication tag).
     - **Encrypted Data**: Ciphertext payload.

3. **Unlocking the Vault**:
   - Enter your master password or use biometrics to retrieve the derived key.
   - The app regenerates the key using the salt and password, then decrypts the ciphertext.
   - If the password is wrong or the file is tampered with, the GCM tag check fails, and access is denied.

4. **Saving Changes**:
   - Updates are re-encrypted with a new nonce and saved atomically using a `.tmp` file and atomic file move.

## Security

### Chromium App-Bound Encryption Handling
Modern Chromium browsers (Chrome 127+, Brave 1.93+) on Windows use **App-Bound Encryption (`v20` prefix)**, which binds password decryption keys to the browser's executable signature via an elevated system COM service. SecureVault automatically detects `v20` encrypted blobs during browser imports and presents clear CSV export instructions, ensuring the user is informed without silent failures or unexpected crashes.

### False Positive Antivirus Warnings
Antivirus software may flag SecureVault due to PyInstaller binary packaging or browser DPAPI reading. These are false positives. SecureVault is fully open-source and operates strictly offline on local data.

### Biometric Authentication Security
Biometric secret keys stored in `biometric.json` are encrypted using **Windows DPAPI** (`win32crypt.CryptProtectData`). Legacy secrets are automatically migrated to DPAPI encryption upon access.

### Backup and Export Safety
Unencrypted CSV/JSON exports present user warning dialogs. Encrypted `.enc` backups preserve full AES-GCM security.

## Technical Details

### Application Structure
- **`app/__init__.py`**: Application metadata (`__version__ = "1.5"`, `__author__`).
- **`app/biometric.py`**: Platform-specific biometric (Windows Hello, PIN) manager using DPAPI secret encryption.
- **`app/browser_import.py`**: Imports passwords from browsers/CSV, detects `v20` App-Bound Encryption, and handles CSV/JSON exporting.
- **`app/config.py`**: Centralized configuration constants and security settings.
- **`app/crypto.py`**: Core cryptographic engine (AES-256-GCM, Argon2id, PBKDF2).
- **`app/main.py`**: Application entry point, stylesheet application, and main state loop.
- **`app/storage.py`**: Manages encrypted `.enc` vault files, `PasswordEntry` models, and atomic saves.
- **`app/strength.py`**: Password entropy calculation and pattern evaluator.
- **`app/ui/`**: Modular UI package (`main_window.py`, `theme.py`, `dialogs/` submodules, and `widgets/`).
- **`app/utils.py`**: File permission hardening utilities using `pywin32`.
- **`app/vault_manager.py`**: Tracks recently opened vault paths (`recent_vaults.txt`).
- **`tests/`**: Unit test suite (`test_crypto.py`, `test_storage.py`, `test_biometric.py`, `test_strength.py`, `test_vault_manager.py`, `test_ui_features.py`).

### Build Process
Use `build_windows.bat` on Windows or `./build_unix.sh` on macOS/Linux to create a standalone executable via PyInstaller and `password_manager.spec`.

### Static Analysis & Code Quality
Run full static verification via `run_security_scans.bat`:
- **Ruff**: `ruff check app/` (Zero linter errors / clean PEP 8).
- **MyPy**: `mypy app/` (Zero type checker errors in 23 source files).
- **Bandit**: `bandit -r app/ -ll` (Zero high/medium security issues).

## Notice
The application has been tested on Windows and is for personal use only. Not for unauthorized exfiltration or production network deployments.