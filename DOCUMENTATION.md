# SecureVault Password Manager: Technical Documentation

## Table of Contents
- [1. Overview](#1-overview)
- [2. Architecture](#2-architecture)
  - [UI & Theme Architecture](#ui--theme-architecture)
  - [Biometric Authentication](#biometric-authentication)
- [3. Encryption Details](#3-encryption-details)
  - [Key Derivation](#key-derivation)
  - [Encryption Algorithm](#encryption-algorithm)
  - [Data Encrypted](#data-encrypted)
- [4. Vault Storage](#4-vault-storage)
  - [File Format and Location](#file-format-and-location)
  - [Exporting and Backups](#exporting-and-backups)
  - [Encryption Key Management](#encryption-key-management)
- [5. Import/Export Processes](#5-importexport-processes)
  - [Browser Imports & App-Bound Encryption](#browser-imports--app-bound-encryption)
  - [CSV and JSON Imports and Exports](#csv-and-json-imports-and-exports)
- [6. User Interface and Flow](#6-user-interface-and-flow)
- [7. File-by-File Breakdown](#7-file-by-file-breakdown)
  - [app/__init__.py](#appinitpy)
  - [app/main.py](#appmainpy)
  - [app/crypto.py](#appcryptopy)
  - [app/storage.py](#appstoragepy)
  - [app/biometric.py](#appbiometricpy)
  - [app/browser_import.py](#appbrowser_importpy)
  - [app/strength.py](#appstrengthpy)
  - [app/ui/ Package](#appui-package)
  - [app/utils.py](#apputilspy)
  - [app/vault_manager.py](#appvault_managerpy)
  - [tests/ Package](#tests-package)
- [8. Build Process](#8-build-process)
- [9. Security & Code Quality Audits](#9-security--code-quality-audits)
- [10. Auditing SecureVault](#10-auditing-securevault)

---

## 1. Overview
This document provides an audit-style technical analysis of **SecureVault Password Manager** (v1.5), a Python-based offline password manager built with PyQt5. It details the system architecture, cryptographic parameters, storage schemas, biometric secret handling, UI modularization, browser import handling, static code quality audits, and automated unit test suite.

- **Purpose**: Secure, local-first password management with zero-knowledge AES-256-GCM encryption, DPAPI-protected PIN/biometric unlock, light-theme interface, and offline browser/CSV/JSON imports and exports.
- **Version**: 1.5 (defined in `app/config.py`).
- **Author**: Dipta Roy.

---

## 2. Architecture
- **Language and Framework**: Python 3.10+ using PyQt5 for GUI rendering.
- **Architecture Pattern**: Decoupled layered architecture:
  - **Presentation Layer**: `app/ui/` modular package (`main_window.py`, `theme.py`, `dialogs/` submodules, and `widgets/`).
  - **Business & Domain Layer**: `app/strength.py` (password entropy evaluator), `app/browser_import.py` (browser & file importers/exporters).
  - **Data Layer**: `app/storage.py` (binary `.enc` vault manager with `PasswordEntry` schema), `app/vault_manager.py` (recent vault history).
  - **Security & Cryptography Layer**: `app/crypto.py` (Argon2id / PBKDF2 & AES-256-GCM), `app/biometric.py` (Windows Hello & DPAPI secret protection).

### UI & Theme Architecture
- **Theme Tokens & Palette**: Defined in `app/ui/theme.py`:
  - `BG_BASE`: `#F8FAFC` (window background)
  - `BG_SURFACE`: `#FFFFFF` (table and card surface)
  - `BG_ELEVATED`: `#F1F5F9` (inputs and header sections)
  - `ACCENT`: `#6366F1` (primary indigo)
  - `TEXT_PRIMARY`: `#0F172A` (crisp dark slate)
- **Table Layout**: Single-table architecture in `MainWindow` with `QHeaderView.Stretch` on Column 2 (`Site / App`), unified font size and weight (`Segoe UI 10/11`), and corner widget titlebar button placement (`Import`, `Export`, `⚙ Settings`).

### Biometric Authentication
- **Windows Hello & PIN Unlock**: Biometric fingerprint authentication is attempted via WMI checks and dynamic compilation of `CredUIPromptForWindowsCredentials` or `RunAs`.
- **DPAPI Secret Protection**: Derived vault encryption keys stored in `%USERPROFILE%/.securevault/biometric.json` are encrypted using **Windows DPAPI** (`win32crypt.CryptProtectData`).
- **Legacy Secret Migration**: `BiometricManager.retrieve_secret()` transparently reads legacy Base64 secrets and automatically migrates them to DPAPI-encrypted secrets.

---

## 3. Encryption Details

### Key Derivation
- **Primary Algorithm**: **Argon2id** (`argon2-cffi`):
  - Memory cost: `65,536 KiB` (64 MB)
  - Time cost: `2` iterations
  - Parallelism: `4` threads
  - Derived Key Length: `32` bytes (256 bits)
- **Fallback Algorithm**: **PBKDF2-HMAC-SHA256** with `310,000` iterations if Argon2id is not available.

### Encryption Algorithm
- **Cipher**: **AES-256-GCM** (Galois/Counter Mode).
- **Nonce/IV**: `12` bytes (96 bits) cryptographically random per encryption operation.
- **Authentication Tag**: `16` bytes (128 bits) ensuring ciphertext integrity and preventing tampering.

### Data Encrypted
- Vault contents (JSON payload of `PasswordEntry` objects) encrypted locally.
- Schema per entry:
  - `id`: unique UUID string
  - `site`: site/app name
  - `username`: login username/email
  - `password`: encrypted secret string
  - `category`: entry category (*General*, *Work*, *Personal*, *Finance*, *Social*, *Entertainment*, *Other*)
  - `url`: web URL
  - `notes`: extra notes
  - `date_added`: ISO timestamp
  - `date_modified`: ISO timestamp
  - `password_history`: list of past password dictionaries `[{'password': ..., 'date': ...}]`
  - `custom_fields`: dictionary of custom attributes

---

## 4. Vault Storage

### File Format and Location
- **Location**: `~/.securevault/vault.enc` (user home directory).
- **Binary Header**:
  - `MAGIC_BYTES`: `SVPM` (4 bytes)
  - `VERSION`: uint32 `1` (4 bytes)
  - `SALT_SIZE` (4 bytes) + `SALT` (16 bytes)
  - `NONCE_SIZE` (4 bytes) + `NONCE` (12 bytes)
  - `TAG_SIZE` (4 bytes) + `TAG` (16 bytes)
  - `CIPHERTEXT_SIZE` (4 bytes) + `CIPHERTEXT`

### Exporting and Backups
- **Encrypted Backups**: Created as exact copies of `.enc` files via Settings > Backup.
- **CSV / JSON Exports**: Exported with explicit user warnings regarding unencrypted plain text.

---

## 5. Import/Export Processes

### Browser Imports & App-Bound Encryption
- **Supported Browsers**: Google Chrome, Microsoft Edge, Brave, Mozilla Firefox.
- **Chromium Encryption Key Extraction**: On Windows, master keys from `Local State` are decrypted using Windows DPAPI (`win32crypt.CryptUnprotectData`) to unlock `Login Data` SQLite databases.
- **App-Bound Encryption (`v20` handling)**: Modern Chromium 127+ / Brave 1.93+ uses App-Bound Encryption (`v20` prefix), which ties key decryption to the browser's elevated system COM service. SecureVault raises `AppBoundEncryptionError` when `v20` blobs are detected and presents step-by-step CSV export guidance, avoiding silent errors.
- **User Consent**: Prompted with an explicit legal consent dialog prior to accessing browser files.

### CSV and JSON Imports and Exports
- **CSV Imports**: Supports flexible header mapping (`site`, `name`, `username`, `password`, `login_username`, `login_uri`, `notes`).
- **JSON Exports**: Full vault payload export in JSON format.

---

## 6. User Interface and Flow
1. **Startup Loop** (`STARTUP` → `LOGIN` → `MAIN_WINDOW` → `EXIT`): Orchestrated in `app/main.py`.
2. **Category Filtering**: Pill buttons and dropdown filter in `MainWindow` allowing single-click category filtering.
3. **Password History Tab**: Available in `PasswordEntryDialog` when editing entries with recorded historical passwords.
4. **Auto-Lock & Clipboard Timers**: Qt background timers for 5-minute inactivity lock and 30-second clipboard clearing.

---

## 7. File-by-File Breakdown

### `app/__init__.py`
Application metadata (`__version__ = "1.5"`, `__author__`).

### `app/main.py`
Application entry point, state loop execution, high-DPI attributes, stylesheet application (`LIGHT_STYLESHEET`), signal handling, and clean shutdown.

### `app/crypto.py`
Cryptographic engine implementing Argon2id/PBKDF2 key derivation, AES-256-GCM authenticated encryption, and constant-time comparisons (`std_hmac.compare_digest`).

### `app/storage.py`
Vault storage manager, `PasswordEntry` dataclass schema with backward-compatible defaults, atomic file writes (`.tmp` + `shutil.move`), and OS DACL permission hardening.

### `app/biometric.py`
Windows Hello biometric integration, PIN authentication, and DPAPI-encrypted secret storage (`biometric.json`) with legacy secret auto-upgrade.

### `app/browser_import.py`
Local browser password extractor, `v20` App-Bound Encryption detector, and CSV/JSON import & export functionality.

### `app/strength.py`
Entropy-based password evaluator calculating character entropy in bits and scanning common password dictionary patterns.

### `app/ui/` Package
Modular UI package containing:
- `__init__.py`: Re-exports public UI components.
- `theme.py`: Defines light theme palette tokens (`COLORS`), category badge colors (`CATEGORY_COLORS`), and global stylesheet (`LIGHT_STYLESHEET`).
- `main_window.py`: Primary application window with search, category filtering pills, table widgets, corner titlebar controls, and context menus.
- `dialogs/`:
  - `startup_dialog.py`: Vault creation/selection.
  - `login_dialog.py`: Master password and PIN authentication dialog with high-contrast Show/Hide toggle.
  - `entry_dialog.py`: Add/edit dialog with category selector and password history tab.
  - `generator_dialog.py`: Customizable password generator widget.
  - `audit_dialog.py`: Duplicate entry finder and resolution dialog.
  - `settings_dialog.py`: Auto-lock settings, master password change, and backups.
  - `import_export_dialog.py`: Worker threads for CSV/JSON/Browser imports and exports.

### `app/utils.py`
Windows file DACL permission hardening functions using `pywin32`.

### `app/vault_manager.py`
Recent vault path management (`recent_vaults.txt`) pruned to 10 entries.

### `tests/` Package
Comprehensive `pytest` test suite:
- `test_crypto.py`: KDF derivation, GCM roundtrips, constant-time compare.
- `test_storage.py`: Vault lifecycle, entry CRUD, password history, v1 schema deserialization.
- `test_biometric.py`: DPAPI secret storage & legacy secret auto-migration.
- `test_strength.py`: Entropy calculation and rating evaluation.
- `test_vault_manager.py`: Recent vaults path tracking.
- `test_ui_features.py`: StrengthBarWidget evaluation & ToastNotification initialization.

---

## 8. Build Process
Automated via `build_windows.bat` on Windows or `build_unix.sh` on macOS/Linux using PyInstaller and `password_manager.spec`.

---

## 9. Security & Code Quality Audits
SecureVault undergoes continuous static security and code quality checks (`run_security_scans.bat`):
- **Ruff**: `100% Clean` across `app/` (all linter rules passing).
- **MyPy**: `100% Clean` across 23 source files (strict typing annotations).
- **Bandit**: `100% Clean` (zero high/medium security issues; secure temporary file usage via `NamedTemporaryFile`).

---

## 10. Auditing SecureVault
Security auditors can run the full test suite and quality scans using `run_security_scans.bat` and `run_tests.bat`:
```cmd
run_security_scans.bat
run_tests.bat
```