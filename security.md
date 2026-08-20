# SecureVault Password Manager: Your Security Explained

## Welcome to SecureVault!
We built SecureVault with your privacy and security as our top priorities. This document is designed to give you a clear understanding of how SecureVault protects your valuable information, why we made certain design choices, and what you can do to maximize your security.

---

## Our Commitment to Your Security
Your trust is paramount. SecureVault is engineered from the ground up to be a highly secure, local-only password manager. We've focused on robust encryption and secure data handling to keep your passwords safe on your device, without ever sending them over the internet.

---

## How We Protect Your Passwords (Key Security Features)

We've implemented several layers of protection to keep your data safe:

* **Your Data Stays Local**: SecureVault never connects to the internet. Your passwords are encrypted and stored only on your device—no cloud servers, no online accounts, and no external vulnerabilities.
* **Military-Grade Encryption**: We use **AES-256-GCM**, a highly respected encryption standard, to scramble your passwords. This ensures that only you, with your master password, can access them. The 128-bit authentication tag also verifies that your data hasn't been tampered with.
* **Super Strong Master Password Key Derivation**: When you set your master password, we use **Argon2id** (with 64 MB memory cost, 2 iterations, 4 parallelism lanes) or **PBKDF2-HMAC-SHA256** (310,000 iterations as a fallback) to turn your password into a 256-bit encryption key.
* **DPAPI-Encrypted Biometric & PIN Storage**: If PIN or biometric authentication (Windows Hello / Touch ID) is enabled, derived vault encryption keys stored in `biometric.json` are encrypted using **Windows DPAPI** (`win32crypt.CryptProtectData`). Legacy Base64 secrets are automatically upgraded to DPAPI-encrypted secrets upon next access.
* **Secure Storage & Restrictive Permissions**: Your encrypted vault file (`~/.securevault/vault.enc`) is saved with strict OS permissions (Windows DACLs via `win32security` or `0o600` on POSIX systems) so only your user account can read or write to it. Updates are saved atomically (`.tmp` + atomic rename) to prevent corruption.
* **Chromium App-Bound Encryption (`v20`) Transparency**: Modern Chromium browsers (Chrome 127+, Brave 1.93+) tie key decryption to the browser's elevated system service (`v20` prefix). SecureVault detects `v20` encrypted blobs during browser imports and provides clear CSV export instructions rather than failing silently.
* **Password Categories & History**: Organize passwords into categories (*General*, *Work*, *Personal*, *Finance*, *Social*, *Entertainment*, *Other*) and automatically track past password modifications with timestamps per entry.
* **Entropy-Based Password Evaluator**: Real-time evaluation of password entropy in bits and detection of common dictionary pattern vulnerabilities.
* **Careful Browser Imports**: Importing browser passwords requires your explicit consent. On Windows, browser master keys are decrypted using Windows DPAPI.
* **Smart User Interface Security**:
  - **Auto-Lock**: Locks your vault after a period of inactivity (default 5 minutes).
  - **Clipboard Auto-Clear**: Automatically clears copied passwords from the clipboard after 30 seconds.
  - **Hidden Passwords**: Passwords are masked by default in the display.
  - **Secure Password Generator**: Creates cryptographically secure random passwords using Python's `secrets` module.
* **Activity Audit Logs**: We keep a local log of security-relevant actions (like login attempts or import/export operations) in `~/.securevault/logs/audit.log`.

---

## Important Security Considerations

### Where Your Vault is Stored
* **What we do**: Your encrypted vault file (`vault.enc`) and related security files are stored in `~/.securevault/`.
* **Why we do it**: This makes it simple for you to locate your vault for backups or moving to another machine. Strict security permissions are enforced so that only your OS user account can access them.

### Biometric (Fingerprint/PIN) Security & DPAPI
* **What we do**: Biometric secrets stored in `biometric.json` are encrypted using Windows DPAPI.
* **Why we do it**: DPAPI ties the secret key to your Windows user account credentials, ensuring that raw vault key data is never left in plain text on disk.

### Exporting Your Passwords (CSV / JSON)
* **What we do**: SecureVault allows you to export your passwords into CSV or JSON files.
* **Important Note**: Exported files are *not* encrypted. SecureVault displays a clear warning prior to exporting. Treat these files with extreme caution, store them securely, and delete them once no longer needed.

### In-Memory Data Handling
* **What we do**: When your vault is unlocked, passwords and encryption keys are held in RAM. When you lock your vault, SecureVault attempts to zero out byte buffers.
* **Note**: Python's memory management means immutable strings might persist until garbage collected. Users running on untrusted devices should be aware of memory dump risks.

---

## Understanding SecureVault's Design (Our Threat Model)

* **Protection Focus**: SecureVault's main job is to protect your encrypted password vault file from unauthorized access *on your own, secure device*.
* **Local-Only Protection**: Because SecureVault never connects to the internet, it eliminates network-based remote attack vectors.
* **Device Security Assumptions**: SecureVault assumes your operating system is secure. It cannot protect against active keyloggers or malware running with administrative privileges on a compromised OS.

---

## Verification & Auditing

SecureVault undergoes regular security audits and quality scans (`run_security_scans.bat` & `run_tests.bat`):

- **Automated Tests**: 100% passing `pytest` test suite covering AES-GCM cryptography, KDF derivation, DPAPI biometric secret handling, and storage deserialization.
- **Ruff**: Linter verification ensuring zero syntax or PEP 8 code smells.
- **MyPy**: Type checker verification ensuring strict type safety.
- **Bandit**: Security scanner ensuring zero high/medium security vulnerabilities.

Run all tests and security scans locally:

```cmd
run_security_scans.bat
run_tests.bat
```