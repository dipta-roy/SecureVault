"""
Biometric authentication support for the password manager.
Tries fingerprint authentication first, then falls back to PIN.

LEGAL NOTICE:
This module handles biometric authentication. It must only be used
for legitimate personal password management on devices you own or administer.
"""

import platform
import os
import base64
import json
import logging
import hashlib
import hmac
import subprocess
import shutil
import tempfile
import ctypes
from typing import Optional
from PyQt5.QtWidgets import QInputDialog, QLineEdit, QMessageBox, QApplication

from app.utils import _set_windows_file_permissions
from . import config

logger = logging.getLogger(__name__)

if platform.system() == 'Windows':
    try:
        import win32crypt  # type: ignore[import-untyped]
        WIN32CRYPT_AVAILABLE = True
    except ImportError:
        WIN32CRYPT_AVAILABLE = False
else:
    WIN32CRYPT_AVAILABLE = False


class WindowsHelloHelper:
    """Helper class for Windows Hello authentication using safer methods."""
    
    def __init__(self):
        self.has_biometric = self._check_biometric_available()
    
    def _check_biometric_available(self) -> bool:
        """Check if Windows Hello biometric is available."""
        try:
            wmic_path = shutil.which("wmic")
            if not wmic_path:
                return False

            result = subprocess.run(
                [wmic_path, "path", "Win32_Biometric", "get", "DeviceId"],
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            
            if result.returncode == 0 and "DeviceId" in result.stdout:
                lines = result.stdout.strip().split('\n')
                return len(lines) > 2  # Header + at least one device
            
            return False
            
        except FileNotFoundError:
            return False
        except Exception as e:
            logger.debug(f"Error checking biometric: {e}")
            return False
    
    def authenticate_with_hello(self) -> bool:
        """
        Try to authenticate using Windows Hello.
        Uses Windows Credential Provider UI.
        """
        try:
            # Create a simple C# script that uses Windows.Security.Credentials
            cs_code = '''
using System;
using System.Runtime.InteropServices;

class Program {
    [DllImport("user32.dll")]
    static extern IntPtr GetForegroundWindow();
    
    [DllImport("credui.dll", CharSet = CharSet.Unicode)]
    static extern int CredUIPromptForWindowsCredentials(
        IntPtr pUiInfo, uint dwAuthError, ref uint pulAuthPackage,
        IntPtr pvInAuthBuffer, uint ulInAuthBufferSize,
        out IntPtr ppvOutAuthBuffer, out uint pulOutAuthBufferSize,
        ref bool pfSave, uint dwFlags);
    
    [DllImport("ole32.dll")]
    static extern void CoTaskMemFree(IntPtr ptr);
    
    static void Main() {
        uint authPackage = 0;
        IntPtr outCredBuffer = IntPtr.Zero;
        uint outCredSize = 0;
        bool save = false;
        
        // Flags to request biometric
        uint flags = 0x00000001 | 0x00000200; // CREDUIWIN_GENERIC | CREDUIWIN_ENUMERATE_CURRENT_USER
        
        int result = CredUIPromptForWindowsCredentials(
            IntPtr.Zero, 0, ref authPackage,
            IntPtr.Zero, 0,
            out outCredBuffer, out outCredSize,
            ref save, flags);
        
        if (outCredBuffer != IntPtr.Zero)
            CoTaskMemFree(outCredBuffer);
        
        Environment.Exit(result == 0 ? 0 : 1);
    }
}
'''
            
            # Try to compile with csc.exe if available inside a private temporary directory
            csc_paths = config.WINDOWS_CSC_PATHS
            csc_exe = None
            for path in csc_paths:
                if os.path.exists(path):
                    csc_exe = path
                    break

            if csc_exe:
                with tempfile.TemporaryDirectory() as tmpdir:
                    cs_file = os.path.join(tmpdir, "hello_auth.cs")
                    exe_file = os.path.join(tmpdir, "hello_auth.exe")
                    with open(cs_file, "w", encoding="utf-8") as f:
                        f.write(cs_code)

                    compile_result = subprocess.run(
                        [csc_exe, "/out:" + exe_file, cs_file],
                        capture_output=True,
                        timeout=30,
                        creationflags=subprocess.CREATE_NO_WINDOW
                    )

                    if compile_result.returncode == 0 and os.path.exists(exe_file):
                        auth_result = subprocess.run(
                            [exe_file],
                            capture_output=True,
                            timeout=config.WINDOWS_HELLO_AUTH_TIMEOUT_SECONDS
                        )
                        return auth_result.returncode == 0

            # If compilation failed, try alternative method
            return self._try_runas_authentication()
            
        except Exception as e:
            logger.debug(f"Windows Hello authentication error: {e}")
            return False
    
    def _try_runas_authentication(self) -> bool:
        """Try authentication using RunAs (will trigger Windows Hello if available)."""
        try:
            # Use ctypes to call Windows API directly
            shell32 = ctypes.windll.shell32
            
            # ShellExecute with "runas" verb triggers UAC/Windows Hello
            result = shell32.ShellExecuteW(
                None,
                "runas",
                "cmd.exe",
                "/c exit",
                None,
                0  # SW_HIDE
            )
            
            # If result > 32, it succeeded
            return result > 32
            
        except Exception as e:
            logger.debug(f"RunAs authentication error: {e}")
            return False


class BiometricManager:
    """
    Biometric authentication manager that tries fingerprint first, then PIN.
    """
    
    def __init__(self):
        """Initialize the biometric manager."""
        self.system = platform.system()
        self._available = True
        self._stored_hash = None
        self._stored_salt = None
        self._windows_hello = None
        
        if self.system == "Windows":
            self._windows_hello = WindowsHelloHelper()
        
        self._load_auth_hash()
    
    def _load_auth_hash(self):
        """Load stored authentication hash and salt if they exist."""
        config_dir = os.path.join(os.path.expanduser("~"), config.CONFIG_DIR_NAME)
        auth_file = os.path.join(config_dir, config.BIOMETRIC_AUTH_FILE)
        
        if os.path.exists(auth_file):
            try:
                with open(auth_file, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    self._stored_hash = data.get('auth_hash')
                    self._stored_salt = base64.b64decode(data.get('auth_salt', ''))
            except Exception as e:
                logger.warning(f"Failed to load auth hash: {e}")
                self._stored_hash = None
                self._stored_salt = None
    def _save_auth_hash(self, password: str):
        """Save authentication hash and salt for PIN unlock."""
        config_dir = os.path.join(os.path.expanduser("~"), config.CONFIG_DIR_NAME)
        os.makedirs(config_dir, exist_ok=True)
        auth_file = os.path.join(config_dir, config.BIOMETRIC_AUTH_FILE)
        
        salt = os.urandom(config.SALT_SIZE)
        auth_hash = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            salt,
            config.KEY_DERIVATION_ITERATIONS
        )
        
        try:
            data = {
                'auth_hash': base64.b64encode(auth_hash).decode(),
                'auth_salt': base64.b64encode(salt).decode()
            }
            with open(auth_file, 'w') as f:
                json.dump(data, f)
            
            if platform.system() == 'Windows':
                if not _set_windows_file_permissions(auth_file):
                    QMessageBox.warning(
                        None,
                        "Permission Error",
                        "Failed to set secure file permissions for authentication data. Please try running the application as an administrator to ensure proper security."
                    )
            else:
                os.chmod(auth_file, 0o600)
                
            self._stored_hash = data['auth_hash']
            self._stored_salt = salt
        except Exception as e:
            logger.error(f"Error saving auth hash: {e}")

    def _authenticate_with_pin(self, reason: str) -> bool:
        """Authenticate using PIN dialog."""
        try:
            app = QApplication.instance()
            parent = None
            
            if isinstance(app, QApplication):
                for widget in app.topLevelWidgets():
                    if widget.isVisible() and widget.isActiveWindow():
                        parent = widget
                        break
            
            # Show PIN dialog
            pin_prompt = config.PIN_PROMPT_ENTER
            if not self._stored_hash:
                pin_prompt = config.PIN_PROMPT_SETUP
            
            password, ok = QInputDialog.getText(
                parent,
                "PIN Authentication",
                pin_prompt,
                QLineEdit.Password,
                ""
            )
            
            if ok and password:
                if self._stored_hash:
                    # Verify PIN
                    if self._verify_auth_password(password):
                        logger.info("PIN authentication successful")
                        return True
                    else:
                        QMessageBox.warning(
                            parent,
                            "Authentication Failed",
                            "Invalid PIN. Please try again."
                        )
                        return False
                else:
                    # First time - store the PIN hash
                    self._save_auth_hash(password)
                    logger.info("PIN set up successfully")
                    
                    QMessageBox.information(
                        parent,
                        "PIN Set Up",
                        "Your PIN has been set up successfully.\nYou can now use this PIN for quick authentication."
                    )
                    return True
            
            logger.info("PIN authentication cancelled")
            return False
            
        except Exception as e:
            logger.error(f"Error during PIN authentication: {e}")
            return False

    def _verify_auth_password(self, password: str) -> bool:
        """Verify if the entered password matches stored hash."""
        if not self._stored_hash or not self._stored_salt:
            return False
        
        auth_hash = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            self._stored_salt,
            config.KEY_DERIVATION_ITERATIONS
        )
        
        stored = base64.b64decode(self._stored_hash)
        return hmac.compare_digest(auth_hash, stored)
    
    def is_available(self) -> bool:
        """Check if biometric authentication is available."""
        return self._available
    
    def get_device_info(self) -> str:
        """Get information about the authentication method."""
        if self.system == "Windows":
            if self._windows_hello and self._windows_hello.has_biometric:
                return "Windows Hello Fingerprint + PIN"
            return "PIN Authentication"
        elif self.system == "Darwin":
            return "Touch ID + Password"
        elif self.system == "Linux":
            return "Fingerprint + Password"
        return "Password Authentication"
    
    def authenticate(self, reason: str) -> bool:
        """
        Perform authentication - try fingerprint first, then PIN.
        
        Args:
            reason: Reason for authentication
            
        Returns:
            True if authentication successful
        """
        logger.info(f"Starting authentication: {reason}")
        
        # Try biometric first if available
        if self.system == "Windows" and self._windows_hello and self._windows_hello.has_biometric:
            logger.info("Attempting Windows Hello fingerprint authentication...")
            
            # Show a message to the user
            app = QApplication.instance()
            parent = None
            
            if isinstance(app, QApplication):
                for widget in app.topLevelWidgets():
                    if widget.isVisible() and widget.isActiveWindow():
                        parent = widget
                        break
                
                # Show non-blocking message
                msg = QMessageBox(parent)
                msg.setWindowTitle("Fingerprint Authentication")
                msg.setText(reason)
                msg.setInformativeText("Please use your fingerprint to authenticate.\n\nIf fingerprint fails, you'll be prompted for PIN.")
                msg.setStandardButtons(QMessageBox.NoButton)
                msg.show()
                
                # Process events to show the message
                app.processEvents()
                
                # Try fingerprint authentication
                fingerprint_success = self._windows_hello.authenticate_with_hello()
                
                # Close the message
                msg.close()
                
                if fingerprint_success:
                    logger.info("Fingerprint authentication successful")
                    return True
                else:
                    logger.info("Fingerprint authentication failed, falling back to PIN")
        
        # Fall back to PIN authentication
        return self._authenticate_with_pin(reason)

    def change_pin(self) -> bool:
        """Allow the user to change their PIN after verifying the current PIN."""
        app = QApplication.instance()
        parent = None

        if isinstance(app, QApplication):
            for widget in app.topLevelWidgets():
                if widget.isVisible() and widget.isActiveWindow():
                    parent = widget
                    break

        if self._stored_hash:
            current_pin, ok = QInputDialog.getText(
                parent,
                "Verify Current PIN",
                "Enter your current PIN:",
                QLineEdit.Password,
                ""
            )
            if not ok or not current_pin or not self._verify_auth_password(current_pin):
                QMessageBox.warning(
                    parent,
                    "Authentication Failed",
                    "Current PIN is incorrect."
                )
                return False

        new_pin, ok = QInputDialog.getText(
            parent,
            "Change PIN",
            "Enter your new PIN:",
            QLineEdit.Password,
            ""
        )

        if ok and new_pin:
            self._save_auth_hash(new_pin)
            QMessageBox.information(
                parent,
                "PIN Changed",
                "Your PIN has been successfully changed."
            )
            return True
        
        QMessageBox.warning(
            parent,
            "PIN Change Cancelled",
            "PIN change cancelled."
        )
        return False

    def store_secret(self, key: str, secret: str) -> bool:
        """Store a secret protected by authentication (using DPAPI encryption on Windows)."""
        config_dir = os.path.join(os.path.expanduser("~"), config.CONFIG_DIR_NAME)
        os.makedirs(config_dir, exist_ok=True)
        secrets_file = os.path.join(config_dir, config.BIOMETRIC_SECRETS_FILE)
        
        try:
            data = {}
            if os.path.exists(secrets_file):
                try:
                    with open(secrets_file, 'r') as f:
                        data = json.load(f)
                except Exception:
                    data = {}
            
            if WIN32CRYPT_AVAILABLE:
                encrypted_bytes = win32crypt.CryptProtectData(secret.encode('utf-8'), "SecureVault Biometric Secret", None, None, None, 0)
                data[key] = "DPAPI:" + base64.b64encode(encrypted_bytes).decode('utf-8')
            else:
                try:
                    import keyring
                    keyring.set_password(config.APP_NAME, key, secret)
                    data[key] = "KEYRING:"
                except Exception as ke:
                    logger.error(f"Secure storage unavailable (no DPAPI or keyring): {ke}")
                    return False
            
            with open(secrets_file, 'w') as f:
                json.dump(data, f)
            
            if platform.system() == 'Windows':
                if not _set_windows_file_permissions(secrets_file):
                    logger.warning(f"Failed to set secure file permissions for biometric secrets: {secrets_file}")
            else:
                os.chmod(secrets_file, 0o600)
            
            logger.info(f"Secret stored securely: {key}")
            return True
            
        except Exception as e:
            logger.error(f"Error storing secret: {e}")
            return False
    
    def retrieve_secret(self, key: str) -> Optional[str]:
        """Retrieve a secret protected by authentication, supporting legacy formats."""
        config_dir = os.path.join(os.path.expanduser("~"), config.CONFIG_DIR_NAME)
        secrets_file = os.path.join(config_dir, config.BIOMETRIC_SECRETS_FILE)
        
        if not os.path.exists(secrets_file):
            return None
        
        try:
            with open(secrets_file, 'r') as f:
                data = json.load(f)
            
            if key not in data:
                return None

            val = data[key]
            if val.startswith("DPAPI:"):
                if WIN32CRYPT_AVAILABLE:
                    enc_data = base64.b64decode(val[6:])
                    _, decrypted_bytes = win32crypt.CryptUnprotectData(enc_data, None, None, None, 0)
                    return decrypted_bytes.decode('utf-8')
                else:
                    logger.error("DPAPI secret stored but win32crypt unavailable")
                    return None
            elif val == "KEYRING:":
                try:
                    import keyring
                    return keyring.get_password(config.APP_NAME, key)
                except Exception as ke:
                    logger.error(f"Failed to retrieve secret from keyring: {ke}")
                    return None
            elif val.startswith("RAW:"):
                return base64.b64decode(val[4:]).decode('utf-8')
            else:
                # Legacy unencrypted Base64 secret - decode & auto-upgrade to DPAPI
                try:
                    decoded = base64.b64decode(val).decode('utf-8')
                    # Migrate legacy format to new encrypted format
                    self.store_secret(key, decoded)
                    return decoded
                except Exception:
                    return None
                
        except Exception as e:
            logger.error(f"Error retrieving secret: {e}")
        
        return None
    
    def delete_secret(self, key: str) -> bool:
        """Delete a stored secret."""
        config_dir = os.path.join(os.path.expanduser("~"), config.CONFIG_DIR_NAME)
        secrets_file = os.path.join(config_dir, config.BIOMETRIC_SECRETS_FILE)
        
        if not os.path.exists(secrets_file):
            return True
        
        try:
            with open(secrets_file, 'r') as f:
                data = json.load(f)
            
            if key in data:
                if data[key] == "KEYRING:":
                    try:
                        import keyring
                        keyring.delete_password(config.APP_NAME, key)
                    except Exception:
                        pass
                del data[key]
                
                with open(secrets_file, 'w') as f:
                    json.dump(data, f)
                
                logger.info(f"Secret deleted: {key}")
            
            return True
            
        except Exception as e:
            logger.error(f"Error deleting secret: {e}")
            return False
