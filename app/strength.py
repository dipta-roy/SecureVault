"""
Password strength estimator for SecureVault.
Calculates entropy and evaluates pattern vulnerabilities.
"""

import math
import string
from typing import List, Dict, Any


class PasswordStrengthEvaluator:
    """Evaluates password strength based on entropy, diversity, and common pattern detection."""
    
    COMMON_PATTERNS = [
        "123456", "password", "123456789", "12345678", "12345", "qwerty",
        "111111", "1234567", "dragon", "admin", "welcome", "login",
        "master", "securevault", "pass123", "abc123"
    ]
    
    @classmethod
    def calculate_entropy(cls, password: str) -> float:
        """Calculate password entropy in bits."""
        if not password:
            return 0.0
        
        charset_size = 0
        if any(c in string.ascii_lowercase for c in password):
            charset_size += 26
        if any(c in string.ascii_uppercase for c in password):
            charset_size += 26
        if any(c in string.digits for c in password):
            charset_size += 10
        if any(c in string.punctuation for c in password):
            charset_size += 32
        if any(ord(c) > 127 for c in password):
            charset_size += 128
        
        if charset_size == 0:
            return 0.0
        
        entropy = len(password) * math.log2(charset_size)
        
        # Penalize repeated characters
        unique_ratio = len(set(password)) / len(password)
        entropy *= unique_ratio
        
        return round(entropy, 2)
    
    @classmethod
    def evaluate(cls, password: str) -> Dict[str, Any]:
        """
        Evaluate password and return detailed assessment.
        
        Returns:
            Dict containing score (0-100), rating, entropy, and suggestions.
        """
        if not password:
            return {
                "score": 0,
                "rating": "Very Weak",
                "entropy": 0.0,
                "suggestions": ["Password cannot be empty."]
            }
        
        suggestions: List[str] = []
        lower_pass = password.lower()
        
        # Check against common pattern dictionary
        for pattern in cls.COMMON_PATTERNS:
            if pattern in lower_pass:
                suggestions.append(f"Avoid using common word or pattern '{pattern}'.")
        
        # Check length
        if len(password) < 12:
            suggestions.append("Increase length to at least 12 characters.")
        
        # Check character diversity
        if not any(c.isupper() for c in password):
            suggestions.append("Add uppercase letters.")
        if not any(c.islower() for c in password):
            suggestions.append("Add lowercase letters.")
        if not any(c.isdigit() for c in password):
            suggestions.append("Add numeric digits.")
        if not any(c in string.punctuation for c in password):
            suggestions.append("Add special symbols (e.g. !@#$).")
        
        entropy = cls.calculate_entropy(password)
        
        # Calculate overall score 0-100 based on entropy and length
        score = min(100, int((entropy / 80.0) * 100))
        if suggestions:
            score = min(score, 85 if len(password) >= 12 else 50)
        
        if score < 25:
            rating = "Very Weak"
        elif score < 50:
            rating = "Weak"
        elif score < 75:
            rating = "Fair"
        elif score < 90:
            rating = "Strong"
        else:
            rating = "Very Strong"
        
        return {
            "score": score,
            "rating": rating,
            "entropy": entropy,
            "suggestions": suggestions
        }
