"""
Unit tests for app/strength.py
"""

from app.strength import PasswordStrengthEvaluator


def test_strength_evaluator():
    # Weak password
    res_weak = PasswordStrengthEvaluator.evaluate("123456")
    assert res_weak["score"] < 40
    assert res_weak["rating"] in ["Very Weak", "Weak"]
    assert len(res_weak["suggestions"]) > 0

    # Strong password
    res_strong = PasswordStrengthEvaluator.evaluate("K9#mQ!2vL@9xP$7w")
    assert res_strong["score"] >= 80
    assert res_strong["rating"] in ["Strong", "Very Strong"]
    assert res_strong["entropy"] > 60
