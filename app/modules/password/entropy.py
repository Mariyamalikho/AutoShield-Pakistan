"""
Zero-knowledge password policy analyzer and entropy calculator.

Evaluates password strength, character diversity, Shannon entropy, and
predictable patterns (keyboard walks, sequences, repeats, dictionary roots,
and common leetspeak substitutions) purely in memory. Never stores, logs,
hashes for retention, or echoes back candidate password strings.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

_COMMON_WEAK_ROOTS: frozenset[str] = frozenset({
    "password", "passw0rd", "admin", "administrator", "root", "user",
    "guest", "default", "changeme", "welcome", "letmein", "login",
    "qwerty", "abc123", "iloveyou", "dragon", "master", "monkey",
    "sunshine", "princess", "football", "pakistan", "karachi", "lahore",
    "islamabad", "autoshield", "secret", "test", "demo", "office",
})

_KEYBOARD_ROWS: tuple[str, ...] = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
)

_LEET_MAP = str.maketrans({
    "@": "a",
    "4": "a",
    "8": "b",
    "3": "e",
    "1": "i",
    "!": "i",
    "0": "o",
    "$": "s",
    "5": "s",
    "7": "t",
    "+": "t",
})


def calculate_shannon_entropy(value: str) -> tuple[float, float]:
    """
    Calculate total Shannon entropy (bits) and per-character entropy.

    Returns ``(total_bits, bits_per_char)``.
    """
    if not value:
        return 0.0, 0.0
    length = len(value)
    counts = Counter(value)
    bits_per_char = -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )
    return round(bits_per_char * length, 2), round(bits_per_char, 2)


def calculate_pool_entropy(value: str) -> tuple[float, int, dict[str, bool]]:
    """
    Estimate theoretical brute-force search space bits from character classes.

    Returns ``(pool_bits, pool_size, class_flags)``.
    """
    has_lower = any(c.islower() for c in value)
    has_upper = any(c.isupper() for c in value)
    has_digit = any(c.isdigit() for c in value)
    has_symbol = any(not c.isalnum() for c in value)

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 33

    bits = len(value) * math.log2(pool_size) if value and pool_size > 0 else 0.0
    flags = {
        "lowercase": has_lower,
        "uppercase": has_upper,
        "digits": has_digit,
        "symbols": has_symbol,
    }
    return round(bits, 2), pool_size, flags


def _has_sequence(value: str, min_len: int = 4) -> bool:
    """Detect ascending or descending ASCII/alphanumeric sequences."""
    lower = value.lower()
    if len(lower) < min_len:
        return False

    asc_run = 1
    desc_run = 1
    for idx in range(1, len(lower)):
        prev_ord = ord(lower[idx - 1])
        curr_ord = ord(lower[idx])
        if lower[idx - 1].isalnum() and lower[idx].isalnum():
            if curr_ord == prev_ord + 1:
                asc_run += 1
            else:
                asc_run = 1
            if curr_ord == prev_ord - 1:
                desc_run += 1
            else:
                desc_run = 1
            if asc_run >= min_len or desc_run >= min_len:
                return True
        else:
            asc_run = 1
            desc_run = 1
    return False


def _has_keyboard_walk(value: str, min_len: int = 4) -> bool:
    """Detect adjacent QWERTY row walks forward or backward."""
    lower = value.lower()
    for row in _KEYBOARD_ROWS:
        rev = row[::-1]
        for i in range(len(row) - min_len + 1):
            if row[i:i + min_len] in lower or rev[i:i + min_len] in lower:
                return True
    return False


def _has_repeated_chars(value: str, min_run: int = 3) -> bool:
    """Detect repeated identical characters such as 'aaa' or '1111'."""
    return bool(re.search(rf"(.)\1{{{min_run - 1},}}", value))


def _matches_dictionary_or_leet(value: str) -> bool:
    """Detect common weak words directly or after leetspeak normalization."""
    lower = value.lower()
    normalized = lower.translate(_LEET_MAP)
    stripped_lower = re.sub(r"[^a-z]", "", lower)
    stripped_leet = re.sub(r"[^a-z]", "", normalized)

    for root in _COMMON_WEAK_ROOTS:
        if len(root) < 4:
            continue
        if (
            root in lower
            or root in normalized
            or root in stripped_lower
            or root in stripped_leet
        ):
            return True
    return False


def evaluate_password_ephemeral(candidate: str) -> dict[str, Any]:
    """
    Perform a zero-knowledge structural and policy assessment on *candidate*.

    The input string is evaluated ephemerally in RAM and is never included
    in the returned dictionary, logged, or saved to disk.
    """
    if not isinstance(candidate, str) or len(candidate) == 0:
        return {
            "length": 0,
            "classes": {"lowercase": False, "uppercase": False, "digits": False, "symbols": False},
            "diversity_count": 0,
            "pool_size": 0,
            "shannon_bits": 0.0,
            "bits_per_char": 0.0,
            "pool_bits": 0.0,
            "effective_bits": 0.0,
            "score_100": 0,
            "strength_label": "CRITICAL",
            "weaknesses": ["No password pattern supplied for evaluation."],
            "recommendations": [
                "Use a minimum of 12–16 characters (preferably a random multi-word passphrase).",
                "Enable Multi-Factor Authentication (MFA) on all accounts.",
            ],
        }

    length = len(candidate)
    shannon_bits, bits_per_char = calculate_shannon_entropy(candidate)
    pool_bits, pool_size, classes = calculate_pool_entropy(candidate)
    diversity_count = sum(1 for present in classes.values() if present)

    weaknesses: list[str] = []
    penalties = 0

    if length < 8:
        weaknesses.append("Length is under 8 characters — vulnerable to fast offline brute-force.")
        penalties += 40
    elif length < 12:
        weaknesses.append("Length is under 12 characters — below modern 12+ character policy baselines.")
        penalties += 18

    if diversity_count <= 1:
        weaknesses.append("Uses only a single character class; mix uppercase, lowercase, digits, and symbols.")
        penalties += 25
    elif diversity_count == 2:
        weaknesses.append("Uses only 2 character classes; adding more diversity raises search space.")
        penalties += 10

    has_seq = _has_sequence(candidate)
    if has_seq:
        weaknesses.append("Contains sequential characters (e.g., '1234' or 'abcd').")
        penalties += 18

    has_walk = _has_keyboard_walk(candidate)
    if has_walk:
        weaknesses.append("Contains predictable keyboard walk patterns (e.g., 'qwerty').")
        penalties += 18

    has_repeat = _has_repeated_chars(candidate)
    if has_repeat:
        weaknesses.append("Contains repeated identical characters (e.g., 'aaa' or '111').")
        penalties += 12

    has_dict = _matches_dictionary_or_leet(candidate)
    if has_dict:
        weaknesses.append("Matches a common dictionary root or predictable leetspeak substitution.")
        penalties += 28

    # Effective entropy blends Shannon/pool bits minus pattern predictability penalties
    raw_bits = min(pool_bits, max(shannon_bits * 1.4, pool_bits * 0.65))
    effective_bits = round(max(0.0, raw_bits - (penalties * 0.6)), 2)

    base_score = min(100, int((effective_bits / 75.0) * 100))
    score_100 = max(0, min(100, base_score - (penalties // 3)))

    if score_100 < 25 or length < 8:
        strength_label = "WEAK"
    elif score_100 < 50:
        strength_label = "FAIR"
    elif score_100 < 75:
        strength_label = "GOOD"
    else:
        strength_label = "STRONG"

    recommendations = [
        "Use unique 14+ character passphrases for every service via a trusted password manager.",
        "Enable phishing-resistant MFA (authenticator app or hardware key) wherever supported.",
        "Never reuse organizational credentials across personal or third-party websites.",
    ]
    if weaknesses:
        recommendations.insert(0, "Eliminate dictionary words, keyboard walks, and predictable character substitutions.")

    return {
        "length": length,
        "classes": classes,
        "diversity_count": diversity_count,
        "pool_size": pool_size,
        "shannon_bits": shannon_bits,
        "bits_per_char": bits_per_char,
        "pool_bits": pool_bits,
        "effective_bits": effective_bits,
        "score_100": score_100,
        "strength_label": strength_label,
        "weaknesses": weaknesses,
        "recommendations": recommendations,
    }
