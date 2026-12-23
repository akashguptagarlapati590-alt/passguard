import getpass
import math
import re
import string
from pathlib import Path


def check_length(pw):
    """Score password based on length (Week 1 baseline)."""
    if len(pw) >= 12:
        return 2, None
    elif len(pw) >= 8:
        return 1, "Consider making your password at least 12 characters long."
    return 0, "Password is too short. Use at least 8–12 characters."


def check_lowercase(pw):
    if any(c.islower() for c in pw):
        return 1, None
    return 0, "Add at least one lowercase letter."


def check_uppercase(pw):
    if any(c.isupper() for c in pw):
        return 1, None
    return 0, "Add at least one uppercase letter."


def check_digits(pw):
    if any(c.isdigit() for c in pw):
        return 1, None
    return 0, "Add at least one digit (0-9)."


def check_symbols(pw):
    if any(c in string.punctuation for c in pw):
        return 1, None
    return 0, "Add at least one symbol (e.g., !, @, #, $)."


def calculate_entropy(pw):
    """Estimate password entropy in bits using length * log2(pool_size)."""
    if not pw:
        return 0.0

    pool_size = 0
    if any(c.islower() for c in pw):
        pool_size += 26
    if any(c.isupper() for c in pw):
        pool_size += 26
    if any(c.isdigit() for c in pw):
        pool_size += 10
    if any(c in string.punctuation for c in pw):
        pool_size += len(string.punctuation)
    if any(not c.isalnum() and c not in string.punctuation for c in pw):
        pool_size += 32

    if pool_size == 0:
        return 0.0

    return round(len(pw) * math.log2(pool_size), 2)


def load_common_passwords(filepath="common.txt"):
    """Load lowercase common passwords/words from a text file."""
    path = Path(filepath)
    if not path.exists():
        return set()

    entries = set()
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        cleaned = line.strip().lower()
        if cleaned and not cleaned.startswith("#"):
            entries.add(cleaned)
    return entries


def check_common_password(pw, common_passwords=None):
    """Check exact and stripped-suffix matches against common.txt."""
    if common_passwords is None:
        common_passwords = load_common_passwords()

    lowered = pw.lower()
    stripped = re.sub(r"[\d\W_]+$", "", lowered)

    exact_match = lowered in common_passwords
    base_match = bool(stripped and stripped != lowered and stripped in common_passwords)

    if exact_match:
        return True, "Password matches a known common password; choose something unique."
    if base_match:
        return True, f"Password uses a common base word ('{stripped}') with extra characters."
    return False, None


def detect_patterns(pw):
    """Detect keyboard sequences, repeated runs, and 4-digit years."""
    findings = []
    lowered = pw.lower()

    keyboard_sequences = [
        "qwerty",
        "asdf",
        "zxcv",
        "1234",
        "2345",
        "3456",
        "4567",
        "5678",
        "6789",
        "abcd",
    ]
    if any(seq in lowered for seq in keyboard_sequences):
        findings.append(("keyboard", "Avoid sequential or keyboard-walk patterns (e.g., qwerty, 1234)."))

    if re.search(r"(.)\1{2,}", pw):
        findings.append(("repeat", "Avoid repeating the same character 3 or more times in a row."))

    if re.search(r"(19\d{2}|20\d{2})", pw):
        findings.append(("year", "Avoid embedding predictable years (e.g., 2024) in your password."))

    return findings


def estimate_crack_time(entropy_bits, guesses_per_second=1e9):
    """Estimate offline crack time in plain English from entropy bits."""
    if entropy_bits <= 0:
        return "instant"

    seconds = (2 ** entropy_bits) / guesses_per_second

    if seconds < 1:
        return "less than a second"
    if seconds < 60:
        return f"about {int(round(seconds))} seconds"
    if seconds < 3600:
        minutes = seconds / 60
        return f"about {minutes:.1f} minutes"
    if seconds < 86400:
        hours = seconds / 3600
        return f"about {hours:.1f} hours"
    if seconds < 31536000:
        days = seconds / 86400
        return f"about {days:.1f} days"

    years = seconds / 31536000
    if years < 1000:
        return f"about {years:.1f} years"
    return "centuries"


def evaluate_password(pw, common_passwords=None):
    """Evaluate password using Week 1 rules plus Week 2 entropy & pattern penalties."""
    checks = [
        check_length(pw),
        check_lowercase(pw),
        check_uppercase(pw),
        check_digits(pw),
        check_symbols(pw),
    ]

    score = sum(s for s, _ in checks)
    tips = [tip for _, tip in checks if tip is not None]

    # Week 1 baseline rating
    if score <= 2:
        rating = "Weak"
    elif score <= 4:
        rating = "Medium"
    else:
        rating = "Strong"

    entropy_bits = calculate_entropy(pw)
    crack_time = estimate_crack_time(entropy_bits)

    is_common, common_tip = check_common_password(pw, common_passwords)
    patterns = detect_patterns(pw)
    pattern_tags = [tag for tag, _ in patterns]

    if common_tip:
        tips.append(common_tip)
    for _, pattern_tip in patterns:
        tips.append(pattern_tip)

    # Apply Week 2 rating penalties without changing Week 1 score
    if is_common:
        rating = "Weak"
    elif patterns:
        if rating == "Strong":
            rating = "Medium"
        elif any(tag in {"keyboard", "year"} for tag in pattern_tags) and score <= 3:
            rating = "Weak"

    return {
        "score": score,
        "rating": rating,
        "entropy_bits": entropy_bits,
        "crack_time": crack_time,
        "is_common": is_common,
        "patterns": pattern_tags,
        "tips": tips,
    }


def main():
    print("=== PassGuard: Password Strength & Breach Checker (Week 2) ===")
    print("Note: Input is hidden for your security.\n")

    password = getpass.getpass("Enter a password to check: ")
    if not password:
        print("\nNo password entered. Please try again.")
        return

    common_passwords = load_common_passwords()
    result = evaluate_password(password, common_passwords)

    print(f"\nScore: {result['score']}/6")
    print(f"Strength: {result['rating']}")
    print(f"Estimated Entropy: {result['entropy_bits']} bits")
    print(f"Estimated Crack Time (1B guesses/s): {result['crack_time']}")

    if result["patterns"]:
        print(f"Detected Patterns: {', '.join(result['patterns'])}")

    if result["tips"]:
        print("\nTips to improve:")
        for tip in result["tips"]:
            print(f" - {tip}")
    else:
        print("\nGreat job! Your password meets all strength rules.")


if __name__ == "__main__":
    main()