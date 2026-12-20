import getpass
import string


def check_length(pw):
    """Score password based on length."""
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


def evaluate_password(pw):
    """Combine all checks into a score, rating, and list of tips."""
    checks = [
        check_length(pw),
        check_lowercase(pw),
        check_uppercase(pw),
        check_digits(pw),
        check_symbols(pw),
    ]

    total_score = sum(score for score, _ in checks)
    tips = [tip for _, tip in checks if tip is not None]

    # Map total score (max 6) to Weak / Medium / Strong
    if total_score <= 2:
        rating = "Weak"
    elif total_score <= 4:
        rating = "Medium"
    else:
        rating = "Strong"

    return total_score, rating, tips


def main():
    print("=== PassGuard: Password Strength Checker ===")
    print("Note: Input is hidden for your security.\n")

    # getpass hides the password while typing
    password = getpass.getpass("Enter a password to check: ")

    if not password:
        print("\nNo password entered. Please try again.")
        return

    score, rating, tips = evaluate_password(password)

    print(f"\nScore: {score}/6")
    print(f"Strength: {rating}")

    if tips:
        print("\nTips to improve:")
        for tip in tips:
            print(f" - {tip}")
    else:
        print("\nGreat job! Your password meets all strength rules.")


if __name__ == "__main__":
    main()