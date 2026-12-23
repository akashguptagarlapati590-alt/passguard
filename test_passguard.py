import passguard


def test_week1_abc123_remains_weak():
    result = passguard.evaluate_password("abc123", common_passwords=set())
    assert result["score"] == 2
    assert result["rating"] == "Weak"


def test_week1_mypass123_remains_medium():
    result = passguard.evaluate_password("MyPass123", common_passwords=set())
    assert result["score"] == 4
    assert result["rating"] == "Medium"


def test_week1_strong_password_baseline():
    result = passguard.evaluate_password("MyStr0ng!Pass", common_passwords=set())
    assert result["score"] == 6
    assert result["rating"] == "Strong"


def test_password2024_flagged_for_common_word_and_year():
    common = {"password"}
    result = passguard.evaluate_password("Password2024!", common_passwords=common)
    assert result["is_common"] is True
    assert "year" in result["patterns"]
    assert result["rating"] == "Weak"
    assert any("common" in tip.lower() for tip in result["tips"])
    assert any("year" in tip.lower() for tip in result["tips"])


def test_common_txt_exact_match_forces_weak():
    common = passguard.load_common_passwords("common.txt")
    sample = next(iter(common)) if common else "qwerty"
    result = passguard.evaluate_password(sample, common_passwords=common or {"qwerty"})
    assert result["is_common"] is True
    assert result["rating"] == "Weak"


def test_keyboard_sequence_triggers_tip():
    result = passguard.evaluate_password("Asdfgh123!", common_passwords=set())
    assert "keyboard" in result["patterns"]
    assert any(
        "keyboard" in tip.lower() or "sequential" in tip.lower()
        for tip in result["tips"]
    )


def test_repeated_characters_triggers_tip():
    result = passguard.evaluate_password("aaaPass!1234", common_passwords=set())
    assert "repeat" in result["patterns"]
    assert any("repeat" in tip.lower() for tip in result["tips"])


def test_entropy_scales_and_crack_time_formats():
    low_entropy = passguard.calculate_entropy("abc")
    high_entropy = passguard.calculate_entropy("R9$mK2!vL7@xQ4#z")
    assert 0 < low_entropy < high_entropy
    assert isinstance(passguard.estimate_crack_time(high_entropy), str)
    assert passguard.estimate_crack_time(0) == "instant"