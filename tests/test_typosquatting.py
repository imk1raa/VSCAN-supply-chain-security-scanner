from scanner.typosquatting_detector import (
    assess_risk,
    check_typosquatting,
    levenshtein_distance,
)


def test_levenshtein_identical_names():
    assert levenshtein_distance("requests", "requests") == 0


def test_levenshtein_is_case_insensitive():
    assert levenshtein_distance("Requests", "requests") == 0


def test_levenshtein_one_missing_letter():
    assert levenshtein_distance("reqests", "requests") == 1


def test_levenshtein_swapped_letters():
    assert levenshtein_distance("reqeusts", "requests") == 2


def test_assess_risk_levels():
    assert assess_risk(0) == "SAFE"
    assert assess_risk(1) == "HIGH"
    assert assess_risk(2) == "MEDIUM"
    assert assess_risk(3) == "LOW"
    assert assess_risk(4) == "LOW"
    assert assess_risk(5) == "SAFE"


def test_known_package_is_safe():
    result = check_typosquatting("requests")
    assert result["status"] == "SAFE"
    assert result["risk_level"] == "NONE"


def test_one_letter_off_is_suspicious():
    result = check_typosquatting("reqests")
    assert result["status"] == "SUSPICIOUS"
    assert result["risk_level"] == "HIGH"
    assert result["distance"] == 1
