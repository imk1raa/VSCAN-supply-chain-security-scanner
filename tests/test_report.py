from scanner.report_generator import calculate_overall_status


def test_all_safe_checks_give_safe():
    checks = {"cve_check": {"status": "SAFE"}, "license_check": {"status": "SAFE"}}
    assert calculate_overall_status(checks) == "SAFE"


def test_worst_status_wins():
    checks = {
        "typosquatting_check": {"status": "SUSPICIOUS"},
        "cve_check": {"status": "VULNERABLE"},
        "license_check": {"status": "WARNING"},
    }
    assert calculate_overall_status(checks) == "VULNERABLE"


def test_tampered_outranks_vulnerable():
    checks = {"cve_check": {"status": "VULNERABLE"}, "hash_check": {"status": "TAMPERED"}}
    assert calculate_overall_status(checks) == "TAMPERED"


def test_non_dict_results_are_ignored():
    checks = {"cve_check": {"status": "WARNING"}, "note": "not a check"}
    assert calculate_overall_status(checks) == "WARNING"
