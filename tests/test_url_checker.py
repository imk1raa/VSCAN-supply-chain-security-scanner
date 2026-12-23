from scanner.url_checker import check_domain, check_urls, extract_urls


def test_extract_urls_finds_index_url():
    content = "--index-url https://pypi.org/simple\nrequests==2.31.0\n"
    assert extract_urls(content) == ["https://pypi.org/simple"]


def test_official_domain_is_safe():
    assert check_domain("https://pypi.org/simple")[0] == "SAFE"


def test_known_fake_mirror_is_dangerous():
    assert check_domain("https://pypi-mirror.org/simple")[0] == "DANGEROUS"


def test_unknown_domain_is_warning():
    assert check_domain("https://example.com/simple")[0] == "WARNING"


def test_requirements_without_urls_are_safe():
    result = check_urls("requests==2.31.0\n")
    assert result["status"] == "SAFE"
    assert result["findings"] == []


def test_requirements_with_fake_mirror_are_dangerous():
    result = check_urls("--index-url https://pypi-mirror.org/simple\nflask==1.0\n")
    assert result["status"] == "DANGEROUS"
    assert len(result["findings"]) == 1
