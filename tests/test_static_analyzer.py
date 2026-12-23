from scanner.static_analyzer import analyze_code


def test_plain_code_is_safe():
    result = analyze_code("x = 1\ny = x + 2\n")
    assert result["status"] == "SAFE"
    assert result["findings"] == []


def test_environment_variable_into_os_system_is_flagged():
    code = "import os\ncmd = os.getenv('CMD')\nos.system(cmd)\n"
    result = analyze_code(code)
    assert result["status"] == "DANGEROUS"
    assert result["findings"]


def test_base64_decode_is_flagged():
    code = "import base64\npayload = base64.b64decode('aGVsbG8=')\n"
    assert analyze_code(code)["status"] == "DANGEROUS"


def test_syntax_error_is_reported():
    assert analyze_code("def broken(:\n")["status"] == "ERROR"
