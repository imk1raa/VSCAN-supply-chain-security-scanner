from main import parse_requirements


def test_parses_pinned_and_unpinned_lines(tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text(
        "# comment\n"
        "--index-url https://pypi.org/simple\n"
        "\n"
        "requests==2.31.0\n"
        "flask>=2.0\n",
        encoding="utf-8",
    )
    assert parse_requirements(str(req)) == [
        {"name": "requests", "version": "2.31.0"},
        {"name": "flask", "version": "latest"},
    ]
