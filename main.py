################################################################################
# קובץ: main.py
# תיאור: נקודת הכניסה הראשית של הסורק.
#         קורא קובץ requirements.txt או סורק ספריות מותקנות,
#         מריץ את כל 9 בדיקות האבטחה על כל ספרייה,
#         ומייצר דוח JSON מלא כולל SBOM בפורמטים CycloneDX ו-SPDX.
################################################################################

import json
import sys
from importlib.metadata import distributions

from scanner.vulnerability_scanner   import check_vulnerabilities
from scanner.typosquatting_detector  import check_typosquatting
from scanner.hash_checker            import download_and_verify
from scanner.static_analyzer         import download_and_analyze
from scanner.package_age_checker     import check_package_age
from scanner.dependency_checker      import check_transitive_dependencies
from scanner.url_checker             import check_urls
from scanner.maintainer_checker      import check_maintainer
from scanner.license_checker         import check_license
from scanner.report_generator        import (calculate_overall_status,
                                      generate_report,
                                      save_report,
                                      save_sbom_cyclonedx,
                                      save_sbom_spdx,
                                      print_summary)


################################################################################
# מחזירה רשימה של כל הספריות המותקנות בסביבת Python הנוכחית,
# כולל שם וגרסה של כל ספרייה.
################################################################################
def get_installed_packages():
    packages = []
    for dist in distributions():
        packages.append({
            "name":    dist.metadata["Name"],
            "version": dist.version
        })
    return packages


################################################################################
# קוראת קובץ requirements.txt ומחלצת ממנו את שמות הספריות
# והגרסאות המבוקשות. שורות ריקות, הערות ואפשרויות מיוחדות מדולגות.
# ספרייה ללא גרסה מסומנת כ-"latest" לצורך שליפה מאוחרת מ-PyPI.
################################################################################
def parse_requirements(filepath):
    packages = []
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("-"):
                    continue
                if "==" in line:
                    name, version = line.split("==", 1)
                    packages.append({
                        "name":    name.strip(),
                        "version": version.strip()
                    })
                else:
                    packages.append({
                        "name":    line.split(">=")[0].split(">")[0].strip(),
                        "version": "latest"
                    })
    except FileNotFoundError:
        sys.exit(1)
    return packages


################################################################################
# שולפת את הגרסה העדכנית ביותר של ספרייה נתונה מ-PyPI API.
# משמשת כאשר קובץ requirements.txt אינו מציין גרסה מפורשת.
################################################################################
def get_latest_version(package_name):
    import requests
    try:
        r = requests.get(f"https://pypi.org/pypi/{package_name}/json", timeout=10)
        return r.json().get("info", {}).get("version", "unknown")
    except Exception:
        return "unknown"


################################################################################
# מריצה את כל 9 בדיקות האבטחה על ספרייה יחידה ומחזירה
# מילון מלא עם תוצאות כל בדיקה וסטטוס כולל.
# הבדיקות: CVE, Typosquatting, Hash, ניתוח סטטי, גיל,
# תלויות, URL, Maintainer, רישיון.
################################################################################
def scan_package(name, version, requirements_content=""):
    print(f"  Scanning : {name}=={version}")

    if version == "latest":
        version = get_latest_version(name)

    checks = {}

    print(f"     [1/9] CVE Check...")
    checks["cve_check"] = check_vulnerabilities(name, version)

    print(f"     [2/9] Typosquatting...")
    checks["typosquatting_check"] = check_typosquatting(name)

    print(f"     [3/9] Hash Check...")
    checks["hash_check"] = download_and_verify(name, version)

    print(f"     [4/9] Static Analysis (SAST + Taint)...")
    checks["static_analysis"] = download_and_analyze(name, version)

    print(f"     [5/9] Package Age...")
    checks["package_age"] = check_package_age(name, version)

    print(f"     [6/9] Transitive Dependencies...")
    checks["dependency_check"] = check_transitive_dependencies(name, version)

    print(f"     [7/9] URL Check...")
    checks["url_check"] = check_urls(requirements_content)

    print(f"     [8/9] Maintainer Check...")
    checks["maintainer_check"] = check_maintainer(name, version)

    print(f"     [9/9] License Check...")
    checks["license_check"] = check_license(name, version)

    overall = calculate_overall_status(checks)

    return {
        "package":        name,
        "version":        version,
        "overall_status": overall,
        **checks
    }


################################################################################
# הפונקציה הראשית של התוכנית.
# קובעת את מקור הסריקה (קובץ requirements.txt, קובץ מותאם, או ספריות מותקנות),
# מריצה את הסריקה על כל ספרייה, מייצרת דוח ושומרת קבצי SBOM.
################################################################################
def main():
    print("\nKira's Vulnerability Scanner")
    print("="*40)

    if len(sys.argv) > 1:
        source = sys.argv[1]
        if source == "--installed":
            print(" Scanning installed packages...")
            packages = get_installed_packages()
            file_scanned = "installed packages"
            requirements_content = ""
        else:
            print(f"Reading: {source}")
            packages = parse_requirements(source)
            file_scanned = source
            with open(source, "r", encoding="utf-8") as f:
                requirements_content = f.read()
    else:
        print(" Reading requirements.txt...")
        packages = parse_requirements("requirements.txt")
        file_scanned = "requirements.txt"
        with open("requirements.txt", "r", encoding="utf-8") as f:
            requirements_content = f.read()

    print(f"Found {len(packages)} packages to scan\n")

    results = []
    for i, pkg in enumerate(packages, 1):
        print(f"[{i}/{len(packages)}]", end=" ")
        result = scan_package(
            pkg["name"],
            pkg["version"],
            requirements_content
        )
        results.append(result)
        print()

    report = generate_report(results, file_scanned)
    print_summary(report)
    save_report(report)
    save_sbom_cyclonedx(results, file_scanned)
    save_sbom_spdx(results, file_scanned)

    return report


if __name__ == "__main__":
    main()
