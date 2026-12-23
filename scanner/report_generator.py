################################################################################
# קובץ: report_generator.py
# תיאור: מודול יצירת הדוחות של הסורק.
#         אחראי על: חישוב הסטטוס הכולל לכל ספרייה לפי הבדיקה החמורה ביותר,
#         יצירת דוח JSON מסכם, הדפסת סיכום לטרמינל,
#         ויצירת קבצי SBOM בפורמטים CycloneDX 1.4 ו-SPDX 2.3.
################################################################################

import json
from datetime import datetime

# סדר עדיפויות לחישוב הסטטוס הכולל — גבוה יותר = חמור יותר
STATUS_PRIORITY = {
    "DANGEROUS":  5,
    "TAMPERED":   4,
    "VULNERABLE": 3,
    "WARNING":    2,
    "SUSPICIOUS": 1,
    "SAFE":       0,
    "UNKNOWN":    0,
    "ERROR":      0
}


################################################################################
# מחשבת את הסטטוס הכולל של ספרייה על סמך תוצאות כל 9 הבדיקות.
# עוברת על כל בדיקה ובוחרת את הסטטוס החמור ביותר לפי טבלת העדיפויות.
################################################################################
def calculate_overall_status(checks):
    worst          = "SAFE"
    worst_priority = 0

    for check_result in checks.values():
        if isinstance(check_result, dict):
            status   = check_result.get("status", "SAFE")
            priority = STATUS_PRIORITY.get(status, 0)
            if priority > worst_priority:
                worst_priority = priority
                worst          = status

    return worst


################################################################################
# מייצרת דוח JSON מלא הכולל מטא-דאטה של הסריקה
# (תאריך, קובץ שנסרק, מספר ספריות, סיכום סטטוסים)
# ורשימת תוצאות מפורטת לכל ספרייה.
################################################################################
def generate_report(results, file_scanned="requirements.txt"):
    total_issues = sum(
        1 for r in results
        if r.get("overall_status") not in ("SAFE", "UNKNOWN", "ERROR")
    )

    status_summary = {
        "DANGEROUS":  0,
        "TAMPERED":   0,
        "VULNERABLE": 0,
        "WARNING":    0,
        "SUSPICIOUS": 0,
        "SAFE":       0
    }
    for r in results:
        s = r.get("overall_status", "SAFE")
        if s in status_summary:
            status_summary[s] += 1

    report = {
        "scan_metadata": {
            "scan_date":          datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "file_scanned":       file_scanned,
            "total_packages":     len(results),
            "total_issues_found": total_issues,
            "status_summary":     status_summary
        },
        "results": results
    }

    return report


################################################################################
# שומרת את הדוח כקובץ JSON עם חותמת זמן בשם הקובץ.
# אם לא מצוין נתיב פלט, נוצר שם קובץ אוטומטי עם תאריך ושעה.
################################################################################
def save_report(report, output_path=None):
    if output_path is None:
        timestamp   = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = f"scan_report_{timestamp}.json"
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"Report saved: {output_path}")


################################################################################
# מדפיסה סיכום קריא לטרמינל הכולל מטא-דאטה של הסריקה
# ורשימת ספריות עם סטטוס כולל ופירוט בעיות שנמצאו.
################################################################################
def print_summary(report):
    meta    = report["scan_metadata"]
    results = report["results"]

    print("\n" + "="*60)
    print("       SUPPLY CHAIN SECURITY SCANNER")
    print("="*60)
    print(f"  scan date:   {meta['scan_date']}")
    print(f"  file scanned:     {meta['file_scanned']}")
    print(f"  total packages:  {meta['total_packages']}")
    print(f"  total issues found:   {meta['total_issues_found']}")
    print("="*60)

    icons = {
        "DANGEROUS":  "[DANGEROUS]",
        "TAMPERED":   "[TAMPERED]",
        "VULNERABLE": "[VULNERABLE]",
        "WARNING":    "[WARNING]",
        "SUSPICIOUS": "[SUSPICIOUS]",
        "SAFE":       "[SAFE]"
    }

    checks_labels = {
        "cve_check":           "CVE",
        "typosquatting_check": "Typosquatting",
        "hash_check":          "Hash",
        "static_analysis":     "Static Analysis",
        "package_age":         "Package Age",
        "dependency_check":    "Dependencies",
        "url_check":           "URL Check",
        "maintainer_check":    "Maintainer",
        "license_check":       "License"
    }

    for result in results:
        pkg    = result["package"]
        ver    = result["version"]
        status = result["overall_status"]
        icon   = icons.get(status, "[UNKNOWN]")

        print(f"\n  {icon} {pkg}=={ver}  [{status}]")

        for key, label in checks_labels.items():
            check = result.get(key, {})
            s     = check.get("status", "SAFE")
            if s not in ("SAFE", "VERIFIED", "ERROR", "UNKNOWN"):
                print(f"      -> {label}: {s}")

    print("\n" + "="*60)


################################################################################
# מייצרת SBOM בפורמט CycloneDX 1.4.
# כוללת: רכיבים (components) עם purl, רישיון ו-hash לכל ספרייה,
# ורשימת פגיעויות (vulnerabilities) עם CVE ID, חומרה ותיאור.
################################################################################
def generate_cyclonedx(results, file_scanned="requirements.txt"):
    components      = []
    vulnerabilities = []

    for r in results:
        component = {
            "type":     "library",
            "name":     r["package"],
            "version":  r["version"],
            "purl":     f"pkg:pypi/{r['package']}@{r['version']}",
            "licenses": [],
            "hashes":   []
        }

        license_info = r.get("license_check", {})
        if license_info.get("license"):
            component["licenses"].append({
                "license": {"name": license_info["license"]}
            })

        hash_info = r.get("hash_check", {})
        if hash_info.get("official_hash"):
            component["hashes"].append({
                "alg":     "SHA-256",
                "content": hash_info["official_hash"]
            })

        components.append(component)

        cve_info = r.get("cve_check", {})
        for finding in cve_info.get("findings", []):
            vulnerabilities.append({
                "id":          finding.get("cve_id", ""),
                "source":      {"name": "NVD", "url": finding.get("link", "")},
                "ratings":     [{"severity": finding.get("severity", "unknown").lower()}],
                "description": finding.get("description", ""),
                "affects":     [{"ref": f"pkg:pypi/{r['package']}@{r['version']}"}]
            })

    return {
        "bomFormat":   "CycloneDX",
        "specVersion": "1.4",
        "version":     1,
        "metadata": {
            "timestamp": datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{
                "vendor":  "Supply Chain Scanner",
                "name":    "supply-chain-scanner",
                "version": "1.0.0"
            }],
            "component": {"type": "application", "name": file_scanned}
        },
        "components":      components,
        "vulnerabilities": vulnerabilities
    }


################################################################################
# מייצרת SBOM בפורמט SPDX 2.3.
# כוללת: רשומת מסמך, רשימת חבילות עם מידע רישיון ו-hash,
# וקשרי DESCRIBES המקשרים את המסמך לכל רכיב.
################################################################################
def generate_spdx(results, file_scanned="requirements.txt"):
    packages      = []
    relationships = []
    doc_name = file_scanned.replace(".", "-").replace(" ", "-")

    for i, r in enumerate(results):
        spdx_id      = f"SPDXRef-Package-{i+1}"
        license_info = r.get("license_check", {})

        pkg = {
            "SPDXID":           spdx_id,
            "name":             r["package"],
            "versionInfo":      r["version"],
            "downloadLocation": (
                f"https://pypi.org/project/{r['package']}/{r['version']}/"
            ),
            "filesAnalyzed":    False,
            "licenseConcluded": license_info.get("license", "NOASSERTION"),
            "licenseDeclared":  license_info.get("license", "NOASSERTION"),
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType":     "purl",
                "referenceLocator":  f"pkg:pypi/{r['package']}@{r['version']}"
            }]
        }

        hash_info = r.get("hash_check", {})
        if hash_info.get("official_hash"):
            pkg["checksums"] = [{
                "algorithm":     "SHA256",
                "checksumValue": hash_info["official_hash"]
            }]

        packages.append(pkg)
        relationships.append({
            "spdxElementId":        f"SPDXRef-{doc_name}",
            "relationshipType":     "DESCRIBES",
            "relatedSpdxElement":   spdx_id
        })

    return {
        "SPDXID":       "SPDXRef-DOCUMENT",
        "spdxVersion":  "SPDX-2.3",
        "creationInfo": {
            "created":  datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": ["Tool: supply-chain-scanner-1.0.0"]
        },
        "name":              doc_name,
        "dataLicense":       "CC0-1.0",
        "documentNamespace": f"https://supply-chain-scanner/{doc_name}",
        "packages":          packages,
        "relationships":     relationships
    }


################################################################################
# שומרת את ה-SBOM בפורמט CycloneDX כקובץ JSON עם חותמת זמן.
################################################################################
def save_sbom_cyclonedx(results, file_scanned="requirements.txt"):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename  = f"sbom_cyclonedx_{timestamp}.json"
    sbom      = generate_cyclonedx(results, file_scanned)
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2, ensure_ascii=False)
    print(f"CycloneDX SBOM saved: {filename}")


################################################################################
# שומרת את ה-SBOM בפורמט SPDX כקובץ JSON עם חותמת זמן.
################################################################################
def save_sbom_spdx(results, file_scanned="requirements.txt"):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename  = f"sbom_spdx_{timestamp}.json"
    spdx      = generate_spdx(results, file_scanned)
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(spdx, f, indent=2, ensure_ascii=False)
    print(f"SPDX SBOM saved: {filename}")
