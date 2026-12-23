################################################################################
# קובץ: url_checker.py
# תיאור: בדיקה מספר 7 מתוך 9 — זיהוי כתובות URL מזויפות בקובץ הדרישות.
#         סורקת את תוכן קובץ requirements.txt לאיתור כתובות URL מותאמות אישית.
#         כתובות המצביעות על מראות (mirrors) לא רשמיות של PyPI
#         עלולות לשמש להפצת ספריות נגועות במקום המקוריות.
################################################################################

import re

# דומיינים רשמיים ומוכרים המותרים כמקורות הורדה
OFFICIAL_DOMAINS = [
    "pypi.org",
    "pythonhosted.org",
    "files.pythonhosted.org",
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "conda.anaconda.org",
    "anaconda.org",
    "npm.pkg.github.com",
    "maven.apache.org"
]

# דומיינים מזויפים ידועים המתחזים ל-PyPI
SUSPICIOUS_DOMAINS = [
    "pypihosted.org",
    "pypi-mirror.org",
    "pypimirror.com",
    "python-packages.org",
    "pypi-server.org",
    "pypi.io",
    "pypihub.org",
    "python-pypi.org",
    "packages-python.org",
    "pypackages.net",
    "pip-install.org"
]


################################################################################
# מחלצת את כל כתובות ה-URL מתוך תוכן קובץ requirements.txt
# באמצעות ביטוי רגולרי.
# מחזירה רשימת מחרוזות URL.
################################################################################
def extract_urls(requirements_content):
    url_pattern = re.compile(r'https?://[^\s\'"<>]+')
    return url_pattern.findall(requirements_content)


################################################################################
# בודקת כתובת URL בודדת ומסווגת את הדומיין שלה.
# מחזירה זוג (סטטוס, דומיין):
# SAFE — דומיין רשמי מוכר,
# DANGEROUS — דומיין מזויף ידוע,
# WARNING — כתובת חיצונית לא מוכרת.
################################################################################
def check_domain(url):
    for official in OFFICIAL_DOMAINS:
        if official in url:
            return "SAFE", official

    for suspicious in SUSPICIOUS_DOMAINS:
        if suspicious in url:
            return "DANGEROUS", suspicious

    return "WARNING", url


################################################################################
# הפונקציה הראשית של המודול.
# מחלצת את כל ה-URL מקובץ הדרישות ובודקת כל אחד.
# מחזירה SAFE אם אין URLs חיצוניים, או רשימת ממצאים עם פרטי הבעיה.
################################################################################
def check_urls(requirements_content):
    urls = extract_urls(requirements_content)

    if not urls:
        return {
            "status":            "SAFE",
            "custom_urls_found": [],
            "findings":          []
        }

    findings  = []
    has_issue = False

    for url in urls:
        status, domain = check_domain(url)

        if status != "SAFE":
            has_issue = True
            findings.append({
                "url":         url,
                "status":      status,
                "domain":      domain,
                "description": (
                    f"דומיין מזויף ידוע: {domain}"
                    if status == "DANGEROUS"
                    else f"כתובת חיצונית לא מוכרת: {domain}"
                )
            })

    return {
        "status":            "DANGEROUS" if has_issue else "SAFE",
        "custom_urls_found": urls,
        "findings":          findings
    }
