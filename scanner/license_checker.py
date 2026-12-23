################################################################################
# קובץ: license_checker.py
# תיאור: בדיקה מספר 9 מתוך 9 — בדיקת רישיון הספרייה.
#         שולפת את סוג הרישיון מ-PyPI ומסווגת אותו לאחת מארבע קטגוריות:
#         SAFE (פתוח לחלוטין), WARNING (דורש בדיקה למסחרי),
#         DANGEROUS (מחייב פרסום קוד המקור), UNKNOWN (לא מוכר).
#         שימוש בספרייה עם רישיון GPL בפרויקט מסחרי עלול לחייב
#         פרסום כל קוד המוצר — סיכון משפטי ממשי.
################################################################################

import requests

# רישיונות המאפשרים שימוש חופשי ללא מגבלות משמעותיות
SAFE_LICENSES = [
    "mit", "apache 2.0", "apache software license",
    "apache-2.0", "bsd", "bsd-2-clause", "bsd-3-clause",
    "isc", "python software foundation", "psf",
    "public domain", "cc0", "unlicense", "wtfpl",
    "apache 2", "apache2", "new bsd", "simplified bsd",
    "freebsd", "zlib", "zope public license", "zpl"
]

# רישיונות הדורשים בדיקה לפני שימוש מסחרי
WARNING_LICENSES = [
    "lgpl", "lgpl-2.0", "lgpl-3.0",
    "mozilla public license", "mpl-2.0",
    "eclipse public license", "epl",
    "cddl", "eupl",
    "dual license", "dual-license",
    "creative commons", "cc-by",
    "artistic license", "perl"
]

# רישיונות המחייבים פרסום קוד המקור של הפרויקט המשתמש — סיכון משפטי גבוה
DANGEROUS_LICENSES = [
    "gpl", "gpl-2.0", "gpl-3.0",
    "agpl", "agpl-3.0",
    "gnu general public license",
    "gnu affero general public license",
    "proprietary", "commercial",
    "all rights reserved", "not open source",
    "cc-by-sa", "cc-by-nc"
]


################################################################################
# הפונקציה הראשית של המודול.
# שולפת את שם הרישיון מ-PyPI API ומשווה אותו לשלוש הרשימות.
# מחזירה סטטוס, שם הרישיון, רמת סיכון ותיאור הבעיה הרלוונטית.
# ספרייה ללא רישיון מוצהר מוחזרת כ-SUSPICIOUS לבדיקה ידנית.
################################################################################
def check_license(package_name, version):
    try:
        url      = f"https://pypi.org/pypi/{package_name}/json"
        response = requests.get(url, timeout=10)
        if response.status_code != 200:
            return {
                "status":      "UNKNOWN",
                "license":     "Unknown",
                "risk_level":  "MEDIUM",
                "description": "לא ניתן לשלוף מידע מ-PyPI"
            }

        data          = response.json()
        license_name  = data.get("info", {}).get("license", "") or ""
        license_lower = license_name.lower().strip()

        ################################################################################
        # ספרייה ללא רישיון מוצהר אינה בטוחה לשימוש מסחרי
        # ומצריכה בדיקה ידנית של תנאי השימוש.
        ################################################################################
        if not license_lower or license_lower in ("", "unknown", "none"):
            return {
                "status":      "SUSPICIOUS",
                "risk_level":  "LOW",
                "description": "רישיון לא מוצהר ב-PyPI — בדוק ידנית"
            }

        for safe in SAFE_LICENSES:
            if safe in license_lower:
                return {
                    "status":      "SAFE",
                    "license":     license_name,
                    "risk_level":  "NONE",
                    "description": "רישיון פתוח — מותר לשימוש חופשי"
                }

        ################################################################################
        # רישיון GPL/AGPL מחייב פרסום קוד המקור של כל מוצר
        # שמשתמש בספרייה זו — מה שיכול לפגוע בקוד קנייני.
        ################################################################################
        for dangerous in DANGEROUS_LICENSES:
            if dangerous in license_lower:
                return {
                    "status":      "DANGEROUS",
                    "license":     license_name,
                    "risk_level":  "HIGH",
                    "description": "רישיון זה מחייב פרסום קוד המקור שלך!"
                }

        for warning in WARNING_LICENSES:
            if warning in license_lower:
                return {
                    "status":      "WARNING",
                    "license":     license_name,
                    "risk_level":  "MEDIUM",
                    "description": "בדוק תנאי הרישיון לפני שימוש מסחרי"
                }

        return {
            "status":      "UNKNOWN",
            "license":     license_name,
            "risk_level":  "MEDIUM",
            "description": "רישיון לא מוכר — בדוק ידנית"
        }

    except Exception as e:
        return {
            "status": "ERROR",
            "error":  str(e)
        }
