################################################################################
# קובץ: maintainer_checker.py
# תיאור: בדיקה מספר 8 מתוך 9 — זיהוי סימנים להשתלטות על חשבון מתחזק.
#         מנתחת את היסטוריית הגרסאות של הספרייה ומזהה דפוסים חריגים:
#         גרסה חדשה שפורסמה לאחר שקט ממושך (סימן אפשרי ל-Account Takeover),
#         וקפיצות גדולות מדי במספר הגרסה.
#         מתקפת Package Takeover היא אחד מוקטורי ה-Supply Chain הנפוצים.
################################################################################

import requests
from datetime import datetime


################################################################################
# הפונקציה הראשית של המודול.
# שולפת את היסטוריית הגרסאות מ-PyPI וממיינת אותן לפי תאריך.
# מחשבת את הפערים הממוצעים בין גרסאות ומזהה חריגות:
# 1. גרסה חדשה אחרי שקט של פי 3 מהממוצע ומעל 180 יום.
# 2. קפיצת major version של יותר מ-2.
################################################################################
def check_maintainer(package_name, version):
    try:
        url      = f"https://pypi.org/pypi/{package_name}/json"
        response = requests.get(url, timeout=10)
        if response.status_code != 200:
            return {
                "status":  "UNKNOWN",
                "message": "לא נמצאה ספרייה"
            }

        data     = response.json()
        releases = data.get("releases", {})

        version_dates = []
        for ver, files in releases.items():
            for f in files:
                upload_time = f.get("upload_time")
                if upload_time:
                    version_dates.append({
                        "version": ver,
                        "date":    datetime.strptime(
                            upload_time[:19], "%Y-%m-%dT%H:%M:%S"
                        ),
                        "hash":    f.get("digests", {}).get("sha256", "")
                    })
                    break

        version_dates.sort(key=lambda x: x["date"])

        findings = []

        if len(version_dates) >= 2:
            gaps = []
            for i in range(1, len(version_dates)):
                gap = (
                    version_dates[i]["date"] - version_dates[i-1]["date"]
                ).days
                gaps.append(gap)

            avg_gap  = sum(gaps) / len(gaps) if gaps else 0
            last_gap = gaps[-1] if gaps else 0

            ################################################################################
            # גרסה חדשה שפורסמה אחרי תקופת שקט חריגה עלולה להעיד
            # על כך שגורם עוין השתלט על החשבון והעלה גרסה זדונית.
            ################################################################################
            if last_gap > avg_gap * 3 and last_gap > 180:
                findings.append({
                    "risk":        "ACCOUNT_TAKEOVER",
                    "severity":    "HIGH",
                    "description": (
                        f"גרסה חדשה אחרי שקט של {last_gap} ימים "
                        f"(ממוצע: {int(avg_gap)} ימים)"
                    )
                })

            ################################################################################
            # קפיצה גדולה במספר הגרסה (major version) מעל 2 דרגות
            # אינה טיפוסית ועלולה להצביע על החלפת מתחזק או ספרייה.
            ################################################################################
            if len(version_dates) >= 2:
                try:
                    prev_ver = version_dates[-2]["version"].split(".")
                    curr_ver = version_dates[-1]["version"].split(".")
                    if (len(prev_ver) > 0 and len(curr_ver) > 0 and
                            int(curr_ver[0]) - int(prev_ver[0]) > 2):
                        findings.append({
                            "risk":        "VERSION_JUMP",
                            "severity":    "MEDIUM",
                            "description": (
                                f"קפיצה חריגה בגרסה: "
                                f"{version_dates[-2]['version']} "
                                f"-> {version_dates[-1]['version']}"
                            )
                        })
                except (ValueError, IndexError):
                    pass

        return {
            "status":              "SUSPICIOUS" if findings else "SAFE",
            "total_versions":      len(version_dates),
            "latest_version":      version_dates[-1]["version"]
                                   if version_dates else None,
            "latest_release_date": version_dates[-1]["date"].strftime("%Y-%m-%d")
                                   if version_dates else None,
            "findings":            findings
        }

    except Exception as e:
        return {
            "status": "ERROR",
            "error":  str(e)
        }
