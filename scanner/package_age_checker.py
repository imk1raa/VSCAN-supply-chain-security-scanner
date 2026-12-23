################################################################################
# קובץ: package_age_checker.py
# תיאור: בדיקה מספר 5 מתוך 9 — בדיקת גיל ופעילות הספרייה.
#         בודקת האם הספרייה חדשה מדי (פחות מ-30 ימים),
#         האם היא נטושה (לא עודכנה מעל שנה),
#         האם יש לה גרסה יחידה בלבד, ואם מספר ההורדות נמוך מאוד.
#         ספריות נטושות הן יעד מועדף להשתלטות על ידי תוקפים.
################################################################################

import requests
from datetime import datetime


################################################################################
# הפונקציה הראשית של המודול.
# שולפת נתוני פעילות של הספרייה מ-PyPI API:
# תאריך העלאה ראשונה ואחרונה, מספר גרסאות ומספר הורדות.
# קובעת סטטוס SUSPICIOUS אם נמצא אחד או יותר מהסימנים המחשידים.
################################################################################
def check_package_age(package_name, version):
    try:
        url      = f"https://pypi.org/pypi/{package_name}/json"
        response = requests.get(url, timeout=10)
        if response.status_code != 200:
            return {
                "status":  "UNKNOWN",
                "message": "לא נמצאה ספרייה ב-PyPI"
            }

        data     = response.json()
        releases = data.get("releases", {})

        all_dates = []
        for ver, files in releases.items():
            for f in files:
                upload_time = f.get("upload_time")
                if upload_time:
                    all_dates.append(datetime.strptime(
                        upload_time[:19], "%Y-%m-%dT%H:%M:%S"
                    ))

        first_upload = min(all_dates) if all_dates else None
        last_upload  = max(all_dates) if all_dates else None
        now          = datetime.now()

        days_since_first = (now - first_upload).days if first_upload else None
        days_since_last  = (now - last_upload).days  if last_upload  else None
        total_versions   = len(releases)

        total_downloads = sum(
            f.get("downloads", 0)
            for files in releases.values()
            for f in files
        )

        findings = []

        ################################################################################
        # בודקת האם הספרייה הועלתה לאחרונה — ספריות חדשות מאוד חשודות יותר
        # מכיוון שאין להן מוניטין מוכח בקהילה.
        ################################################################################
        if days_since_first is not None and days_since_first < 30:
            findings.append(
                f"ספרייה חדשה מאוד — הועלתה לפני {days_since_first} ימים בלבד"
            )

        ################################################################################
        # בודקת האם הספרייה נטושה — ספריות שלא עודכנו מעל שנה
        # עלולות להכיל חולשות שלא תוקנו ולהיות יעד להשתלטות.
        ################################################################################
        if days_since_last is not None and days_since_last > 365:
            findings.append(
                f"לא עודכנה כבר {days_since_last} ימים"
            )

        ################################################################################
        # ספרייה עם גרסה יחידה בלבד חשודה — ספריות לגיטימיות בדרך כלל
        # עוברות מספר גרסאות לאורך חייהן.
        ################################################################################
        if total_versions == 1:
            findings.append("גרסה ראשונה ויחידה — חשוד")

        ################################################################################
        # מספר הורדות נמוך מאוד מעיד על ספרייה לא מוכרת,
        # מה שעלול להצביע על ספרייה שנוצרה לצורכי תקיפה בלבד.
        ################################################################################
        if 0 <= total_downloads < 1000:
            findings.append(f"מעט מאוד הורדות: {total_downloads}")

        return {
            "status":           "SUSPICIOUS" if findings else "SAFE",
            "first_upload":     first_upload.strftime("%Y-%m-%d") if first_upload else None,
            "last_upload":      last_upload.strftime("%Y-%m-%d")  if last_upload  else None,
            "days_since_first": days_since_first,
            "days_since_last":  days_since_last,
            "total_versions":   total_versions,
            "total_downloads":  total_downloads,
            "findings":         findings
        }

    except Exception as e:
        return {
            "status": "ERROR",
            "error":  str(e)
        }
