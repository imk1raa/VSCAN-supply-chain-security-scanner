################################################################################
# קובץ: hash_checker.py
# תיאור: בדיקה מספר 3 מתוך 9 — אימות תקינות קובץ הספרייה.
#         מוריד את הספרייה מ-PyPI ומשווה את ה-SHA256 שלה
#         לערך הרשמי המופיע ב-PyPI API.
#         קובץ ששונה מהמקור (TAMPERED) מהווה סימן לתקיפת שרשרת אספקה.
################################################################################

import hashlib
import requests
import os
import tempfile


################################################################################
# שולפת מ-PyPI את ה-Hash הרשמי (SHA256) של קובץ הספרייה
# ואת כתובת ההורדה שלו.
# מעדיפה קובץ wheel על פני sdist.
# מחזירה זוג (hash, url) או (None, None) בשגיאה.
################################################################################
def get_official_hash(package_name, version):
    try:
        url      = f"https://pypi.org/pypi/{package_name}/{version}/json"
        response = requests.get(url, timeout=10)
        if response.status_code != 200:
            return None, None

        data = response.json()
        urls = data.get("urls", [])
        if not urls:
            return None, None

        for file_info in urls:
            if file_info.get("packagetype") == "bdist_wheel":
                return (file_info["digests"]["sha256"],
                        file_info["url"])

        file_info = urls[0]
        return (file_info["digests"]["sha256"],
                file_info["url"])

    except Exception:
        return None, None


################################################################################
# מחשבת את ערך ה-SHA256 של קובץ מקומי.
# קוראת את הקובץ בנתחים של 4KB כדי לתמוך בקבצים גדולים.
# מחזירה את ה-hash כמחרוזת הקסדצימלית, או None בשגיאה.
################################################################################
def calculate_file_hash(file_path):
    sha256 = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception:
        return None


################################################################################
# הפונקציה הראשית של המודול.
# מורידה את הספרייה לתיקייה זמנית, מחשבת את ה-SHA256 שלה
# ומשווה לערך הרשמי מ-PyPI.
# מחזירה VERIFIED אם ה-hash תואם, או TAMPERED אם הקובץ שונה.
################################################################################
def download_and_verify(package_name, version):
    try:
        official_hash, download_url = get_official_hash(package_name, version)

        if not official_hash:
            return {
                "status":  "UNKNOWN",
                "message": "לא ניתן לשלוף Hash רשמי מ-PyPI",
                "match":   None
            }

        with tempfile.TemporaryDirectory() as tmpdir:
            filename = download_url.split("/")[-1]
            filepath = os.path.join(tmpdir, filename)

            response = requests.get(download_url, timeout=30)
            with open(filepath, "wb") as f:
                f.write(response.content)

            local_hash = calculate_file_hash(filepath)

        if not local_hash:
            return {
                "status":  "ERROR",
                "message": "שגיאה בחישוב Hash מקומי",
                "match":   None
            }

        match = official_hash == local_hash

        return {
            "status":        "VERIFIED" if match else "TAMPERED",
            "official_hash": official_hash,
            "local_hash":    local_hash,
            "match":         match,
            "message":       "Hash תואם - הקובץ תקין" if match
                             else "Hash לא תואם - הקובץ שונה מהמקור!"
        }

    except Exception as e:
        return {
            "status": "ERROR",
            "error":  str(e),
            "match":  None
        }
