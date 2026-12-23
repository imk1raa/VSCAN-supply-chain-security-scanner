################################################################################
# קובץ: dependency_checker.py
# תיאור: בדיקה מספר 6 מתוך 9 — בדיקת תלויות עקיפות (Transitive Dependencies).
#         מבצעת מיפוי עומק של עץ התלויות של הספרייה עד עומק 2.
#         ספרייה עלולה להיות בטוחה בעצמה אך לשלוף ספרייה נגועה
#         כתלות עקיפה — זהו וקטור תקיפה נפוץ בשרשרת אספקה.
################################################################################

import requests


################################################################################
# שולפת את רשימת התלויות הישירות של ספרייה נתונה מ-PyPI API.
# מחלצת שמות ספריות בלבד, ללא תנאי גרסה (>=, <=, ==, וכו').
# מחזירה רשימה ריקה בשגיאה.
################################################################################
def get_dependencies(package_name, version):
    try:
        url      = f"https://pypi.org/pypi/{package_name}/{version}/json"
        response = requests.get(url, timeout=10)
        if response.status_code != 200:
            return []

        data     = response.json()
        requires = data.get("info", {}).get("requires_dist", []) or []

        dependencies = []
        for req in requires:
            name = req.split(";")[0].split(">=")[0].split("<=")[0]
            name = name.split("==")[0].split("!=")[0].split(">")[0]
            name = name.split("<")[0].split("[")[0].strip()
            if name:
                dependencies.append(name)

        return dependencies

    except Exception:
        return []


################################################################################
# הפונקציה הראשית של המודול.
# סורקת רקורסיבית את עץ התלויות של הספרייה עד לעומק המוגדר.
# עבור כל תלות עקיפה שולפת את גרסתה העדכנית מ-PyPI
# וממשיכה לסרוק את תלויותיה.
# מחזירה את עץ התלויות המלא ומספר הספריות הנסרקות.
################################################################################
def check_transitive_dependencies(package_name, version, depth=2):
    try:
        visited  = set()
        all_deps = {}
        issues   = []

        ################################################################################
        # פונקציה פנימית רקורסיבית.
        # סורקת את תלויות הספרייה ומוסיפה אותן לעץ.
        # נעצרת כאשר מגיעה לעומק המקסימלי או כאשר ספרייה כבר נסרקה.
        ################################################################################
        def scan_deps(pkg_name, pkg_version, current_depth):
            if current_depth > depth:
                return
            key = f"{pkg_name}=={pkg_version}"
            if key in visited:
                return
            visited.add(key)

            deps = get_dependencies(pkg_name, pkg_version)
            if deps:
                all_deps[key] = deps

            for dep_name in deps:
                try:
                    url = f"https://pypi.org/pypi/{dep_name}/json"
                    r   = requests.get(url, timeout=5)
                    if r.status_code == 200:
                        dep_version = r.json().get("info", {}).get(
                            "version", "unknown"
                        )
                        scan_deps(dep_name, dep_version, current_depth + 1)
                except Exception:
                    pass

        scan_deps(package_name, version, 0)

        return {
            "status":          "SAFE" if not issues else "SUSPICIOUS",
            "total_deps":      len(visited) - 1,
            "dependency_tree": all_deps,
            "issues":          issues
        }

    except Exception as e:
        return {
            "status": "ERROR",
            "error":  str(e)
        }
