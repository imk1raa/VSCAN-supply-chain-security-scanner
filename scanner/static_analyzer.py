################################################################################
# קובץ: static_analyzer.py
# תיאור: בדיקה מספר 4 מתוך 9 — ניתוח סטטי של קוד הספרייה (SAST + Taint).
#         מוריד את קובץ המקור (sdist) של הספרייה, מחלץ את setup.py
#         ומנתח אותו באמצעות עץ AST של Python.
#         מזהה: זרימת מידע מסוכן ממקורות (Sources) ליעדים (Sinks),
#         ודפוסים מסוכנים כמו קוד מוצפן ב-base64 וייבוא דינמי.
################################################################################

import ast
import requests
import zipfile
import tarfile
import tempfile
import os

# מקורות מסוכנים — מאיפה מידע לא מאומת יכול להגיע לתוך התוכנית
TAINT_SOURCES = {
    "os.getenv":       "environment variables",
    "os.environ":      "environment variables",
    "input":           "user input",
    "sys.argv":        "command line arguments",
    "request.get":     "network input",
    "request.form":    "form input",
    # חדש:
    "os.popen":        "system command output",
    "socket.recv":     "network socket input",
    "fileinput.input": "file input",
    "open":            "file input"
}

TAINT_SINKS = {
    "eval":              "arbitrary code execution",
    "exec":              "arbitrary code execution",
    "os.system":         "system command",
    "subprocess.run":    "system command",
    "subprocess.call":   "system command",
    "subprocess.Popen":  "system command",
    "requests.post":     "external network call",
    "requests.get":      "external network call",
    "requests.put":      "external network call",
    "open":              "file write",
    "pickle.loads":      "dangerous object load",
    # חדש:
    "yaml.load":         "unsafe yaml parsing",
    "marshal.loads":     "dangerous object load",
    "compile":           "arbitrary code compilation",
    "importlib.import_module": "dynamic import",
    "shutil.rmtree":     "file system deletion",
    "os.remove":         "file deletion",
    "os.chmod":          "permission change"
}

DANGEROUS_PATTERNS = {
    "base64.b64decode":  "obfuscated code via base64",
    "codecs.decode":     "obfuscated code via encoding",
    "__import__":        "dynamic module import",
    # חדש:
    "ctypes.CDLL":       "loading native library",
    "ctypes.windll":     "loading Windows native library",
    "socket.connect":    "outbound network connection at install time",
    "urllib.request":    "network request at install time",
    "zipimport":         "dynamic zip import",
    "pty.spawn":         "spawning shell"
}


################################################################################
# מחלקת ניתוח AST המממשת Taint Analysis.
# עוקבת אחרי משתנים שמקבלים ערכים ממקורות מסוכנים (Sources),
# ומדווחת כאשר משתנים כאלה מגיעים ליעדים מסוכנים (Sinks).
################################################################################
class TaintAnalyzer(ast.NodeVisitor):

    def __init__(self):
        self.tainted_vars = {}
        self.findings     = []

    ################################################################################
    # מחלצת את שם הפונקציה הנקראת מתוך צומת AST מסוג Call.
    # תומכת הן בקריאות פשוטות (func()) והן בקריאות מתודה (obj.func()).
    ################################################################################
    def get_call_name(self, node):
        try:
            if isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name):
                    return f"{node.func.value.id}.{node.func.attr}"
            elif isinstance(node.func, ast.Name):
                return node.func.id
        except Exception:
            pass
        return ""

    ################################################################################
    # מטפלת בצמתי השמה (x = ...) בעץ AST.
    # אם הצד הימני הוא קריאה למקור מסוכן, מסמנת את המשתנה
    # בצד השמאלי כ"מזוהם" (tainted) לצורך מעקב.
    ################################################################################
    def visit_Assign(self, node):
        if isinstance(node.value, ast.Call):
            call_name = self.get_call_name(node.value)
            for source, description in TAINT_SOURCES.items():
                if source in call_name:
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            self.tainted_vars[target.id] = {
                                "source":      call_name,
                                "description": description,
                                "line":        node.lineno
                            }
        self.generic_visit(node)

    ################################################################################
    # מטפלת בצמתי קריאת פונקציה בעץ AST.
    # בודקת שני מצבים:
    # 1. Taint Flow — האם ארגומנט מזוהם הגיע לפונקציה מסוכנת (Sink).
    # 2. Dangerous Pattern — האם נקראת פונקציה מסוכנת בלי קשר לתזרים.
    ################################################################################
    def visit_Call(self, node):
        call_name = self.get_call_name(node)

        for sink, sink_desc in TAINT_SINKS.items():
            if sink in call_name:
                for arg in node.args:
                    if isinstance(arg, ast.Name):
                        if arg.id in self.tainted_vars:
                            taint_info = self.tainted_vars[arg.id]
                            self.findings.append({
                                "type":        "TAINT_FLOW",
                                "severity":    "HIGH",
                                "line":        node.lineno,
                                "variable":    arg.id,
                                "source":      taint_info["source"],
                                "source_desc": taint_info["description"],
                                "sink":        call_name,
                                "sink_desc":   sink_desc,
                                "description": (
                                    f"מידע מ-{taint_info['source']} "
                                    f"(שורה {taint_info['line']}) "
                                    f"הגיע ל-{call_name} "
                                    f"(שורה {node.lineno})"
                                )
                            })

        for pattern, pattern_desc in DANGEROUS_PATTERNS.items():
            if pattern in call_name:
                self.findings.append({
                    "type":        "DANGEROUS_PATTERN",
                    "severity":    "MEDIUM",
                    "line":        node.lineno,
                    "pattern":     call_name,
                    "description": pattern_desc
                })

        self.generic_visit(node)


################################################################################
# מנתחת קוד Python נתון כמחרוזת.
# בונה עץ AST, מריצה עליו את TaintAnalyzer,
# ומחזירה רשימת ממצאים וסטטוס DANGEROUS או SAFE.
################################################################################
def analyze_code(code_content):
    try:
        tree     = ast.parse(code_content)
        analyzer = TaintAnalyzer()
        analyzer.visit(tree)

        return {
            "status":            "DANGEROUS" if analyzer.findings else "SAFE",
            "tainted_variables": list(analyzer.tainted_vars.keys()),
            "findings":          analyzer.findings
        }

    except SyntaxError as e:
        return {
            "status":   "ERROR",
            "message":  f"שגיאת syntax: {e}",
            "findings": []
        }


################################################################################
# הפונקציה הראשית של המודול.
# מורידה את קובץ המקור (sdist) של הספרייה מ-PyPI,
# מחלצת ממנו את setup.py ומעבירה אותו לניתוח סטטי.
# setup.py רץ אוטומטית בזמן pip install — לכן הוא וקטור תקיפה מרכזי.
################################################################################
def download_and_analyze(package_name, version):
    try:
        url      = f"https://pypi.org/pypi/{package_name}/{version}/json"
        response = requests.get(url, timeout=10)
        data     = response.json()

        sdist_url = None
        for file_info in data.get("urls", []):
            if file_info.get("packagetype") == "sdist":
                sdist_url = file_info["url"]
                break

        if not sdist_url:
            return {
                "status":   "UNKNOWN",
                "message":  "לא נמצא sdist לניתוח",
                "findings": []
            }

        with tempfile.TemporaryDirectory() as tmpdir:
            filename = sdist_url.split("/")[-1]
            filepath = os.path.join(tmpdir, filename)

            r = requests.get(sdist_url, timeout=30)
            with open(filepath, "wb") as f:
                f.write(r.content)

            setup_content = None
            if filename.endswith(".tar.gz"):
                with tarfile.open(filepath, "r:gz") as tar:
                    for member in tar.getmembers():
                        if member.name.endswith("setup.py"):
                            f = tar.extractfile(member)
                            if f:
                                setup_content = f.read().decode(
                                    "utf-8", errors="ignore"
                                )
                            break

            elif filename.endswith(".zip"):
                with zipfile.ZipFile(filepath, "r") as z:
                    for name in z.namelist():
                        if name.endswith("setup.py"):
                            setup_content = z.read(name).decode(
                                "utf-8", errors="ignore"
                            )
                            break

        if not setup_content:
            return {
                "status":   "UNKNOWN",
                "message":  "לא נמצא setup.py בחבילה",
                "findings": []
            }

        return analyze_code(setup_content)

    except Exception as e:
        return {
            "status":   "ERROR",
            "error":    str(e),
            "findings": []
        }
