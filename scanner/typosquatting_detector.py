################################################################################
# קובץ: typosquatting_detector.py
# תיאור: בדיקה מספר 2 מתוך 9 — זיהוי שמות ספריות מזויפים (Typosquatting).
#         משווה את שם הספרייה הנבדקת לרשימת ספריות פופולריות ידועות
#         באמצעות אלגוריתם מרחק Levenshtein.
#         שם הקרוב מאוד לספרייה מוכרת מסומן כחשוד.
################################################################################


# רשימת ספריות Python פופולריות ומוכרות המשמשת כבסיס להשוואה.
# ספרייה שאינה ברשימה אך שמה קרוב מאוד לאחת הספריות — חשודה כ-Typosquatting.
KNOWN_PACKAGES = [
    # Core
    "numpy", "pandas", "requests", "flask", "django", "scipy", "matplotlib",
    "tensorflow", "torch", "keras", "sklearn", "scikit-learn", "pillow",
    "boto3", "sqlalchemy", "pytest", "fastapi", "uvicorn", "pydantic",
    "celery", "redis", "pymongo", "psycopg2", "aiohttp", "httpx",
    "cryptography", "paramiko", "fabric", "ansible", "docker", "kubernetes",
    "werkzeug", "jinja2", "click", "typer", "rich", "loguru", "pyyaml",
    "toml", "dotenv", "python-dotenv", "setuptools", "pip", "wheel",
    "black", "flake8", "mypy", "bandit", "safety", "pip-audit",
    "urllib3", "certifi", "charset-normalizer", "idna", "six", "attrs",
    "packaging", "pyparsing", "dateutil", "pytz", "arrow", "pendulum",
    "tqdm", "colorama", "termcolor", "tabulate", "prettytable",
    "lxml", "beautifulsoup4", "selenium", "playwright", "scrapy",
    "stripe", "twilio", "sendgrid", "jira", "slack-sdk", "discord.py",
    "jwt", "passlib", "bcrypt", "itsdangerous", "authlib",
    "alembic", "peewee", "tortoise-orm", "databases",
    "imageio", "opencv-python", "pytesseract", "reportlab",
    "openpyxl", "xlrd", "xlwt", "xlsxwriter", "python-docx",
    "pytest-django", "pytest-asyncio", "factory-boy", "faker", "hypothesis",

    # AI / ML
    "openai", "anthropic", "langchain", "transformers", "tokenizers",
    "huggingface-hub", "diffusers", "accelerate", "datasets",
    "sentence-transformers", "spacy", "nltk", "gensim",
    "xgboost", "lightgbm", "catboost", "optuna",

    # Security
    "pycryptodome", "pycrypto", "pyotp", "qrcode",
    "nmap", "scapy", "impacket", "ldap3",
    "shodan", "censys", "pyshark",

    # Cloud / DevOps
    "azure-storage-blob", "google-cloud-storage",
    "awscli", "pulumi", "terraform",
    "airflow", "prefect", "dagster",

    # Web / API
    "starlette", "tornado", "sanic", "quart",
    "graphene", "strawberry-graphql", "ariadne",
    "grpcio", "protobuf"
]


################################################################################
# מחשבת את מרחק Levenshtein בין שתי מחרוזות.
# מרחק Levenshtein הוא מספר הפעולות המינימלי (הוספה, מחיקה, החלפה)
# הנדרשות כדי להפוך מחרוזת אחת לשנייה.
# מרחק 0 = זהה, מרחק 1 = הבדל תו אחד.
################################################################################
def levenshtein_distance(s1, s2):
    s1 = s1.lower()
    s2 = s2.lower()

    if s1 == s2:
        return 0

    len1, len2 = len(s1), len(s2)
    matrix     = [[0] * (len2 + 1) for _ in range(len1 + 1)]

    for i in range(len1 + 1):
        matrix[i][0] = i
    for j in range(len2 + 1):
        matrix[0][j] = j

    for i in range(1, len1 + 1):
        for j in range(1, len2 + 1):
            cost       = 0 if s1[i - 1] == s2[j - 1] else 1
            matrix[i][j] = min(
                matrix[i - 1][j] + 1,
                matrix[i][j - 1] + 1,
                matrix[i - 1][j - 1] + cost
            )

    return matrix[len1][len2]


################################################################################
# קובעת רמת סיכון בהתאם למרחק Levenshtein שחושב.
# מרחק 1 = סיכון גבוה, מרחק 2 = סיכון בינוני,
# מרחק 3-4 = סיכון נמוך, מרחק 5+ = בטוח.
################################################################################
def assess_risk(distance):
    if distance == 0:
        return "SAFE"
    elif distance == 1:
        return "HIGH"
    elif distance == 2:
        return "MEDIUM"
    elif distance <= 4:
        return "LOW"
    else:
        return "SAFE"


################################################################################
# הפונקציה הראשית של המודול.
# בודקת האם שם הספרייה הנבדקת דומה באופן חשוד לאחת הספריות המוכרות.
# אם הספרייה עצמה מוכרת — מחזירה SAFE מיידית.
# אחרת, מוצאת את הספרייה הדומה ביותר ומחזירה ממצא בהתאם לרמת הסיכון.
################################################################################
def check_typosquatting(package_name):
    if package_name.lower() in [p.lower() for p in KNOWN_PACKAGES]:
        return {
            "status":     "SAFE",
            "similar_to": None,
            "distance":   None,
            "risk_level": "NONE"
        }

    best_match    = None
    best_distance = float("inf")

    for known in KNOWN_PACKAGES:
        distance = levenshtein_distance(package_name, known)
        if distance < best_distance:
            best_distance = distance
            best_match    = known

    risk_level = assess_risk(best_distance)

    if risk_level in ("HIGH", "MEDIUM"):
        return {
            "status":      "SUSPICIOUS",
            "similar_to":  best_match,
            "distance":    best_distance,
            "risk_level":  risk_level,
            "description": (
                f"'{package_name}' דומה מאוד ל-'{best_match}' "
                f"(מרחק={best_distance})"
            )
        }

    return {
        "status":     "SAFE",
        "similar_to": best_match if risk_level == "LOW" else None,
        "distance":   best_distance if risk_level == "LOW" else None,
        "risk_level": risk_level
    }
