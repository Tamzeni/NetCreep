"""Django settings. What a user may change comes from the environment or .env, see .env.example."""

import contextlib
import os
import tempfile
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from django.core.management.utils import get_random_secret_key
from django.utils.csp import CSP
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def env(name, default=""):
    return os.environ.get(f"NETCREEP_{name}", "").strip() or default


def env_bool(name, default=False):
    return env(name, str(default)).lower() in ("1", "true", "yes", "on")


def env_list(name, default=""):
    return [item.strip() for item in env(name, default).split(",") if item.strip()]


def may_create(path):
    """The agent runs as root. It creates nothing in a folder of somebody else, who could not open it afterwards."""
    folder = next(parent for parent in path.parents if parent.exists())
    return os.geteuid() != 0 or folder.stat().st_uid == 0


# The database holds who visited what on the network, and the sessions. Only its owner may read it, also in a folder
# that was there before and is open to everybody.
os.umask(0o077)
DATA_DIR = Path(env("DATA_DIR", str(BASE_DIR / "data")))
if not DATA_DIR.is_absolute():  # "~" is not looked up here, and under sudo it would be another folder
    raise ImproperlyConfigured("NETCREEP_DATA_DIR has to be a full path, one that starts with /.")
if may_create(DATA_DIR):
    DATA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)


# Scapy caches in the home folder, and under sudo that is the user's: root would leave its files there. There can be
# no folder under this name, so it does without.
os.environ["XDG_CACHE_HOME"] = os.environ["XDG_CONFIG_HOME"] = f"{os.devnull}/none"


def secret_key():
    if key := env("SECRET_KEY"):
        return key
    path = DATA_DIR / "secret_key"
    if not path.exists():
        if not may_create(path):
            return get_random_secret_key()  # the agent signs nothing
        # Written aside and then linked, so two processes starting together agree on one key.
        with tempfile.NamedTemporaryFile("w", dir=DATA_DIR) as draft, contextlib.suppress(FileExistsError):
            draft.write(get_random_secret_key())
            draft.flush()
            os.link(draft.name, path)
    return path.read_text()


SECRET_KEY = secret_key()
DEBUG = env_bool("DEBUG")
LISTEN = env("LISTEN", "127.0.0.1:8000")
TRUSTED_PROXY = env("TRUSTED_PROXY")
ALLOWED_HOSTS = ["localhost", "127.0.0.1", "[::1]", *env_list("ALLOWED_HOSTS")]
CSRF_TRUSTED_ORIGINS = env_list("TRUSTED_ORIGINS")

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "monitor",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.middleware.csp.ContentSecurityPolicyMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.auth.middleware.LoginRequiredMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "netcreep.urls"
WSGI_APPLICATION = "netcreep.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "monitor.views.shell",
            ],
        },
    },
]

# WAL lets the web interface read while the agent writes.
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": DATA_DIR / "netcreep.sqlite3",
        "OPTIONS": {
            "timeout": 20,
            "transaction_mode": "IMMEDIATE",
            "init_command": "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;",
        },
    }
}

# Sign-in and browser protections
AUTHENTICATION_BACKENDS = ["monitor.auth.ThrottledBackend"]
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": f"django.contrib.auth.password_validation.{name}"}
    for name in (
        "UserAttributeSimilarityValidator",
        "MinimumLengthValidator",
        "CommonPasswordValidator",
        "NumericPasswordValidator",
    )
]
LOGIN_URL = "login"
LOGIN_REDIRECT_URL = "dashboard"
LOGOUT_REDIRECT_URL = "login"
X_FRAME_OPTIONS = "DENY"
SECURE_CSP = {
    "default-src": [CSP.SELF],
    "img-src": [CSP.SELF, "data:"],
    "object-src": [CSP.NONE],
    "base-uri": [CSP.NONE],
    "form-action": [CSP.SELF],
    "frame-ancestors": [CSP.NONE],
}
if env_bool("HTTPS"):
    SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = True
DATA_UPLOAD_MAX_MEMORY_SIZE = 11_000_000  # a blocklist of 10 MB and the rest of its form

# Counts failed sign-ins. Failing often enough to push a count out takes longer than the count lasts.
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "OPTIONS": {"MAX_ENTRIES": 100_000},
    }
}

# Alert notifications
NOTIFY_MIN = env("NOTIFY_MIN", "medium").lower()
if NOTIFY_MIN not in ("info", "low", "medium", "high", "critical"):
    raise ImproperlyConfigured("NETCREEP_NOTIFY_MIN must be info, low, medium, high or critical.")
WEBHOOK_URL = env("WEBHOOK_URL")
ALERT_EMAILS = env_list("ALERT_EMAILS")
DEFAULT_FROM_EMAIL = env("EMAIL_FROM", "netcreep@localhost")
EMAIL_HOST = env("EMAIL_HOST", "localhost")
EMAIL_PORT = int(env("EMAIL_PORT", "587"))
EMAIL_USE_TLS = env_bool("EMAIL_TLS", True)
EMAIL_HOST_USER = env("EMAIL_USER")
EMAIL_HOST_PASSWORD = env("EMAIL_PASSWORD")
EMAIL_TIMEOUT = 10

# Static files are served straight from the static folder: no collectstatic step.
STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
WHITENOISE_USE_FINDERS = True

# Times are stored in UTC and shown in the browser's own time zone.
USE_TZ = True
TIME_ZONE = "UTC"
LANGUAGE_CODE = "en-us"

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"line": {"format": "{asctime} {levelname} {message}", "style": "{"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "line"}},
    "loggers": {"monitor": {"handlers": ["console"], "level": "INFO"}},
}
