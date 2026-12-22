from hashlib import sha256

from django.contrib.auth.backends import ModelBackend
from django.core.cache import cache
from django.core.exceptions import PermissionDenied

ATTEMPTS = 5
LOCK_SECONDS = 15 * 60


class ThrottledBackend(ModelBackend):
    """Password sign-in that stops listening after repeated failures, on every form that signs in."""

    # ponytail: counted in this process's memory per user name and address. Enough for one waitress
    # process; use a shared cache if NetCreep ever runs in several.
    def authenticate(self, request, username=None, password=None, **kwargs):
        if request is None or not username:
            return super().authenticate(request, username, password, **kwargs)
        who = f"{username.lower()}|{request.META.get('REMOTE_ADDR', '')}"
        key = "login-" + sha256(who.encode()).hexdigest()
        failures = cache.get(key, 0)
        if failures >= ATTEMPTS:
            raise PermissionDenied
        user = super().authenticate(request, username, password, **kwargs)
        if user is None:
            cache.set(key, failures + 1, LOCK_SECONDS)
        else:
            cache.delete(key)
        return user
