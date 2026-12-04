"""Default Python HTTP clients to a common browser User-Agent.

Agent bash commands run inside the container and often probe targets with
urllib/requests. Without this those requests advertise python-requests/2.31.0 or
Python-urllib, which assessment traffic must not do. An explicit User-Agent header or
OBSIDRA_USER_AGENT (exported per run) still wins.
"""
import os
import random

_POOL = []
try:
    with open("/etc/obsidra/user-agents.txt", encoding="utf-8") as fh:
        _POOL = [line.strip() for line in fh if line.strip()]
except OSError:
    pass

_FALLBACK = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
)


def _suffix():
    value = os.environ.get("OBSIDRA_USER_AGENT_SUFFIX", "").strip()
    return (" " + value) if value else ""


def _ua():
    env = os.environ.get("OBSIDRA_USER_AGENT", "").strip()
    base = env if env else (random.choice(_POOL) if _POOL else _FALLBACK)
    sfx = _suffix()
    return base if (not sfx or base.endswith(sfx.strip())) else base + sfx


def _ensure_ua(headers):
    """Default identity plus program suffix, even over an explicit caller header."""
    sfx = _suffix().strip()
    for key in list(headers):
        if key.lower() == "user-agent":
            value = headers[key]
            if sfx and isinstance(value, str) and not value.endswith(sfx):
                headers[key] = value + " " + sfx
            return headers
    headers["User-Agent"] = _ua()
    return headers


def _install_urllib():
    import urllib.request

    original = urllib.request.Request.__init__

    def __init__(self, *args, **kwargs):
        # Request(url, data=None, headers={}, ...) - headers may arrive positionally,
        # and passing the keyword too raises "multiple values for argument 'headers'"
        # (it did: every agent script using that form died with TypeError).
        if len(args) >= 3 and "headers" not in kwargs:
            args = list(args)
            args[2] = _ensure_ua(dict(args[2] or {}))
        else:
            kwargs["headers"] = _ensure_ua(dict(kwargs.get("headers") or {}))
        original(self, *args, **kwargs)

    urllib.request.Request.__init__ = __init__


def _install_requests():
    try:
        import requests
    except ImportError:
        return
    original = requests.Session.request

    def request(self, method, url, **kwargs):
        headers = dict(kwargs.get("headers") or {})
        headers = _ensure_ua(headers)
        kwargs["headers"] = headers
        return original(self, method, url, **kwargs)

    requests.Session.request = request


try:
    _install_urllib()
    _install_requests()
except Exception:  # never break a Python process over traffic cosmetics
    pass


def _install_httpx():
    try:
        import httpx
    except ImportError:
        return

    def patch_request(original):
        def request(self, method, url, **kwargs):
            headers = dict(kwargs.get("headers") or {})
            headers = _ensure_ua(headers)
            kwargs["headers"] = headers
            return original(self, method, url, **kwargs)

        return request

    try:
        httpx.Client.request = patch_request(httpx.Client.request)
        httpx.AsyncClient.request = patch_request(httpx.AsyncClient.request)
    except Exception:
        pass


def _install_curl_cffi():
    try:
        from curl_cffi import requests as cf
    except ImportError:
        return
    original = cf.Session.request

    def request(self, method, url, **kwargs):
        headers = dict(kwargs.get("headers") or {})
        headers = _ensure_ua(headers)
        kwargs["headers"] = headers
        return original(self, method, url, **kwargs)

    cf.Session.request = request


_install_httpx()
_install_curl_cffi()
