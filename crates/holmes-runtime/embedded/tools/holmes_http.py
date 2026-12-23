#!/usr/bin/env python3
"""holmes_http -- request helper for scripts run inside a Holmes v4 Case sandbox.

Every request made through :func:`request` is also appended as one JSON line to the
file named by the environment variable ``HOLMES_HTTP_RECEIPTS`` (the sandbox sets it
per intent). After the script exits, the Holmes runtime harvests those lines and folds
them into the Case's endpoint ledger, so traffic sent by a custom script is no longer
invisible to the planner.

The receipts are SELF-REPORTED evidence: the runtime did not see these exchanges on
the wire, so they can be listed as coverage but never cited as proof of a
vulnerability. Prefer the native ``http_batch`` / ``http_request`` tools whenever the
target does not need custom signing, encryption, or multi-step stateful logic.

    import holmes_http
    r = holmes_http.request("GET", "https://app.example.com/api/orders/1002",
                            role="user_a", headers={"Authorization": "Bearer ..."})
    print(r.status_code, r.text[:200])

Only the standard library is used. Proxy settings (``HTTP_PROXY`` / ``HTTPS_PROXY`` /
``NO_PROXY``) are honoured: the Case EgressProxy gates host/port Scope, DNS/private-IP
SSRF, and host bans on all traffic, and additionally inspects method/path/body and
captures full HTTP artifacts on plain ``http://`` exchanges (``HTTPS CONNECT`` tunnels
remain end-to-end encrypted and opaque at the method/path layer).
"""

import base64
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

__all__ = ["request", "Response", "holmes_get", "holmes_post"]

_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_DEFAULT_BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def _origin_tuple(url):
    sp = urllib.parse.urlsplit(url)
    scheme = (sp.scheme or "http").lower()
    host = (sp.hostname or "").lower()
    port = sp.port or (443 if scheme == "https" else 80)
    return (scheme, host, port)


class _ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, follow_redirects=False, allow_cross_origin=False):
        self._follow_redirects = bool(follow_redirects)
        self._allow_cross_origin = bool(allow_cross_origin)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self._follow_redirects:
            return None
        if not self._allow_cross_origin:
            if _origin_tuple(req.full_url) != _origin_tuple(newurl):
                return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_proxy_aware_opener(follow_redirects=False, allow_cross_origin=False):
    handlers = [_ScopedRedirectHandler(follow_redirects, allow_cross_origin)]
    if os.environ.get("PYTHONHTTPSVERIFY") == "0":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    raw_px = (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("http_proxy")
        or ""
    ).strip()
    extra_auth = None
    if raw_px:
        sp = urllib.parse.urlsplit(raw_px if "://" in raw_px else "http://" + raw_px)
        if sp.username is not None or sp.password is not None:
            u = urllib.parse.unquote(sp.username or "")
            p = urllib.parse.unquote(sp.password or "")
            b64 = base64.b64encode(("%s:%s" % (u, p)).encode("utf-8")).decode("ascii")
            extra_auth = "Basic " + b64
            hp = "[%s]:%s" % (sp.hostname, sp.port) if (sp.hostname and ":" in sp.hostname) else "%s:%s" % (sp.hostname, sp.port or 8080)
            clean = "%s://%s" % (sp.scheme, hp)
            handlers.append(urllib.request.ProxyHandler({"http": clean, "https": clean}))
    opener = urllib.request.build_opener(*handlers)
    if extra_auth:
        opener.addheaders.append(("Proxy-Authorization", extra_auth))
    return opener


def _receipt(record):
    """Append one JSON line to the receipt file. Never raises: a broken receipt must
    not break the caller's script."""
    path = os.environ.get("HOLMES_HTTP_RECEIPTS")
    if not path:
        return
    try:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        line = json.dumps(record, ensure_ascii=True, separators=(",", ":"))
        # One write of a short line in append mode is atomic on POSIX, so threads in a
        # ThreadPoolExecutor never interleave partial lines.
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
    except OSError:
        pass


class Response(object):
    def __init__(self, status_code, body, headers):
        self.status_code = status_code
        self.text = body
        self.headers = dict((k.lower(), v) for k, v in headers.items())
        self.content = body.encode("utf-8", "replace")

    def json(self):
        return json.loads(self.text)

    def __repr__(self):
        return "<holmes_http.Response %s>" % self.status_code


def request(
    method,
    url,
    headers=None,
    body=None,
    role="none",
    timeout=15,
    follow_redirects=False,
    allow_cross_origin_redirects=False,
):
    """Send one HTTP request and return a :class:`Response`.

    ``role`` is the credential-vault identity the request runs as (for example
    ``"user_a"``); it is a label for the endpoint ledger, credentials themselves go in
    ``headers``. ``body`` may be a ``str`` or ``bytes``. By default redirects are NOT
    auto-followed (preventing cross-origin SSO redirects from tripping EgressProxy 403);
    pass ``follow_redirects=True`` for same-origin redirects.
    """
    method = str(method).upper()
    if method not in _METHODS:
        raise ValueError("unsupported HTTP method: %s" % method)
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, method=method)
    hdr_map = dict(headers or {})
    if not any(str(k).lower() == "user-agent" for k in hdr_map):
        req.add_header("User-Agent", _DEFAULT_BROWSER_UA)
    for key, value in hdr_map.items():
        req.add_header(key, value)
    started = time.time()

    def emit(status, raw, hdrs):
        _receipt({
            "ts": int(started * 1000),
            "method": method,
            "url": url,
            "status": int(status),
            "role": str(role)[:64],
            "content_type": (hdrs.get("Content-Type") or "")[:128] or None,
            "body_len": len(raw),
            "duration_ms": int((time.time() - started) * 1000),
        })

    try:
        opener = _build_proxy_aware_opener(
            follow_redirects=follow_redirects,
            allow_cross_origin=allow_cross_origin_redirects,
        )
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            text = raw.decode("utf-8", "replace")
            emit(resp.status, raw, resp.headers)
            return Response(resp.status, text, resp.headers)
    except urllib.error.HTTPError as err:
        raw = err.read()
        text = raw.decode("utf-8", "replace")
        # Local refusal or proxy-side 502/413/400 error from Holmes EgressProxy never
        # reached the target; do not misreport it as a target response on the ledger.
        blocked_by_proxy = (
            err.headers.get("X-Holmes-Proxy-Blocked") == "1"
            or err.headers.get("X-Holmes-Proxy-Error") == "1"
            or (err.code == 403 and b"blocked by Holmes boundary policy" in raw)
        )
        if not blocked_by_proxy:
            emit(err.code, raw, err.headers)
        return Response(err.code, text, err.headers)
    # Transport errors (DNS, refused, timeout) are re-raised and produce no receipt:
    # as far as this script can tell nothing reached the target.


def holmes_get(url, role="none", headers=None, timeout=15, follow_redirects=False):
    return request(
        "GET",
        url,
        headers=headers,
        role=role,
        timeout=timeout,
        follow_redirects=follow_redirects,
    )


def holmes_post(url, body=None, role="none", headers=None, timeout=15, follow_redirects=False):
    return request(
        "POST",
        url,
        headers=headers,
        body=body,
        role=role,
        timeout=timeout,
        follow_redirects=follow_redirects,
    )
