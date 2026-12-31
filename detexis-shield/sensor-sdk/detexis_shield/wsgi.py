"""Flask-compatible WSGI sensor; does not import Flask."""
import time

from .form_check import FormCheck, ObservedInput
from .middleware import MAX_USER_AGENT, ShieldMiddleware
from .features import MAX_PATH_STORED
from .cookie_check import LIMIT as COOKIE_LIMIT
from .forwarded import MAX_BYTES
from .redact import MAX_QUERY_INPUT


class _Response:
    def __init__(self, response, finish):
        self.response = response
        self.iterator = iter(response)
        self.finish = finish
        self.closed = False

    def __iter__(self):
        return self

    def __next__(self):
        try:
            return next(self.iterator)
        except BaseException:
            self.finish()
            raise

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            close = getattr(self.response, "close", None)
            if close is not None:
                close()
        finally:
            self.finish()


class ShieldWSGIMiddleware(ShieldMiddleware):
    """Wrap app.wsgi_app; share event construction with the ASGI sensor.

    Optional form checks observe only reads initiated by the host. Latency includes streaming.
    Forwarded IP headers are never used to determine the client identity.
    """

    def __call__(self, environ, start_response):
        start = time.perf_counter()
        environ, event_id = self._review_context(environ)
        code = 500
        recorded = False
        check = None
        if self.inspect_forms and "wsgi.input" in environ:
            check = FormCheck.create(environ.get("REQUEST_METHOD"), environ.get("CONTENT_TYPE"),
                                     environ.get("CONTENT_LENGTH"), environ.get("HTTP_CONTENT_ENCODING"))
            if check:
                environ = environ.copy()
                environ["wsgi.input"] = ObservedInput(environ["wsgi.input"], check)

        def capture_status(status, headers, exc_info=None):
            nonlocal code
            write = start_response(status, headers, exc_info)
            code = int(status.split(" ", 1)[0])
            return write

        def finish():
            nonlocal recorded
            if recorded:
                return
            recorded = True
            try:
                scope = {
                    "detexis.auth": environ.get("detexis.auth"),
                    "client": (environ.get("REMOTE_ADDR") or "0.0.0.0", 0),
                    "method": environ.get("REQUEST_METHOD", "GET"),
                    # WSGI transports URL bytes through Latin-1 strings (PEP 3333).
                    "path": (environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", ""))
                            [:MAX_PATH_STORED * 4].encode("latin-1").decode("utf-8", errors="replace"),
                    "query_string": environ.get("QUERY_STRING", "")[:MAX_QUERY_INPUT].encode("latin-1"),
                    "headers": [(b"user-agent", environ.get("HTTP_USER_AGENT", "")[:MAX_USER_AGENT].encode("latin-1"))],
                }
                if self.inspect_cookies:
                    cookie = environ.get("HTTP_COOKIE")
                    if isinstance(cookie, str) and len(cookie) <= COOKIE_LIMIT:
                        scope["headers"].append((b"cookie", cookie.encode("latin-1", errors="replace")))
                forwarded = environ.get("HTTP_X_FORWARDED_FOR")
                if isinstance(forwarded, str) and len(forwarded) <= MAX_BYTES:
                    scope["headers"].append((b"x-forwarded-for", forwarded.encode("latin-1", errors="replace")))
                self._record(scope, code, (time.perf_counter() - start) * 1000, check, event_id)
            except Exception:
                pass

        try:
            return _Response(self.app(environ, capture_status), finish)
        except BaseException:
            finish()
            raise
