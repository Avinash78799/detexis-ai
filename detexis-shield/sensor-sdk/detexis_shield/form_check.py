"""Optional local inspection of complete small URL-encoded forms only."""
import re
from urllib.parse import parse_qsl, unquote

from .redact import is_sensitive_key

LIMIT = 8192
FLAG = "form_execution_syntax"
CHAIN = re.compile(
    r"(?:[;|]|&&|\$\(|\x60|[\r\n])\s*(?:/(?:usr/)?s?bin/)?"
    r"(?:whoami|uname|nslookup|wget|curl|bash|sh|powershell|cmd(?:\.exe)?|"
    r"ping|chmod|cat(?=\s+[/.-])|id(?=\s*(?:$|[|;)]))|pwd|sleep(?=\s+\d)|echo(?=\s+[$\x60])|hostname|ls)(?=\s|[;|)\x60]|$)", re.I)
CALL = re.compile(r"\b(?:shell_exec|passthru|proc_open|popen|system|exec|eval|phpinfo)\s*\(", re.I)
CONTEXT = re.compile(r"<\?php\b|\b(?:base64_decode|gzinflate|phpinfo)\s*\(", re.I)
SECRET = re.compile(r"passw|passwd|secret|token|auth|cookie|api.?key|credential|session|credit.?card", re.I)


def inspect_form(data):
    if not data or len(data) > LIMIT:
        return False
    try:
        pairs = parse_qsl(data.decode("utf-8"), max_num_fields=50)
    except (ValueError, UnicodeError):
        return False
    for key, value in pairs:
        if is_sensitive_key(key) or SECRET.search(key):
            continue
        text = unquote(value).replace("\x00", "")
        if CHAIN.search(text) or (CALL.search(text) and
                (CONTEXT.search(text) or key.lower() in {"cmd", "exec", "command", "shell", "code", "payload"})):
            return True
    return False


class FormCheck:
    """Observe bytes the host actually reads. Discard partial or oversized forms."""

    def __init__(self, length):
        self.length = length
        self.data = bytearray()
        self.done = False
        self.flagged = False

    @classmethod
    def create(cls, method, media, length, encoding, *, streamed=False):
        try:
            size = None if streamed and length is None else int(length)
            if (method in ("POST", "PUT", "PATCH") and (size is None or 0 < size <= LIMIT) and not encoding
                    and media.partition(";")[0].strip().lower() == "application/x-www-form-urlencoded"):
                return cls(size)
        except (TypeError, ValueError, AttributeError):
            pass
        return None

    def observe(self, chunk, final=None):
        if self.done:
            return
        try:
            if len(self.data) + len(chunk) > (self.length or LIMIT):
                self.done = True
                return
            self.data.extend(chunk)
            if final or (final is None and len(self.data) == self.length):
                self.done = True
                self.flagged = (self.length is None or len(self.data) == self.length) and inspect_form(self.data)
        except Exception:
            self.done = True
        finally:
            if self.done:
                self.data.clear()


class ObservedInput:
    def __init__(self, stream, check):
        self.stream = stream
        self.check = check

    def __getattr__(self, name):
        return getattr(self.stream, name)

    def read(self, *args, **kwargs):
        data = self.stream.read(*args, **kwargs)
        self.check.observe(data)
        return data

    def readline(self, *args, **kwargs):
        data = self.stream.readline(*args, **kwargs)
        self.check.observe(data)
        return data

    @property
    def readinto(self):
        # Preserve streams without readinto so Werkzeug can fall back to read.
        getattr(self.stream, "readinto")
        return self._readinto

    def _readinto(self, buffer):
        count = self.stream.readinto(buffer)
        if count:
            self.check.observe(memoryview(buffer)[:count])
        return count

    def __iter__(self):
        for line in self.stream:
            self.check.observe(line)
            yield line
