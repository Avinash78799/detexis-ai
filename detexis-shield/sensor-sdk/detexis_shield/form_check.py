"""Optional local inspection of complete small URL-encoded forms only."""
import ipaddress
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from .redact import is_sensitive_key

LIMIT = 8192
FLAG = "form_execution_syntax"
URL_FLAG = "form_private_destination"
FETCH = {"url", "uri", "callback", "webhook", "target", "imageurl", "image_url",
         "remote_url", "src", "fetch", "endpoint", "proxy", "destination"}
GENERIC = {"input", "q", "query", "search"}
LOCAL_FILE = re.compile(r"file://(?:localhost)?/(?:etc/(?:passwd|shadow|hosts)|proc/self/environ|windows/win\.ini)", re.I)
NETWORK_CLIENT = re.compile(r"\s*(?:curl|wget)\s+https?://\S+", re.I)
RUNTIME = re.compile(r"\b(?:os\.(?:popen|system)|java\.lang\.Runtime\.getRuntime\(\)\.exec)\s*\(", re.I)
CHAIN = re.compile(
    r"(?:[;|]|&&|\$\(|\x60|[\r\n])\s*(?:/(?:usr/)?s?bin/)?"
    r"(?:whoami|uname|nslookup|wget|curl|bash|sh|powershell|cmd(?:\.exe)?|"
    r"ping|chmod|cat(?=\s+[/.-])|id(?=\s*(?:$|[|;)]))|pwd|sleep(?=\s+\d)|echo(?=\s+[$\x60])|hostname|ls)(?=\s|[;|)\x60]|$)", re.I)
CALL = re.compile(r"\b(?:shell_exec|passthru|proc_open|popen|system|exec|eval|phpinfo)\s*\(", re.I)
CONTEXT = re.compile(r"<\?php\b|\b(?:base64_decode|gzinflate|phpinfo)\s*\(", re.I)
SECRET = re.compile(r"passw|passwd|secret|token|auth|cookie|api.?key|credential|session|credit.?card", re.I)


def private_reference(key, text):
    """Check the complete field locally. Never resolve names or open a URL."""
    if key not in FETCH and key not in GENERIC:
        return False
    if "://" not in text or any(c.isspace() for c in text):
        return False
    if LOCAL_FILE.fullmatch(text):
        return True
    try:
        dest = urlsplit(text)
        if dest.scheme not in ("http", "https"):
            return False
        host = (dest.hostname or "").lower().rstrip(".")
        path = dest.path.lower().rstrip("/")
        if host in {"169.254.169.254", "metadata.google.internal", "fd00:ec2::254"}:
            return key in FETCH or path.startswith(("/latest/", "/metadata/", "/computemetadata/", "/hetzner/"))
        if key in FETCH:
            return host == "localhost" or host.endswith((".internal", ".local", ".localhost")) or not ipaddress.ip_address(host).is_global
        return host in {"localhost", "127.0.0.1", "::1"} and (
            path in {"/admin", "/server-status", "/actuator/env"} or path.startswith("/admin/")
            or dest.port in {22, 2375, 3306, 5432, 6379, 9200, 11211})
    except ValueError:
        return False


def inspect_form(data, *, check=None):
    if not data or len(data) > LIMIT:
        return False
    try:
        pairs = parse_qsl(data.decode("utf-8"), max_num_fields=50, keep_blank_values=True)
    except (ValueError, UnicodeError):
        return False
    execution = False
    private = False
    for key, value in pairs:
        if is_sensitive_key(key) or SECRET.search(key):
            continue
        raw = unquote(value)
        private = private or private_reference(key.lower(), raw)
        text = raw.replace("\x00", "")
        normalized = raw.replace("\x00", " ").replace("/**/", " ")
        if (not value and NETWORK_CLIENT.fullmatch(key.replace("/**/", " ").replace("\x00", " "))):
            execution = True
        if any(marker in text for marker in ("{{", "${", "#{", "%{")) and RUNTIME.search(text):
            execution = True
        if CHAIN.search(text) or (normalized != text and CHAIN.search(normalized)) or (CALL.search(text) and
                (CONTEXT.search(text) or key.lower() in {"cmd", "exec", "command", "shell", "code", "payload"})):
            execution = True
    if check is not None:
        check.private = private
    return execution


class FormCheck:
    """Observe bytes the host actually reads. Discard partial or oversized forms."""

    def __init__(self, length):
        self.length = length
        self.data = bytearray()
        self.done = False
        self.flagged = False
        self.private = False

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
                self.flagged = (self.length is None or len(self.data) == self.length) and inspect_form(self.data, check=self)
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
