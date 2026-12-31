"""Small, explainable heuristics. A match is evidence, not proof of exploitation."""
import ipaddress
import re
from dataclasses import asdict, dataclass
from urllib.parse import parse_qsl, unquote, urlsplit

RULESET_VERSION = 13
RULESET_RELEASE = "2026.12.31.2"
RULESET_DATE = "2026-12-31"
MAX_PATH = 2048
MAX_QUERY = 2048
MAX_FIELDS = 50
MAX_UA = 512


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    cwe: str
    owasp: str
    reason: str

    def json(self):
        return {**asdict(self), "rules_release": RULESET_RELEASE}


RULES = {
    "sqli_boolean": ("high", "CWE-89", "A05:2025", "SQL boolean tautology"),
    "sqli_union": ("high", "CWE-89", "A05:2025", "UNION SELECT syntax"),
    "sqli_time": ("high", "CWE-89", "A05:2025", "SQL delay function syntax"),
    "xss": ("high", "CWE-79", "A05:2025", "Executable HTML or JavaScript pattern"),
    "path_traversal": ("high", "CWE-22", "A01:2025", "Parent-directory traversal syntax"),
    "command_injection": ("high", "CWE-78", "A05:2025", "Shell separator followed by executable"),
    "ssrf_params": ("high", "CWE-918", "A01:2025", "Request references a sensitive local destination. Server-side access is unconfirmed."),
    "scanner_ua": ("low", "CWE-200", "A02:2025", "Known automated scanning client; may be authorized"),
    "sensitive_path": ("medium", "CWE-200", "A02:2025", "Probe for a commonly exposed sensitive file"),
    "auth_post_burst": ("medium", "CWE-307", "A07:2025", "Rapid login or XML-RPC submissions. Verify automation and shared clients. Authentication outcomes are unknown."),
    "form_execution_signal": ("high", "CWE-78", "A05:2025", "Sensor reported execution syntax in a form. Verify locally before taking action."),
    "form_private_url": ("high", "CWE-918", "A01:2025", "Sensor reported a sensitive local destination in a form. Check whether the handler fetches it."),
    "cookie_execution": ("high", "CWE-78", "A05:2025", "Sensor reported command syntax in a cookie. Check server logs for execution evidence."),
    "cookie_private_url": ("high", "CWE-918", "A01:2025", "Sensor reported a sensitive URL in a cookie. Check whether the application fetches it."),
    "forwarded_execution": ("high", "CWE-78", "A05:2025", "The sensor saw execution syntax in X-Forwarded-For. Check proxy handling and server logs. Execution is unconfirmed."),
    "forwarded_private_url": ("high", "CWE-918", "A01:2025", "The sensor saw a sensitive URL where a forwarded address was expected. Verify whether your application fetches it."),
    "code_execution_probe": ("high", "CWE-94", "A05:2025", "Server-side execution syntax in request. Execution is unconfirmed."),
    "login_brute_force": ("high", "CWE-307", "A07:2025", "Repeated failed logins from the same daily IP hash"),
    "honeytoken": ("high", "CWE-200", "A02:2025", "Configured canary path accessed; verify scanner context"),
    "path_enumeration": ("medium", "CWE-200", "A01:2025", "One source requested at least 40 distinct missing routes in one minute"),
    "request_flood": ("medium", "CWE-400", "A06:2025", "Request rate exceeds the site's configured threshold"),
}

# A standalone name=value word does not execute the command named "name".
# Keep bounded leading assignments so ";cat=x id" still finds the actual id
# command. Substitutions are searched independently, including inside values.
# This is a heuristic: at most four simple assignment words, not a shell parser.
SHELL_ASSIGNMENT = r"""[A-Za-z_][A-Za-z0-9_]{0,63}=(?:[^\s;|&$`()<>\\'\"]{0,128}|"[^"\r\n]{0,128}"|'[^'\r\n]{0,128}')\s+"""
COMMAND_PATTERN = re.compile(
    r"(?:;|\|\||&&|\$\(|`)\s*(?:" + SHELL_ASSIGNMENT + r"){0,4}"
    r"(?:/(?:usr/)?(?:local/)?s?bin/)?(?:id|whoami|cat|curl|wget|bash|sh)\b(?!=)", re.I)

PATTERNS = {
    "sqli_boolean": re.compile(r"\b(?:or|and)(?:\s*\(\s*|\s+)(?:(\d{1,6})\s*=\s*\1\b|'([^']{1,20})'\s*=\s*'\2')", re.I),
    "sqli_union": re.compile(r"\bunion\s+(?:(?:all|distinct)\s+)?select\b", re.I),
    "sqli_time": re.compile(r"\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\s+'", re.I),
    "xss": re.compile(r"<\s*script(?=[\s/>]|$)|\bjavascript\s*:(?=\S|\s*[\w.$]+\s*\()"
                      r"|<[a-z][^<>]{0,320}[\s/]on(?:load|error)\s*=\s*['\"]?\s*$"
                      r"|<\s*(?:svg|img)\b[^>]{0,300}(?<![-:\w])on(?:load|error)\s*=(?!\s*(?:''|\"\"))"
                      r"|<[a-z][^<>]{0,320}\bjavascript\s*:", re.I),
    "path_traversal": re.compile(r"(?:^|[/\\=:\s])\.\.[\\/]"),
    "command_injection": COMMAND_PATTERN,
}
URL_FIELDS = {"url", "uri", "target", "redirect", "callback", "webhook", "dest", "host",
              "imageurl", "image_url", "src", "source_url", "callback_url", "webhook_url",
              "proxy", "fetch", "endpoint", "remote_url", "destination"}
LOGIN_PATHS = {"/login", "/signin", "/auth/login", "/api/login", "/wp-login.php",
               "/sign-in", "/account/login", "/account/sign-in", "/api/auth/login"}
SENSITIVE_PATHS = {"/.env", "/.git/config", "/wp-config.php", "/etc/passwd", "/backup.sql"}
MYSQL_COMMENT_VERSION = re.compile(r"^[0-9]{5,6}")


def sql_view(value):
    """Bounded heuristic view, not a SQL parser. Keep original HTML evidence.

    Comments separate SQL tokens. MySQL's executable comments retain their
    contents. Ordinary comment contents are ignored rather than treated as SQL.
    Never normalize across two request fields or concatenate split keywords.
    """
    if "/*" not in value:
        return value
    parts, cursor = [], 0
    while True:
        start = value.find("/*", cursor)
        end = value.find("*/", start + 2) if start >= 0 else -1
        if start < 0 or end < 0:
            parts.append(value[cursor:])
            break
        parts.append(value[cursor:start])
        body = value[start + 2:end]
        parts.append(" " + MYSQL_COMMENT_VERSION.sub("", body[1:]) + " " if body.startswith("!") else " ")
        cursor = end + 2
    return "".join(parts)


def private_target(value):
    try:
        parsed = urlsplit("http:" + value if value.startswith("//") else value)
        if parsed.scheme.lower() not in {"http", "https"}:
            return False
        host = (parsed.hostname or "").lower().rstrip(".")
        if host == "localhost" or host.endswith((".localhost", ".internal", ".local")) or host == "metadata.google.internal":
            return True
        try:
            # Some HTTP clients interpret a single unsigned integer as IPv4.
            if re.fullmatch(r"(?:[1-9][0-9]{0,9}|0x[0-9a-f]{1,8})", host):
                return not ipaddress.IPv4Address(int(host, 0)).is_global
            return not ipaddress.ip_address(host).is_global
        except ValueError:
            return False  # No outbound DNS requests are made by detection rules.
    except ValueError:
        return False


NESTED_ROUTE = re.compile(r"^/(?:api|proxy|fetch|render|preview|download|image|import)/((?:https?|file)://.+)$", re.I)
LOCAL_FILE = re.compile(r"^file://(?:localhost)?/(?:etc/(?:passwd|shadow|hosts)|proc/self/environ|windows/win\.ini)$", re.I)


def sensitive_reference(value, *, fetch_field=False, decode=True):
    """Inspect a whole reference locally. Never resolve hosts or retrieve resources."""
    if decode and "%" in value:
        value = unquote(value)
    if ("://" not in value and not (fetch_field and value.startswith("//"))) or any(c.isspace() for c in value):
        return False
    if LOCAL_FILE.fullmatch(value):
        return True
    if not private_target(value):
        return False
    if fetch_field:
        return True
    # Generic search boxes often contain development URLs. Require a second signal.
    try:
        dest = urlsplit(value)
        host = (dest.hostname or "").lower().rstrip(".")
        path = dest.path.lower().rstrip("/")
        if host in {"169.254.169.254", "metadata.google.internal", "fd00:ec2::254"}:
            return path.startswith(("/latest/", "/metadata/", "/computemetadata/", "/hetzner/"))
        if host in {"localhost", "127.0.0.1", "::1"}:
            return (path in {"/admin", "/server-status", "/etc/passwd", "/actuator/env"}
                    or path.startswith(("/latest/meta-data", "/admin/"))
                    or dest.port in {22, 2375, 3306, 5432, 6379, 9200, 11211})
    except ValueError:
        return False
    return False


def embedded_destination(path, pairs):
    path = unquote(path) if "%" in path else path
    route = NESTED_ROUTE.fullmatch(path)
    if route and sensitive_reference(route[1], fetch_field=not path.lower().startswith("/api/"), decode=False):
        return True
    for key, value in pairs:
        field = key.lower()
        if (field in URL_FIELDS and field != "url") or field in {"q", "query", "search", "input"}:
            if ((field in URL_FIELDS and private_target(value))
                    or sensitive_reference(value, fetch_field=field in URL_FIELDS)):
                return True
    return False


# A second decoding pass is bounded. Keep the original detector input intact.
EVENT_TAG = re.compile(r"<[a-z][^<>]{0,320}?[\s/]on[a-z]{3,24}\s*=\s*['\"]?\s*[^'\"\s>]", re.I)
EVENT_CALL = re.compile(r"""[\s'"/]on[a-z]{3,24}\s*=\s*['"]?\s*(?:alert|confirm|prompt|eval|fetch)\s*\(""", re.I)
CODE_CALL = re.compile(r"\b(?:system|shell_exec|passthru|popen|proc_open|phpinfo|exec|eval|assert)\s*\(", re.I)
CODE_CONTEXT = re.compile(r"<\?php\b|(?:^|[?&])(?:cmd|exec|command|shell|code|payload|system)\s*=|"
                          r"\b(?:base64_decode|gzinflate)\s*\(|\bphpinfo\s*\(\s*\)", re.I)
SHELL_CHAIN = re.compile(r"(?:[;|]|\$\(|&&)\s*(?:/(?:usr/)?s?bin/)?"
                         r"(?:uname|nslookup|chmod|ping|powershell|whoami|wget|curl|bash|cat|sh|id)"
                         r"(?=\s|[|;)]|$)", re.I)


def syntax_features(path, query):
    # Frozen input contract for existing ML artifacts. Rule evidence below is field-local.
    text = unquote(unquote(path[:MAX_PATH] + "?" + query[:MAX_QUERY]).replace("+", " "))
    return tuple(int(bool(pattern.search(text))) for pattern in
                 (EVENT_TAG, EVENT_CALL, CODE_CALL, CODE_CONTEXT, SHELL_CHAIN))


def login_route(path):
    route = path[:MAX_PATH].lower().rstrip("/")
    return route in LOGIN_PATHS or route.endswith("/wp-login.php")


def submission_route(method, path):
    if method != "POST":
        return None
    route = path[:MAX_PATH].lower().rstrip("/")
    if login_route(route):
        return "login"
    if route.endswith("/xmlrpc.php"):
        return "xmlrpc"
    return None


MISSING_PATH_LIMIT = 40
ASSET_SUFFIXES = (".js", ".css", ".map", ".jpg", ".jpeg", ".png", ".gif", ".svg",
                  ".ico", ".webp", ".woff", ".woff2", ".ttf", ".avif", ".mp4")


def missing_path(method, status, path):
    """Collapse common dynamic routes and ignore broken static asset bundles."""
    if method != "GET" or status != 404:
        return None
    route = path[:MAX_PATH].lower().rstrip("/")
    if not route or route.endswith(ASSET_SUFFIXES):
        return None
    return re.sub(r"[a-f0-9]{12,}|\d+", "#", route)


PRIVATE_LANS = tuple(ipaddress.ip_network(block) for block in
                     ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
TRACK_FIELDS = {"siteid", "pvid", "visitorid", "res", "browser", "device", "rec", "wmcaction"}
DIRECTIVE = re.compile(r"^(?:field|template|expression|code|payload)=[^\r\n]{0,256}:exec:\s*\S", re.I)
SHELL_PROGRAM = re.compile(
    r"^(?:command|cmd|shell|exec)=\s*(?:/(?:usr/)?s?bin/)?(?:bash|sh|powershell|cmd(?:\.exe)?)"
    r"\s+(?:-c|/c|-command|-encodedcommand)\s+\S", re.I)


PAGE_FIELDS = TRACK_FIELDS | {"url", "rand", "h", "m", "s", "uid", "pid", "fvts", "vc",
    "idn", "refts", "lvts", "fullref", "send_image", "pdf", "qt", "rp", "wma", "dir",
    "fla", "java", "gears", "ag", "cookie", "gtms", "os"}


SUBSTITUTION = re.compile(
    r"(?:^|[=/\s])\x60\s*uname\s+-[a-zA-Z]{1,12}\s*\x60", re.I)
RUNTIME_CALL = re.compile(
    r"\bjava\.lang\.Runtime\.getRuntime\(\)\.exec\s*\(|"
    r"\b(?:os|subprocess)\.(?:popen|system|check_output)\s*\(|"
    r"\b__import__\(['\"]os['\"]\)\.(?:system|popen)\s*\(|"
    r"\|\s*(?:map|filter|reduce)\s*\(\s*['\"](?:system|exec|shell_exec)['\"]", re.I)
CLIENT_INVOCATION = re.compile(r"^\s*(?:curl|wget)\s+https?://[^\s=]+=$", re.I)


def execution_context(value):
    # Keep the frozen model's syntax features unchanged. Work within one field.
    if "/**/" in value or "\x00" in value:
        value = value.replace("/**/", " ").replace("\x00", " ")
        if SHELL_CHAIN.search(value) or COMMAND_PATTERN.search(value):
            return True
    if value.partition("=")[0].lower() in {"cmd", "command", "exec", "shell", "payload", "code"}:
        if RUNTIME_CALL.search(value.partition("=")[2]):
            return True
    # A bare field name can itself contain a complete client invocation.
    # Require an explicit URL and an empty value, never join adjacent fields.
    if value.endswith("=") and CLIENT_INVOCATION.fullmatch(value):
        return True
    if "\x60" in value and SUBSTITUTION.search(value):
        return True
    return any(mark in value for mark in ("{{", "${", "#{", "%{")) and RUNTIME_CALL.search(value)


def page_beacon(pairs, query):
    """Only after analytics_reference. Request shape is evidence, never authorization."""
    fields = {key.lower(): value for key, value in pairs}
    extra = fields.keys() - PAGE_FIELDS
    if (len(query) >= 1024 or not PAGE_FIELDS <= fields.keys()
            or extra not in ({"action_name"}, {"ping"})
            or fields.get("ping", "1") != "1"):
        return False
    # Keep links, nested targets, query strings and sensitive routes on alert.
    route = urlsplit(fields["url"]).path.lower()
    if ("//" in route or set(route.split("/")) & {
            "admin", "api", "internal", "metadata", "latest", "config", "debug",
            "metrics", "health", "status", "actuator", "server-status", "manager"}):
        return False
    return (re.fullmatch(r"https?://[0-9.]+/[a-zA-Z0-9_/-]{0,96}", fields["url"]) is not None
            and re.fullmatch(r"[0-9]{1,10}", fields["siteid"])
            and re.fullmatch(r"[0-9a-fA-F]{16}", fields["visitorid"])
            and re.fullmatch(r"[a-zA-Z0-9]{6}", fields["pvid"])
            and re.fullmatch(r"[0-9]{2,5}x[0-9]{2,5}", fields["res"])
            and all(re.fullmatch(r"[0-9]{10}", fields[k]) for k in ("fvts", "lvts"))
            and all(re.fullmatch(r"[0-9]{1,2}", fields[k]) and int(fields[k]) < limit
                    for k, limit in (("h", 24), ("m", 60), ("s", 60))))


def analytics_reference(method, path, pairs, query):
    """Recognize a page-view reference, retaining a private URL note for review."""
    if method != "GET" or path != "/" or len(query) >= MAX_QUERY or query.count("&") >= MAX_FIELDS:
        return False
    fields = {key.lower(): value for key, value in pairs}
    if (len(fields) != len(pairs) or not TRACK_FIELDS <= fields.keys()
            or fields.get("wmcaction") != "wmcTrack" or fields.get("rec") != "1"
            or fields.keys() & URL_FIELDS != {"url"}):
        return False
    value = fields["url"]
    if any(c in value for c in "\\@\r\n\t") or value != value.strip():
        return False
    try:
        parsed = urlsplit(value)
        ip = ipaddress.IPv4Address(parsed.hostname or "")
        return (parsed.scheme in {"http", "https"} and parsed.netloc == str(ip)
                and any(ip in network for network in PRIVATE_LANS))
    except ValueError:
        return False


def evaluate(path, query="", ua="", status=200, *, honeytokens=(), failed_logins=0, notes=None,
             analytics_only=None, form_private=False, forwarded_flags=(),
             method="GET", form_signal=False, submissions=0, missing_count=0, request_count=0, login_threshold=10, flood_threshold=300):
    path = path[:MAX_PATH]
    pairs = parse_qsl("&".join(query[:MAX_QUERY].split("&", MAX_FIELDS)[:MAX_FIELDS]), keep_blank_values=True)
    # Decode only within a field. Never turn an encoded separator into a new parameter.
    inputs = [unquote(path)] + [k + "=" + v for k, v in pairs]
    inputs += [unquote(value) for value in inputs if "%" in value]
    sql_inputs = [sql_view(value) for value in inputs]
    hits = [name for name, pattern in PATTERNS.items()
            if any(pattern.search(value) for value in (sql_inputs if name.startswith("sqli_") else inputs))]
    if "xss" not in hits and any(EVENT_TAG.search(v) or EVENT_CALL.search(" " + v) for v in inputs):
        hits.append("xss")
    if "command_injection" not in hits and any(
            SHELL_CHAIN.search(v) or DIRECTIVE.search(v) or SHELL_PROGRAM.search(v)
            or execution_context(v)
            or (CODE_CALL.search(v) and CODE_CONTEXT.search(v)) for v in inputs):
        hits.append("code_execution_probe")
    if form_signal is True and method in {"POST", "PUT", "PATCH"}:
        hits.append("form_execution_signal")
    if form_private is True and method in {"POST", "PUT", "PATCH"}:
        hits.append("form_private_url")
    if "cookie_execution_syntax" in forwarded_flags:
        hits.append("cookie_execution")
    if "cookie_private_destination" in forwarded_flags:
        hits.append("cookie_private_url")
    if "forwarded_execution_syntax" in forwarded_flags:
        hits.append("forwarded_execution")
    if "forwarded_private_destination" in forwarded_flags:
        hits.append("forwarded_private_url")
    route = submission_route(method, path)
    if route and submissions >= max(30 if route == "login" else 60, login_threshold):
        hits.append("auth_post_burst")
    if embedded_destination(inputs[0], pairs):
        hits.append("ssrf_params")
    elif any(k.lower() == "url" and (private_target(v) or sensitive_reference(v, fetch_field=True))
             for k, v in pairs):
        if analytics_reference(method, path, pairs, query):
            if notes is not None:
                notes.append("private_analytics_url")
            if analytics_only is not True and not (analytics_only is None and page_beacon(pairs, query)):
                hits.append("ssrf_params")
        else:
            hits.append("ssrf_params")
    if re.search(r"\b(?:sqlmap|nikto|nuclei|masscan|zgrab)\b", ua[:MAX_UA], re.I):
        hits.append("scanner_ua")
    if path.lower().rstrip("/") in SENSITIVE_PATHS or inputs[0].lower().rstrip("/") in SENSITIVE_PATHS:
        hits.append("sensitive_path")
    if path in honeytokens:
        hits.append("honeytoken")
    if login_route(path) and status in {401, 403} and failed_logins >= login_threshold:
        hits.append("login_brute_force")
    if request_count >= flood_threshold:
        hits.append("request_flood")
    if status == 404 and missing_count >= MISSING_PATH_LIMIT:
        hits.append("path_enumeration")
    return [Finding(name, *RULES[name]) for name in hits]
