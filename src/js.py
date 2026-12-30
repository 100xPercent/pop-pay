"""What JavaScript does, copied exactly, so that the guardrail in Python decides as the pop-pay package does

The package is written in TypeScript. A few built-in behaviours of JavaScript differ from Python's and change
decisions or prompt text, so they are reproduced here:

    js_regex()      \\s, \\b and '.' as JavaScript's regular expressions read them
    js_len()        string length in UTF-16 units
    js_number()     a number printed in a template string (250 -> "250", 12.5 -> "12.5")
    js_string()     any JSON value printed in a template string
    js_json()       JSON.stringify without spaces
    js_to_number()  Number(x)
    url_hostname()  new URL(x).hostname
"""
import ipaddress
import json
import math
import re
import unicodedata

JS_SPACE = "\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"  # what \s matches
JS_DOT = "[^\n\r\u2028\u2029]"  # what . matches
SPLIT = re.compile("[" + JS_SPACE + r"\-_./]+")  # /[\s\-_./]+/


# ---------------------------------------------------------------------------------------------------------
# Text and numbers
# ---------------------------------------------------------------------------------------------------------
def js_regex(source, ignore_case=False):
    """Compile a JavaScript regular expression: ASCII \\b and \\w, JavaScript's \\s and '.'."""
    out, i = "", 0
    while i < len(source):
        if source[i] == "\\":
            out += "[" + JS_SPACE + "]" if source[i + 1] == "s" else source[i:i + 2]
            i += 2
        else:
            out += JS_DOT if source[i] == "." else source[i]
            i += 1
    return re.compile(out, re.ASCII | (re.IGNORECASE if ignore_case else 0))


def js_len(s):
    """String length as JavaScript counts it."""
    return len(s.encode("utf-16-le", "surrogatepass")) // 2


def js_slice(s, n):
    """The first n UTF-16 units of s, as s.slice(0, n)."""
    return s.encode("utf-16-le", "surrogatepass")[:2 * n].decode("utf-16-le", "surrogatepass")


def js_number(x):
    """A number as JavaScript prints it: 250 -> '250', 12.5 -> '12.5', 1e21 -> '1e+21', 1e-7 -> '1e-7'."""
    x = float(x)
    if x != x:
        return "NaN"
    if math.isinf(x):
        return "Infinity" if x > 0 else "-Infinity"
    if x == 0:
        return "0"
    sign, x = ("-", -x) if x < 0 else ("", x)
    mantissa, _, exponent = repr(x).partition("e")  # shortest digits that round-trip, as in JavaScript
    whole, _, frac = mantissa.partition(".")
    digits, n = whole + frac, len(whole) + int(exponent or 0)  # value = 0.digits * 10**n
    n -= len(digits) - len(digits.lstrip("0"))
    digits = digits.strip("0")
    k = len(digits)
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    e = ("+" if n > 0 else "-") + str(abs(n - 1))
    return sign + digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + e


def js_string(x):
    """A JSON value as JavaScript turns it into text inside a template string."""
    if isinstance(x, str):
        return x
    if x is None:
        return "null"
    if isinstance(x, bool):
        return "true" if x else "false"
    if isinstance(x, (int, float)):
        return js_number(x)
    if isinstance(x, list):
        return ",".join("" if v is None else js_string(v) for v in x)
    return "[object Object]"


def js_json(x):
    """JSON text as JSON.stringify writes it: no spaces, non-ASCII kept, a lone surrogate as \\udXXX."""
    text = json.dumps(x, ensure_ascii=False, separators=(",", ":"))
    return re.sub("[\ud800-\udfff]", lambda m: f"\\u{ord(m.group()):04x}", text)


def js_json_parse(text):
    """JSON.parse: Python's parser, minus the NaN and Infinity that JavaScript rejects. None reads as null."""
    def reject(name):
        raise ValueError("Unexpected token " + name)
    return None if text is None else json.loads(text, parse_constant=reject)


def js_to_number(x):
    """Number(x) for a JSON value; float('nan') where JavaScript gives NaN."""
    if isinstance(x, bool):
        return 1 if x else 0
    if isinstance(x, (int, float)):
        return x
    if x is None or x == []:
        return 0
    if not isinstance(x, str):
        return math.nan
    s = x.strip("\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
                "\u2028\u2029\u202f\u205f\u3000\ufeff")
    if s == "":
        return 0
    if re.fullmatch(r"0[xX][0-9a-fA-F]+|0[oO][0-7]+|0[bB][01]+", s):
        return int(s[2:], {"x": 16, "o": 8, "b": 2}[s[1].lower()])
    if re.fullmatch(r"[+-]?(Infinity|(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?)", s):
        return float(s.replace("Infinity", "inf"))
    return math.nan


def tokens(s, min_len=1):
    """s.toLowerCase().split(/[\\s\\-_./]+/), empty pieces dropped; min_len in UTF-16 units."""
    return {t for t in SPLIT.split(s.lower()) if t and js_len(t) >= min_len}


# ---------------------------------------------------------------------------------------------------------
# Host name of a URL, after the URL standard that JavaScript's URL class implements
# ---------------------------------------------------------------------------------------------------------
SPECIAL_SCHEMES = {"http", "https", "ftp", "ws", "wss", "file"}
FORBIDDEN_HOST = set("\x00\t\n\r #/:<>?@[\\]^|")
IDNA_IGNORED = set("\u00ad\u034f\u180b\u180c\u180d\u180f\u200b\u2060\u2064\ufeff")
IDNA_IGNORED |= {chr(c) for c in range(0xfe00, 0xfe10)}
IDNA_BAD_CATEGORY = {"Cc", "Cs", "Co", "Cn", "Zs", "Zl", "Zp"}


def url_hostname(url):
    """Host name as `new URL(url).hostname` gives it. Raises ValueError where `new URL(url)` throws.

    Covers what the page addresses of the dataset contain: scheme, user info before '@', port, percent-escapes,
    numeric IPv4 (also as one number), IPv6 in brackets, and non-ASCII names (NFKC, lower case, punycode).
    """
    url = re.sub("[\ud800-\udfff]", "\ufffd", url).strip("".join(map(chr, range(0x21))))
    url = re.sub("[\t\n\r]", "", url)
    m = re.match(r"[A-Za-z][A-Za-z0-9+\-.]*:", url)
    if not m:
        raise ValueError("no scheme")
    scheme, rest = m.group()[:-1].lower(), url[m.end():]
    special = scheme in SPECIAL_SCHEMES
    if scheme == "file":
        m = re.match(r"[/\\]{2}([^/\\?#]*)", rest)
        host = m.group(1) if m and not re.fullmatch(r"[A-Za-z][:|]", m.group(1)) else ""
        host = _host(host, True) if host else ""
        return "" if host == "localhost" else host
    if special:
        authority = re.match(r"[^/\\?#]*", rest.lstrip("/\\")).group()
    elif rest.startswith("//"):
        authority = re.match(r"[^/?#]*", rest[2:]).group()
    else:
        return ""  # e.g. javascript:alert(1), about:blank
    _, at, hostport = authority.rpartition("@")
    if hostport.startswith("["):
        host, bracket, port = hostport.partition("]")
        host, port = host + bracket, port[1:] if port.startswith(":") else ("x" if port else "")
    else:
        host, _, port = hostport.partition(":")
    if not re.fullmatch(r"\d*", port) or (port and int(port) > 65535):
        raise ValueError("bad port")
    if not host:
        if special or at or port:
            raise ValueError("no host")
        return ""
    return _host(host, special)


def _host(host, special):
    """The URL standard's host parser."""
    if host.startswith("["):
        if not host.endswith("]") or "%" in host:
            raise ValueError("bad IPv6 address")
        return "[" + ipaddress.IPv6Address(host[1:-1]).compressed + "]"
    if not special:
        if any(c in FORBIDDEN_HOST for c in host):
            raise ValueError("forbidden character in host")
        return "".join(c if 0x20 <= ord(c) <= 0x7e else "".join(f"%{b:02X}" for b in c.encode()) for c in host)
    raw = re.sub(rb"%([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), host.encode())
    name = _domain_to_ascii(raw.decode("utf-8", "replace"))
    if not name or any(c in FORBIDDEN_HOST or c in "%\x7f" or ord(c) < 0x20 for c in name):
        raise ValueError("forbidden character in host")
    parts = name.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts = parts[:-1]
    if parts[-1].isdigit() or _ipv4_number(parts[-1]) is not None:
        numbers = [_ipv4_number(p) for p in parts]
        too_large = any(n > 255 for n in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers))
        if len(parts) > 4 or None in numbers or too_large:
            raise ValueError("bad IPv4 address")
        value = numbers[-1] + sum(n * 256 ** (3 - i) for i, n in enumerate(numbers[:-1]))
        return ".".join(str(value >> s & 255) for s in (24, 16, 8, 0))
    return name


def _ipv4_number(part):
    """One part of a numeric IPv4 address (decimal, 0x hex, leading-0 octal), or None."""
    if re.fullmatch(r"0[xX][0-9a-fA-F]*", part):
        return int(part[2:] or "0", 16)
    if re.fullmatch(r"0[0-7]+", part):
        return int(part, 8)
    return int(part) if re.fullmatch(r"[0-9]+", part) else None


def _fold(t):
    return unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", t).lower())


def _domain_to_ascii(domain):
    """Unicode host name to its ASCII form (UTS 46 as browsers apply it; simplified validity checks)."""
    mapped = _fold("".join(c for c in domain if c not in IDNA_IGNORED)).replace("\u3002", ".")
    labels = []
    for label in mapped.split("."):
        coded = label.startswith("xn--")
        name = label[4:].encode("ascii").decode("punycode") if coded else label  # ValueError if not punycode
        if coded and (name.isascii() or name != _fold(name) or any(c in IDNA_IGNORED for c in name)):
            raise ValueError("punycode label that is not in its mapped form")
        if not name.isascii():
            if (any(unicodedata.category(c) in IDNA_BAD_CATEGORY or c in "\ufffd\u200c\u200d" for c in name)
                    or unicodedata.category(name[0])[0] == "M"):
                raise ValueError("character not allowed in a host name")
            label = "xn--" + name.encode("punycode").decode("ascii")
        labels.append(label)
    return ".".join(labels)
