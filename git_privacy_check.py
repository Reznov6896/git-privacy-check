#!/usr/bin/env python3
"""Check a folder or a git history for private details before it goes public.

Looks for your own list of words, the real values of your secrets, private IP and MAC
addresses, email addresses and home folders, in files, file names, commit messages, tags,
branch names and commit authors. It never prints the value it found, only where. Names of
files, branches and tags are shown as they are.

Exit codes: 0 clean, 1 something to remove, 2 the check could not run,
3 no text to remove but there are files it can't read, to look at yourself.
"""
import argparse
import codecs
import collections
import fnmatch
import html
import ipaddress
import os
import re
import stat
import subprocess
import sys
import tomllib
import traceback
import unicodedata
from urllib.parse import unquote as percent_decode

__version__ = "1.0.0"

CHECKS = ("word", "secret", "private-ip", "mac", "email", "home-path", "identity", "pattern")
CONFIG_KEYS = {"words", "whole_words", "words_files", "env_files", "password_files",
               "not_secret", "allow", "identity", "disable", "patterns"}
MIN_SECRET = 8
MIN_WORD = 3

SECRET_NAME = re.compile(r"PASS(?!THROUGH)|PWD|MDP|PSK|TOKEN|SECRET|KEY(?!CLOAK|BOARD|MAP)|WEBHOOK|CREDENTIAL|COOKIE|SALT|JWT"
                         r"|PRIVATE|MNEMONIC|AUTH(?!ORS?(?![A-Z])|ENTIK|ELIA)|(?<![A-Z])(?:PW|PIN|SEED|DSN)(?![A-Z])", re.I)
NOT_SECRET_NAME = re.compile(r"[._-]file$|\.(?:external|environment|name)$", re.I)
NOT_SECRET_VALUE = re.compile(r"(?:true|false|yes|no|on|off|null|none|~|-----(?:BEGIN|END) .*"
                              r"|\$\{[^}]*\}|(?-i:\$[A-Z_][A-Z0-9_]*)|!(?:secret|env_var|include\w*)\s.*|\{\{.*\}\})?", re.I | re.S)
DEFAULT_VALUE = re.compile(r"\$\{\w+:?[-=+](.+)\}")
URL_PASSWORD = re.compile(r"://[^/:@\s\"']*:(?=([^@\s]+)@)([^\s/\"']+)@")
URL_TOKEN = re.compile(r"://([^/:@\s\"']{20,})@")  # https://TOKEN@host. A shorter one is more likely a user name
LEAD = re.compile(r"[\s{,-]*(?:(?:export|set|env|arg)\s+)?", re.I)
PAIR = re.compile(r"""(?:"([^"]*)"|'([^']*)'|(["']?)([^\W\d][\w.-]*))\s*[=:]\s*""")
INLINE_PAIR = re.compile(r"([\w.-]+)=([^\s\"',;&]+)")
QUOTED = {'"': re.compile(r'"((?:[^"\\]|\\.)*)"'), "'": re.compile(r"'((?:[^']|'')*)'")}
# a secret that was turned off with a # is often still a real one, but it can also be the example of the documentation
COMMENTED = re.compile(r"[#;/\s]+(?:export\s+)?([\w.-]+)=(?!\$)(\S+)\s*")
BLOCK = re.compile(r"[|>][+\-\d]*\s*(?:#.*)?")

IPV4 = re.compile(r"(?<!\d)(?<!\d\.)(?<!\b[vV])(\d{1,3}(?:\.\d{1,3}){3})(/\d{1,2})?(?!\d)")
IPV4_IN_NAME = re.compile(r"(?<!\d)(?<!\d[-_])(ip-)?(\d{1,3}([-_])\d{1,3}\3\d{1,3}\3\d{1,3})(?![-_]?\d)", re.I)
IPV4_REVERSE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3,4})in-addr\.arpa", re.I)
IPV6 = re.compile(r"(?<![\w:.])(f[cde][0-9a-f]{2}:[0-9a-f:]+)(/\d{1,3})?", re.I)
PRIVATE_RANGES = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10")
PRIVATE_NETWORKS = [ipaddress.ip_network(n) for n in PRIVATE_RANGES]
# two hex digits, repeated: 6 groups is a MAC, 7 a DHCP client id, 8 is the EUI-64 Zigbee and Thread devices use,
# anything longer is a fingerprint
HEX_PAIRS = re.compile(r"(?<![0-9a-z])[0-9a-f]{2}(?:([:_-])[0-9a-f]{2})(?:\1[0-9a-f]{2})+(?![0-9a-z])", re.I)
HEX_DOTTED = re.compile(r"(?<![\w.])(?=[\d.]*[a-f])(?=[a-f.]*\d)[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}(?!\w|\.\w)", re.I)
EMAIL = re.compile(r"(?<![\w.%+-])([\w.%+-]+)@((?:[\w-]+\.)+(?:xn--[a-z0-9-]+|[^\W\d_]{2,}))(?![^\W_])", re.I)
NOT_EMAIL = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|service|socket|timer|mount|target)$", re.I)
PUBLIC_DOMAIN = re.compile(r"(?:^|\.)(?:example(?:\.(?:com|net|org))?|test|invalid|localhost)$"
                           r"|^users\.noreply\.github\.com$", re.I)
SSH_ALGORITHM = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)+@(?:openssh\.com|libssh\.org)", re.I)  # chacha20-poly1305@openssh.com
# folders that can have a whole system, or the C: drive, under them
ROOTS = r"/(?:var|usr|srv|run|mnt|media|data|export|host|host_mnt|rootfs|backups?|cygdrive|volume\d+|Volumes|System|private)"
HOME = re.compile(r"(?:(?:(?<![\w.])|(?<=-[A-Za-z]))(?:" + ROOTS + r"(?:/[\w.-]+){0,6})?/(?:homes?|Users)/"
                  r"|(?<![\w.])/[A-Za-z]/Users/|(?i:(?<![\w.])(?:/mnt|/cygdrive)?/[cde]/users/)"
                  r"|(?i:[a-z]:\\+users\\+|(?<![a-z])[a-z]:/+users/+|\\[a-z]\$\\+users\\+)"
                  r"|(?i:wsl(?:\$|\.localhost)[\\/]+[\w.-]+[\\/]+)home[\\/]+)"
                  r"([^/\\\s\"'`<>$%{}()\[\]|:;,*]+)")
GENERIC_USERS = {"user", "username", "youruser", "yourname", "you", "me", "name", "runner", "runneradmin", "pi",
                 "node", "vscode", "ubuntu", "debian", "linuxbrew", "app", "shared", "public", "default", "..."}

# \n, \u00e9, \u{e9}, \xe9 and \303\251 as source code and JSON write them, and a backslash that only protects what follows
ESCAPE = re.compile(r"\\+(?:u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\}|U([0-9a-fA-F]{8}))|((?:\\+x[0-9a-fA-F]{2})+)"
                    r"|((?:\\+[0-3][0-7]{2})+)|\\+[nrtabfv0]|(\\+)(?=[^\w\\])|\\{2,}")
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
LETTERS = str.maketrans({"ø": "o", "ł": "l", "đ": "d", "ð": "d", "ı": "i", "œ": "oe", "æ": "ae"})

# text for git, but nothing a line search can read
OPAQUE_NAME = re.compile(r"\.(?:pdf|ps|eps)$", re.I)
OPAQUE_START = re.compile(rb"(?:\xef\xbb\xbf)?\s*(?:%PDF-|%!PS|version https://git-lfs)")
OPAQUE_LINE = re.compile(rb"[\x00-\x08\x0e-\x19\x1c-\x1f]|^oid sha256:[0-9a-f]{64}|^begin [0-7]{3} \S"
                         rb"|\"(?:image/(?:png|jpeg|gif|webp)|application/pdf)\"\s*:\s*[\[\"]")
ENCODED = re.compile(rb"[A-Za-z0-9+/_-]{1000}|;base64,[A-Za-z0-9+/_-]{100}")
ENCODED_LINE = re.compile(rb"[A-Za-z0-9+/]{60,76}\r?")
SIGNATURE = re.compile(rb"^-----BEGIN (PGP SIGNATURE|SSH SIGNATURE|SIGNED MESSAGE)-----$.*?^-----END \1-----$", re.M | re.S)
SIGNATURE_LINE = re.compile(rb"^(?:[A-Za-z0-9+/=]{40,}|=[A-Za-z0-9+/]{4})$", re.M)


class CannotCheck(Exception):
    """The check can't give an answer, which must never look like a pass."""


def as_windows_text(error):
    return error.object[error.start:error.end].decode("cp1252", "replace"), error.end


codecs.register_error("as-windows-text", as_windows_text)


def decode(raw):
    """UTF-8, and cp1252 for the bytes that aren't. A NUL is one half of a UTF-16 character that git took for text."""
    return raw.replace(b"\0", b"").decode("utf-8", "as-windows-text")


def decodings(raw):
    """The same bytes as each encoding they could be in: when they aren't UTF-8 they can come from an old console too."""
    text = decode(raw)
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return [text, raw.replace(b"\0", b"").decode("cp850")]
    return [text]


def fold(text):
    """Same form for every spelling of a word: case, accents typed in one or two code points or left out, invisible characters."""
    if text.isascii():
        return text.lower()
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c) and unicodedata.category(c) != "Cf")
    return text.casefold().translate(LETTERS)


def unescape(m):
    code = m[1] or m[2] or m[3]
    if code:
        return chr(int(code, 16)) if int(code, 16) < 0x110000 else " "
    if m[4]:
        return decode(bytes.fromhex(m[4].replace("\\", "").replace("x", "")))
    if m[5]:
        return decode(bytes(int(n, 8) for n in m[5].replace("\\", " ").split()))
    if m[6]:
        return ""
    return "\\" if m[0].endswith("\\") else " "


def readings(line):
    """The line as it is, then without its URL and HTML escapes, then without its backslash escapes either."""
    if "\x1b" in line:
        line = ANSI.sub("", line)
    yield line
    plain = line
    if "%" in line or "&" in line:
        plain = html.unescape(percent_decode(percent_decode(line, errors="as-windows-text"), errors="as-windows-text"))
        if plain != line:
            yield plain
    if "\\" in plain and (last := ANSI.sub("", ESCAPE.sub(unescape, plain))) != plain:
        yield last


def read_lines(path):
    path = os.path.expanduser(path)
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError as e:
        raise CannotCheck(f"can't read {path}: {e.strerror}") from None
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):  # Notepad and PowerShell 5
        raw = raw.decode("utf-16", "replace").encode()
    if b"\0" in raw:
        raise CannotCheck(f"{path} isn't a text file, or not in UTF-8")
    return [decode(line).rstrip() for line in raw.removeprefix(codecs.BOM_UTF8).split(b"\n")]


def is_secret(name):
    return bool(SECRET_NAME.search(name)) and not NOT_SECRET_NAME.search(name)


def indentation(line):
    return len(line) - len(line.lstrip())


def lines_below(lines, start):
    """The block under a "key: |" line."""
    for line in lines[start + 1:]:
        if line and indentation(line) <= indentation(lines[start]):
            return
        yield line.strip()


def lines_to_quote(lines, start, quote):
    """The rest of a quoted value that goes over several lines. Nothing when the quote is never closed."""
    found = []
    for line in lines[start + 1:]:
        before, closed, _ = line.partition(quote)
        found.append(before.strip())
        if closed:
            return found
    return []


def settings(lines):
    """(name, value) for each setting in the lines of a .env, YAML, JSON or compose file.

    Not a real parser for any of them. When a line can be read in two ways it gives both values:
    one that isn't a secret is never found anywhere, one that is missing would go unnoticed.
    """
    parents = []  # keys that look like a secret and have their values on the lines below
    for i, line in enumerate(lines):
        text = line.strip()
        if not text or text.startswith(("#", "//", ";")):
            continue
        indent = indentation(line)
        while parents and (indent < parents[-1][0] or (indent == parents[-1][0] and not text.startswith("-"))):
            parents.pop()
        above = parents[-1][1] if parents else ""
        start = LEAD.match(line).end()
        flow = "{" in line[:start]
        m = PAIR.match(line, start)
        inline = INLINE_PAIR.findall(line, m.end() if m else 0)
        yield from inline
        if not m and above:
            yield above, text.lstrip("- ").strip("\"',")
        elif not m and not inline and is_secret(line):  # "ENV NAME value", .netrc, XML
            yield from ((f"line {i + 1}, secret", v) for v in re.split(r"[\s\"'<>]+", line)
                        if len(v) >= MIN_SECRET and not is_secret(v))
        while m:
            name = f"{above}.{m[1] or m[2] or m[4]}".lstrip(".")
            rest, end = line[m.end():], None
            if tag := re.match(r"(?:(?:&[\w-]+|!!\w+)\s+)+", rest):
                line = line[:m.end()] + rest[tag.end():]
                rest = line[m.end():]
            if rest[:3] in ('"""', "'''"):
                value, closed, _ = rest[3:].partition(rest[:3])
                yield name, value
                if not closed:
                    yield from ((name, v) for v in lines_to_quote(lines, i, rest[:3]) if len(v) >= MIN_SECRET)
            elif rest[:1] in QUOTED:
                if closed := QUOTED[rest[0]].match(rest):
                    yield name, closed[1]
                    if rest[0] == '"':
                        yield from ((name, re.sub(r"\\(.)", r"\1", v)) for v in re.split(r"\\[nr]", closed[1])
                                    if len(v) >= MIN_SECRET)
                    else:
                        yield name, closed[1].replace("''", "'")
                    end = m.end() + closed.end()
                else:
                    yield name, rest[1:]
                    yield from ((name, v) for v in lines_to_quote(lines, i, rest[0]) if len(v) >= MIN_SECRET)
            elif m[3]:  # "NAME=value", the quotes are around both
                yield name, rest[:rest.rfind(m[3])] if m[3] in rest else rest
            elif not rest:
                if is_secret(name):
                    parents.append((indent, name))
            elif BLOCK.fullmatch(rest):
                yield from ((name, v) for v in lines_below(lines, i) if len(v) >= MIN_SECRET)
            elif flow and rest[0] not in "{[":
                value = re.split(r"[,}\]]", rest)[0]
                yield name, value.strip()
                end = m.end() + len(value)
            else:
                yield name, re.split(r"\s+#", rest)[0].rstrip("," if m[1] or m[2] else "")
                if rest[0] in "{[":
                    flow, end = True, m.end()
                    if is_secret(name) and rest.rstrip()[-1] in "{[":
                        parents.append((indent, name))
                    yield from ((name, v) for v in re.split(r"[\s,\[\]{}\"']+", rest) if len(v) >= MIN_SECRET)
            if end is None:
                break
            m = PAIR.match(line, end + re.match(r"[\s,;{}\[\]]*", line[end:]).end())


class Rules:
    def __init__(self, config=None):
        config = config or {}
        unknown = set(config) - CONFIG_KEYS
        if unknown:
            raise CannotCheck("unknown key in the config: " + ", ".join(sorted(unknown)))
        for key in CONFIG_KEYS - {"patterns"}:
            value = config.get(key, [])
            if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
                raise CannotCheck(f"{key} must be a list of non-empty strings")
        self.disabled = set(config.get("disable", []))
        if self.disabled - set(CHECKS):
            raise CannotCheck("unknown check in disable: " + ", ".join(sorted(self.disabled - set(CHECKS))))
        self.allow = [self._regex(a, "allow") for a in config.get("allow", [])]
        self.identities = config.get("identity", [])
        self.words = self._words(config)
        self.not_secret = set(config.get("not_secret", []))
        self.short_secrets = 0
        self.commented_secrets = 0
        self.secrets = self._secrets(config)
        self.patterns = self._patterns(config.get("patterns", []))
        self._self_test()

    @staticmethod
    def _regex(text, where):
        try:
            return re.compile(text, re.I)
        except re.error as e:
            raise CannotCheck(f"bad regular expression in {where}: {e}") from None

    def _words(self, config):
        entries = [(f"words, entry {i}", w, False) for i, w in enumerate(config.get("words", []), 1)]
        entries += [(f"whole_words, entry {i}", w, True) for i, w in enumerate(config.get("whole_words", []), 1)]
        for path in config.get("words_files", []):
            found = [(f"{os.path.basename(path)}, line {i}", w, False)
                     for i, w in enumerate(map(str.strip, read_lines(path)), 1) if w and not w.startswith("#")]
            if not found:
                raise CannotCheck(f"no word in {path}")
            entries += found
        words = []
        for label, word, whole in entries:
            parts = fold(word).split()
            if len("".join(parts)) < MIN_WORD:
                raise CannotCheck(f"{label}: too short, it would match everywhere (minimum {MIN_WORD} characters)")
            regex = r"[\W_]+".join(map(re.escape, parts))  # "Elm Street" is also Elm-Street and Elm%20Street
            if whole:
                regex = rf"(?<![^\W_]){regex}\d{{0,3}}(?![^\W_])"
            words.append((label, parts, re.compile(regex) if whole or len(parts) > 1 else None))
        return words

    def _secrets(self, config):
        secrets = {}
        for path in config.get("env_files", []):
            lines = read_lines(path)
            found, above = [], ""
            for name, value in settings(lines):
                key = name.rsplit(".", 1)[-1].lower()
                if key == "name":
                    above = value.strip()
                elif key == "value" and is_secret(above):  # Kubernetes: "- name: DB_PASSWORD", then "value: ..."
                    name = above
                if is_secret(name):
                    found.append((value, name))
            for i, line in enumerate(lines, 1):
                if (m := COMMENTED.fullmatch(line)) and line.lstrip()[0] in "#;/":
                    self.commented_secrets += is_secret(m[1]) and len(m[2]) >= MIN_SECRET
                m = PAIR.match(line, LEAD.match(line).end())
                name = m and (m[1] or m[2] or m[4]) or f"line {i}"
                found += [(v, name) for pair in URL_PASSWORD.findall(line) for p in pair for v in (p, percent_decode(p))]
                found += [(token, name) for token in URL_TOKEN.findall(line)]
            self._add_secrets(secrets, found, path)
        for path in config.get("password_files", []):
            self._add_secrets(secrets, [(v.strip(), f"line {i}") for i, v in enumerate(read_lines(path), 1)], path, False)
        return secrets

    def _add_secrets(self, secrets, found, path, references=True):
        """References to another setting, like ${OTHER}, are left out, but not the default value they can have."""
        values = {}
        for value, name in found:
            value = value.strip()
            if references:
                if m := DEFAULT_VALUE.fullmatch(value):
                    value = m[1]
                if NOT_SECRET_VALUE.fullmatch(value):
                    continue
                values.setdefault(value.replace("$$", "$"), name)  # how a compose file writes a $
            if value:
                values.setdefault(value, name)
        usable = {value: name for value, name in values.items() if len(value) >= MIN_SECRET}
        self.short_secrets += len(set(values.values()) - set(usable.values()))
        if not usable:
            raise CannotCheck(f"no secret of {MIN_SECRET} characters or more in {path}")
        for value, name in usable.items():
            if name in self.not_secret or value in self.not_secret:
                continue
            secrets.setdefault(value, f"{name} in {os.path.basename(path)}")

    def _patterns(self, entries):
        patterns = []
        if not isinstance(entries, list):
            raise CannotCheck("patterns must be [[patterns]] tables")
        for entry in entries:
            if (not isinstance(entry, dict) or set(entry) != {"name", "regex", "example"}
                    or not all(isinstance(v, str) for v in entry.values())):
                raise CannotCheck("each [[patterns]] needs name, regex and example")
            patterns.append((entry["name"], self._regex(entry["regex"], "patterns"), entry["example"]))
        return patterns

    def _self_test(self):
        """A rule that can't match anything is worse than no rule, so each one has to find its own sample first."""
        samples = [("private-ip", str(network[0x5b49]), f"address in {network}") for network in PRIVATE_NETWORKS]
        samples += [("mac", "5e:91:c3" + ":07:ba:64", "mac"), ("email", "someone" + "@" + "some-domain.net", "email")]
        samples += [("home-path", path, f"home-path like {path[:-7]}...")
                    for path in ("/home" + "/someone", "/Users" + "/someone", "C:" + r"\Users" + r"\someone")]
        for check, sample, what in samples:
            if check not in self.disabled and not any(c == check for c, _ in self.scan(sample)):
                raise CannotCheck(f"your allow list hides every {what}. To turn a check off use disable = [\"{check}\"]")
        for label, parts, _ in self.words:
            if "word" not in self.disabled and ("word", label) not in self.scan(" ".join(parts)):
                raise CannotCheck(f"{label}: can never match, your allow list hides it")
        for name, _, example in self.patterns:
            if "pattern" not in self.disabled and ("pattern", name) not in self.scan(example):
                raise CannotCheck(f"pattern {name}: doesn't match its own example")

    def scan(self, line):
        """List of (check, detail) for one line of text. The value itself is never in the result."""
        found = []
        for text in readings(line):
            found += [f for f in self._scan(text) if f not in found]
        return found

    def _scan(self, line):
        # a secret is a secret even where the allow list applies
        found = [("secret", label) for value, label in self.secrets.items() if value in line]
        for allowed in self.allow:
            line = allowed.sub("_", line)
        if self.words:
            folded = fold(line)
            found += [("word", label) for label, parts, regex in self.words
                      if all(p in folded for p in parts) and (regex is None or regex.search(folded))]
        found += [("pattern", name) for name, regex, _ in self.patterns if regex.search(line)]
        if self._has_private_address(line):
            found.append(("private-ip", ""))
        if any(self._device_mac(m[0]) for m in HEX_PAIRS.finditer(line)) or ("." in line and HEX_DOTTED.search(line)):
            found.append(("mac", ""))
        if "@" in line and any(not self._public_email(*m.groups()) for m in EMAIL.finditer(line)):
            found.append(("email", ""))
        if any(m[1].lower() not in GENERIC_USERS for m in HOME.finditer(line)):
            found.append(("home-path", ""))
        return [f for f in found if f[0] not in self.disabled]

    @staticmethod
    def _has_private_address(line):
        def private(text, prefix=""):
            if f"{text}{prefix}" in PRIVATE_RANGES or f"{text}{prefix}" == "fd00::/8":
                return False  # the range itself says nothing about a network
            if "." in text and ":" not in text:
                text = ".".join(str(int(n)) for n in text.split("."))
            try:
                address = ipaddress.ip_address(text)
            except ValueError:
                try:
                    address = ipaddress.ip_address(text.removesuffix(":"))  # end of a clause
                except ValueError:
                    return False
            return any(address in network for network in PRIVATE_NETWORKS)

        if "." in line:
            for m in IPV4.finditer(line):
                before, after = line[m.start() - 1:m.start()], line[m.end():m.end() + 2]
                # build10.1.2.3 and 10.1.2.3.4 are versions
                version = m[1].startswith("10.") and (before.isalpha() or re.match(r"\.\d", after))
                if not version and private(m[1], m[2] or ""):
                    return True
            for m in IPV4_REVERSE.finditer(line):
                if private(".".join([*reversed(m[1].split(".")[:-1]), "0"][:4])):
                    return True
        if ":" in line and any(private(m[1], m[2] or "") for m in IPV6.finditer(line)):
            return True
        # with dashes in a host name or underscores in an entity name. The ones in 10 look too much like dates, except after "ip-"
        return any((m[1] or not m[2].startswith("10")) and private(m[2].replace(m[3], "."))
                   for m in IPV4_IN_NAME.finditer(line))

    @staticmethod
    def _device_mac(text):
        pairs = re.split("[:_-]", text)
        # AA:BB:CC:DD:EE:FF, 00:11:22:33:44:55 and the like are samples
        return len(pairs) in (6, 7, 8) and any(a != b for a, b in (p.lower() for p in pairs))

    @staticmethod
    def _public_email(user, domain):
        return (user.lower() in ("noreply", "no-reply") or bool(PUBLIC_DOMAIN.search(domain) or NOT_EMAIL.search(domain))
                or bool(SSH_ALGORITHM.fullmatch(f"{user}@{domain}"))
                or (user == "git" and domain.lower() in ("github.com", "gitlab.com", "codeberg.org", "bitbucket.org")))

    def scan_identity(self, name, email):
        found = self.scan(name) + [f for f in self.scan(email) if f[0] != "email"]
        if "identity" in self.disabled:
            return found
        if (name, email) == ("GitHub", "noreply@github.com"):  # commits made on the website
            return found
        if self.identities:
            ok = f"{name} <{email}>" in self.identities
        else:
            user, _, domain = email.partition("@")
            ok = bool(domain) and not NOT_EMAIL.search(domain) and self._public_email(user, domain)
        return found if ok else found + [("identity", "")]


def printable(text):
    """A file name can have a line break or a terminal code in it."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


class Report:
    def __init__(self, rules, binary_ok=()):
        self.rules = rules
        self.binary_ok = binary_ok
        self.findings = {}
        self.unread = {}
        self.encoded_lines = 0  # in a row
        self.commits = 0
        self.lines = 0
        self.items = 0

    def add(self, where, found):
        for check, detail in found:
            self.findings[printable(f"{where}: {check}" + (f" ({detail})" if detail else ""))] = True

    def line(self, where, raw):
        self.lines += 1
        for text in decodings(raw):
            self.add(where, self.rules.scan(text))

    def text(self, where, raw):
        for i, line in enumerate(raw.split(b"\n"), 1):
            self.line(f"{where}:{i}", line)

    def not_read(self, name):
        if not any(fnmatch.fnmatch(name, glob) for glob in self.binary_ok):
            self.unread[printable(name)] = True

    def file_name(self, where, name):
        self.add(f"{where}: file name", self.rules.scan(name))
        if OPAQUE_NAME.search(name):
            self.not_read(name)

    def file_line(self, where, name, number, raw):
        """A line of a file. Some files are text for git and still hide what is in them, like a PDF or a Git LFS pointer."""
        encoded = 60 <= len(raw) <= 77 and ENCODED_LINE.fullmatch(raw)
        self.encoded_lines = self.encoded_lines + 1 if encoded else 0
        if (OPAQUE_LINE.search(raw) or (number <= 3 and OPAQUE_START.match(raw)) or self.encoded_lines == 5
                or (len(raw) >= 100 and ENCODED.search(raw))):
            self.not_read(name)
        self.line(f"{where}:{number}", raw)

    def file(self, where, name, raw):
        if b"\0" in raw:
            self.not_read(name)
            return
        for i, line in enumerate(raw.split(b"\n"), 1):
            self.file_line(where, name, i, line)


def check_path(report, root):
    """A file, or everything in a folder except .git, ignored files included."""
    def fail(error):
        raise CannotCheck(f"can't read {error.filename}: {error.strerror}")

    if not os.path.lexists(root):
        raise CannotCheck(f"{root} doesn't exist")
    if os.path.isdir(root):
        paths = []
        for folder, folders, files in os.walk(root, onerror=fail):
            links = [d for d in folders if os.path.islink(os.path.join(folder, d))]
            paths += [os.path.join(folder, f) for f in files + links if f != ".git"]
            folders[:] = sorted(d for d in folders if d != ".git" and d not in links)
        names = [(p, os.path.relpath(p, root).replace(os.sep, "/")) for p in sorted(paths)]
    else:
        names = [(root, os.path.basename(root))]
    for path, name in names:
        report.items += 1
        report.file_name(name, name)
        try:
            if os.path.islink(path) and path != root:  # git publishes where a link points, not what is there
                report.line(f"{name}: link target", os.fsencode(os.readlink(path)))
                continue
            if not stat.S_ISREG(os.stat(path).st_mode):
                raise CannotCheck(f"{path} is not a regular file")
            with open(path, "rb") as f:
                raw = f.read()
        except OSError as e:
            fail(e)
        report.file(name, name, raw)


class Repo:
    # set by git for its hooks. They win over -C, so --repo would read another repository
    LOCATION = ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
                "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE")

    def __init__(self, path, in_hook=False):
        # the user's own git settings (colors, prefixes, external diff...) must not change what gets read
        self.command = ["git", "--no-replace-objects", "-C", path, "-c", "core.quotePath=false",
                        "-c", "log.showRoot=true", "-c", "log.showSignature=false",
                        "-c", "diff.suppressBlankEmpty=false", "-c", "advice.graftFileDeprecated=false"]
        self.env = {k: v for k, v in os.environ.items() if k != "GIT_DIFF_OPTS" and (in_hook or k not in self.LOCATION)}
        self.env["GIT_GRAFT_FILE"] = os.devnull
        self.objects = None
        if self.run("rev-parse", "--is-shallow-repository").strip() != b"false":
            raise CannotCheck("shallow clone, most of the history is missing. Run: git fetch --unshallow")

    def __enter__(self):
        self.objects = subprocess.Popen([*self.command, "cat-file", "--batch"], env=self.env,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        return self

    def __exit__(self, *_):
        self.objects.stdin.close()
        self.objects.stdout.close()
        self.objects.wait()

    def run(self, *args, stdin=b""):
        r = subprocess.run([*self.command, *args], input=stdin, stdout=subprocess.PIPE, check=False, env=self.env)
        if r.returncode:
            raise CannotCheck(f"git {args[0]} failed")
        return r.stdout

    def read(self, name):
        """Type, id and content of an object, or None three times when the repository doesn't have it."""
        self.objects.stdin.write(os.fsencode(name) + b"\n")
        self.objects.stdin.flush()
        header = self.objects.stdout.readline().split()
        if header[-1:] == [b"missing"]:
            return None, None, None
        if len(header) != 3:
            raise CannotCheck("git cat-file failed")
        sha, kind, size = header
        content = self.objects.stdout.read(int(size) + 1)
        if len(content) != int(size) + 1:
            raise CannotCheck("git cat-file failed")
        return kind.decode(), sha.decode(), content[:-1]

    def published(self, remote):
        """Commits the remote really has. Its tracking branches can't tell: they outlive a change of address."""
        if not remote:
            raise CannotCheck('no remote given, the hook has to pass "$2"')
        addresses = [remote]
        if remote in decode(self.run("remote")).split():
            addresses = decode(self.run("remote", "get-url", "--push", "--all", remote)).splitlines()
        answers = [{line.split(b"\t")[0].decode() for line in self.run("ls-remote", "--", address).splitlines()}
                   for address in addresses]
        return [sha for sha in set.intersection(*answers) if self.read(sha)[0] == "commit"]

    def commits(self, revisions):
        return self.run("rev-list", "--stdin", stdin="\n".join(revisions).encode() + b"\n").decode().split()

    def patches(self, revisions):
        """Every added line of every commit, not only the final state: a push publishes them all."""
        # with -U0 git gives wrong line counts for some merges (seen with 2.53)
        command = [*self.command, "log", "--format=%x00%H", "-p", "-U1", "--inter-hunk-context=0", "-M",
                   "--diff-merges=dense-combined", "--no-color", "--no-notes", "--no-ext-diff", "--no-textconv",
                   "--no-relative", "--submodule=short", "--ignore-submodules=none",
                   "--src-prefix=a/", "--dst-prefix=b/", "--stdin"]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=self.env) as process:
            process.stdin.write("\n".join(revisions).encode() + b"\n")
            process.stdin.close()
            yield from parse_patches(process.stdout)
        if process.returncode:
            raise CannotCheck("git log failed")


HUNK = re.compile(rb"(@@+) (.*?) @@+")
NO_CONTENT = (b"index ", b"mode ", b"old mode ", b"new mode ", b"new file mode ", b"similarity index ", b"dissimilarity index ",
              b"rename from ", b"copy from ", b"--- ", b"+++ ", b"Binary files ", b"\\ No newline")


def unquote(raw):
    """File name as git prints it: in quotes with C escapes when it has special characters."""
    if not raw.startswith(b'"'):
        return raw
    escapes = {b"a": b"\a", b"b": b"\b", b"t": b"\t", b"n": b"\n", b"v": b"\v", b"f": b"\f", b"r": b"\r"}
    return re.sub(rb"\\([0-7]{3}|.)", lambda m: bytes([int(m[1], 8)]) if len(m[1]) == 3 else escapes.get(m[1], m[1]),
                  raw[1:-1])


def header_name(line):
    kind, rest = line.split(b" ", 2)[1:]
    if kind != b"--git":
        return unquote(rest)  # merge: diff --cc name
    # diff --git a/name b/name: both halves are the same length, a rename is corrected by its "rename to" line
    return unquote(rest[:(len(rest) - 1) // 2])[2:]


def parse_patches(stream):
    """Yield (kind, commit, file name, line number, content), kind being file, line or binary."""
    commit, name, deleted, number, new, old = b"", None, False, 0, 0, []
    for raw in stream:
        line = raw.removesuffix(b"\n")
        if new or any(old):
            if line.startswith(b"\\"):  # no newline at end of file
                continue
            marks = line[:len(old)]
            if b"-" in marks:
                old = [n - (marks[i:i + 1] == b"-") for i, n in enumerate(old)]
                continue
            if marks == b"+" * len(old):
                yield "line", commit, name, number, line[len(old):]
            old = [n - (marks[i:i + 1] != b"+") for i, n in enumerate(old)]
            new -= 1
            number += 1
        elif line.startswith((b"\0", b"diff --")):
            if name is not None and not deleted:
                yield "file", commit, name, 0, b""
            name, deleted = None, False
            if line.startswith(b"\0"):
                commit = line[1:]
            else:
                name = header_name(line)
        elif line.startswith(b"@@") and (m := HUNK.match(line)):
            *before, after = [r.split(b",") for r in m[2].split()]
            old = [int(r[1]) if len(r) > 1 else 1 for r in before]
            number, new = int(after[0]), int(after[1]) if len(after) > 1 else 1
        elif line.startswith(b"deleted file mode"):
            deleted = True
        elif line.startswith((b"rename to ", b"copy to ")):
            name = unquote(line.split(b" ", 2)[2])
        elif line.startswith(b"Binary files ") and not deleted:
            yield "binary", commit, name, 0, b""
        elif line and not line.startswith(NO_CONTENT):
            raise CannotCheck("git log gave something unexpected")
    if new or any(old):
        raise CannotCheck("git log stopped in the middle of a patch")
    if name is not None and not deleted:
        yield "file", commit, name, 0, b""


def readable(raw):
    """Without the base64 of a signature, which can look like a short word. Line numbers stay the same."""
    return SIGNATURE.sub(lambda m: SIGNATURE_LINE.sub(b"", m[0]), raw)


def check_header(report, where, raw, own_name=None):
    """All that a commit or a tag has besides files. Returns its fields."""
    header, _, message = raw.partition(b"\n\n")
    fields = []
    for line in header.split(b"\n"):
        if line.startswith(b" ") and fields:
            fields[-1][1] += b"\n" + line[1:]
        else:
            key, _, value = line.partition(b" ")
            fields.append([decode(key), value])
    values = dict(fields)
    versions = [lambda text: text]
    if "encoding" in values:
        versions.append(lambda text: text.decode(decode(values["encoding"])).encode())
    for version in versions:
        try:
            for key, value in fields:
                if key in ("author", "committer", "tagger"):
                    m = re.match(rb"(.*?) ?<(.*)>", version(value))
                    name, email = m.groups() if m else (value, b"")
                    report.add(f"{where}: {key}", report.rules.scan_identity(decode(name), decode(email)))
                elif key == "mergetag":  # a signed tag that was merged, copied in the commit
                    check_header(report, f"{where}: merged tag", value)
                elif key not in ("tree", "parent", "object", "type", "encoding") and value != own_name:
                    report.text(f"{where}: {key}", readable(version(value)))
            report.text(f"{where}: message", readable(version(message).rstrip(b"\n")))
        except (LookupError, UnicodeError):
            pass  # not the encoding it says, already read as UTF-8 or cp1252
    return values


def check_ref(report, repo, ref, where, name):
    """A tag or a branch, down to the files when that isn't a commit. Returns the commit it points to, if any."""
    report.items += 1
    report.add(f"{where}: name", report.rules.scan(name))
    kind, sha, content = repo.read(ref)
    while kind == "tag":
        ref = decode(check_header(report, where, content, name.encode())["object"])
        kind, sha, content = repo.read(ref)
    if kind == "commit":
        return sha
    if kind == "blob":
        report.file(where, where, content)
    elif kind == "tree":
        for entry in filter(None, repo.run("ls-tree", "--full-tree", "-rz", sha).split(b"\0")):
            (_, what, blob), path = entry.split(b"\t", 1)[0].split(), decode(entry.split(b"\t", 1)[1])
            report.file_name(f"{where}: {path}", path)
            if what == b"blob":
                report.file(f"{where}: {path}", path, repo.read(blob.decode())[2])
    else:
        raise CannotCheck(f"can't read {where}")
    return None


def check_commits(report, repo, revisions):
    commits = repo.commits(revisions)
    if not commits:
        return commits
    for sha in commits:
        report.items += 1
        check_header(report, f"commit {sha[:10]}", repo.read(sha)[2])
    names = set()
    for kind, sha, name, number, content in repo.patches(revisions):
        shown = decode(name)
        where = f"commit {sha.decode()[:10]}: {shown}"
        if kind == "line":
            report.file_line(where, shown, number, content)
        elif kind == "binary":
            report.not_read(shown)
        elif name not in names:
            names.add(name)
            report.file_name(where, shown)
    report.commits += len(commits)
    return commits


def check_repo(report, path, base=None, head_only=False):
    """All that would be visible if the repository was public, or only the current branch."""
    with Repo(path) as repo:
        # a branch that is only on the server is as public as the others. Not the stash, which is never pushed
        refs, skipped = [], []
        for line in repo.run("for-each-ref", "--format=%(objectname) %(refname)").splitlines():
            sha, ref = decode(line).split(" ", 1)
            kind = ref.split("/")[1]
            if kind not in ("heads", "remotes", "tags", "notes"):
                skipped.append(kind)
            elif not (kind == "remotes" and ref.split("/", 3)[-1] == "HEAD"):
                refs.append((sha, ref, "branch" if kind in ("heads", "remotes") else kind.removesuffix("s"),
                             ref.split("/", 3 if kind == "remotes" else 2)[-1]))
        head = repo.read("HEAD")[1]
        current = decode(repo.run("rev-parse", "--symbolic-full-name", "HEAD")).strip() if head else ""
        if head_only or base:
            if not head:
                raise CannotCheck("no commit")
            commits = set(check_commits(report, repo, [f"{base}..{head}" if base else head]))
            if not commits:
                raise CannotCheck(f"no commit after {base}")
            others = 0
            for _, ref, kind, name in refs:
                target = repo.read(ref + "^{}")[1]
                if ref == current or (kind == "tag" and target in commits):
                    check_ref(report, repo, ref, f"{kind} {name}", name)
                elif not (kind == "branch" and target == head and name == current.removeprefix("refs/heads/")):
                    others += 1
            if others:
                print(f"note: {others} other branches and tags not checked. Without --head or --base they all are")
        else:
            targets = [check_ref(report, repo, ref, f"{kind} {name}", name) for _, ref, kind, name in refs]
            targets = {t for t in [head, *targets] if t}
            if not targets and not report.items:
                raise CannotCheck("no commit")
            if targets:
                check_commits(report, repo, sorted(targets))
        for kind, count in sorted(collections.Counter(skipped).items()):
            print(f"note: {count} in refs/{printable(kind)} not checked, a normal push doesn't send them")


def check_push(report, path, remote, stdin):
    """What git sends to a pre-push hook: one "local-ref local-sha remote-ref remote-sha" line per ref."""
    with Repo(path, in_hook=True) as repo:
        lines = [line for line in stdin.split("\n") if line]
        published = repo.published(remote)
        if not lines:
            # nothing to push, or another command in the same hook has read the list first (git lfs does)
            local = decode(repo.run("for-each-ref", "refs/heads", "refs/tags", "--format=%(objectname)")).split()
            local = [c for c in (repo.read(sha + "^{}") for sha in local) if c[0] == "commit"]
            if repo.commits([*(c[1] for c in local), *("^" + sha for sha in published)] if local else ["HEAD"]):
                raise CannotCheck("git gave no list of commits. Either there is nothing to push, or the remote "
                                  "has commits you don't have (git pull), or another command in the hook has read "
                                  "the list before this one")
        for line in lines:
            try:
                _, local, remote_ref, _ = line.split(" ")
            except ValueError:
                raise CannotCheck("stdin is not what git gives to a pre-push hook") from None
            if not local.strip("0"):
                continue  # deletes a branch, publishes nothing
            _, kind, name = remote_ref.split("/", 2) if remote_ref.count("/") > 1 else ("", "ref", remote_ref)
            kind = {"heads": "branch", "tags": "tag"}.get(kind, kind)
            commit = check_ref(report, repo, local, f"{kind} {name}", name)
            if commit:
                check_commits(report, repo, [commit, *("^" + sha for sha in published)])
                published.append(commit)


def default_config():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "git-privacy-check", "config.toml")


def load_config(path):
    path = path or default_config()
    try:
        with open(path, "rb") as f:
            return tomllib.loads(f.read().removeprefix(codecs.BOM_UTF8).decode())
    except FileNotFoundError:
        raise CannotCheck(f"no config file at {path}. Use --no-config to run the built-in checks only") from None
    except OSError as e:
        raise CannotCheck(f"can't read {path}: {e.strerror}") from None
    except UnicodeDecodeError:
        raise CannotCheck(f"{path} is not in UTF-8") from None
    except tomllib.TOMLDecodeError as e:
        raise CannotCheck(f"{path}: {e}") from None


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="git-privacy-check", allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter,
        description=__doc__)
    parser.add_argument("paths", nargs="*", metavar="PATH", help="file or folder to check, ignored files included")
    parser.add_argument("--repo", metavar="DIR", help="check this repository: all the commits, branches and tags")
    parser.add_argument("--head", action="store_true", help="with --repo, only the current branch")
    parser.add_argument("--base", metavar="REV", help="with --repo, only the commits of the current branch after REV")
    parser.add_argument("--pre-push", metavar="URL", help="run as a pre-push hook, for the address git gives as $2")
    parser.add_argument("--binary-ok", metavar="GLOB", action="append", default=[],
                        help="files it can't read that you already looked at, can be repeated")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--config", metavar="FILE", help="default: ~/.config/git-privacy-check/config.toml")
    group.add_argument("--no-config", action="store_true", help="built-in checks only, no word and no secret value")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    if (args.base is not None or args.head) and not args.repo:
        parser.error("--head and --base need --repo")
    if args.base is not None and args.head:
        parser.error("--base is already only the current branch")
    if args.pre_push is not None and args.paths:
        parser.error("--pre-push doesn't take a PATH")
    if args.pre_push is not None and (args.base is not None or args.head):
        parser.error("--pre-push doesn't go with --head or --base")
    if args.pre_push is None and not args.repo and not args.paths:
        parser.error("give a PATH or --repo DIR")
    return args


def main(argv=None):
    args = parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="backslashreplace")
    try:
        rules = Rules({} if args.no_config else load_config(args.config))
        report = Report(rules, args.binary_ok)
        if args.pre_push is not None:
            # git writes names in UTF-8, Windows would read them in its own encoding
            check_push(report, args.repo or ".", args.pre_push, decode(sys.stdin.buffer.read()))
        else:
            if args.repo:
                check_repo(report, args.repo, args.base, args.head)
            for path in args.paths:
                check_path(report, path)
            if not report.items:
                raise CannotCheck("nothing to check")
    except (CannotCheck, OSError) as e:
        print(f"CANNOT CHECK: {e}", file=sys.stderr)
        return 2
    except Exception as e:  # noqa: BLE001 - a bug must not look like a result, and its message could have a private value
        frame = traceback.extract_tb(e.__traceback__)[-1]
        print(f"CANNOT CHECK: {type(e).__name__} in {frame.name}, line {frame.lineno}. Please report it", file=sys.stderr)
        return 2
    if rules.short_secrets:
        print(f"note: {rules.short_secrets} secret value(s) under {MIN_SECRET} characters not checked")
    if rules.commented_secrets:
        print(f"note: {rules.commented_secrets} secret value(s) in comments not checked")
    if report.findings:
        print("TO REMOVE:\n" + "\n".join(f"  {f}" for f in report.findings))
    if report.unread:
        print("LOOK AT THESE YOURSELF (binary, PDF, encoded or in Git LFS):\n" + "\n".join(f"  {b}" for b in report.unread))
    if report.findings:
        return 1
    print(f"{'no text to remove' if report.unread else 'CLEAN'}: {report.commits} commits, {report.lines} lines checked, "
          f"{len(rules.words)} words and {len(rules.secrets)} secret values known")
    return 3 if report.unread else 0


if __name__ == "__main__":
    sys.exit(main())
