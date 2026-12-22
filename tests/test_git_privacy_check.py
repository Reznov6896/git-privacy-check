"""Every value that looks private or secret is built while the tests run, so this file stays clean for any scanner."""
import base64
import binascii
import contextlib
import io
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import git_privacy_check as gpc

LAN = ".".join(["192", "168", "7", "23"])
MAC = ":".join(["3c", "7a", "5e", "01", "b2", "94"])
MAIL = "@".join(["pat", "corp-mail.net"])
HOME = "/".join(["", "home", "patricia", "app"])
NAME, NOREPLY = "pat-dev", "1+pat-dev@users.noreply.github.com"


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return path


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.config = write(self.tmp / "config.toml", 'words = ["zebrafish", "Zoé"]\n')

    def run_tool(self, *args, stdin=""):
        """Exit code and output. No argument given here may print a private value."""
        out = io.StringIO()
        out.reconfigure = lambda **_: None
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), \
                mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin.encode()), "cp1252")):
            try:
                code = gpc.main([str(a) for a in args])
            except SystemExit as e:
                code = e.code
        return code, out.getvalue()

    def check(self, *args, **kwargs):
        return self.run_tool("--config", self.config, *args, **kwargs)

    def assert_each_found(self, check, texts):
        for name, text in texts.items():
            with self.subTest(name):
                code, out = self.file(text)
                self.assertEqual(code, 1, out)
                self.assertIn(f": {check}", out)

    def file(self, content, name="a.txt"):
        return self.check(write(self.tmp / "folder" / name, content))


class Lines(Case):
    def test_clean_text(self):
        code, out = self.file("Nothing private here, version 10.2.3, see user@example.com\n")
        self.assertEqual(code, 0, out)
        self.assertIn("CLEAN", out)

    def test_each_check_finds_its_target_and_never_prints_it(self):
        for check, text in {
            "word": "the ZebraFish-2 box", "private-ip": f"ssh {LAN}", "mac": f"mac:{MAC}",
            "email": f"write to {MAIL}", "home-path": f"in {HOME}",
        }.items():
            with self.subTest(check):
                code, out = self.file(f"first line\n{text}\n")
                self.assertEqual(code, 1, out)
                self.assertIn(f"a.txt:2: {check}", out)
                for value in ("zebrafish", LAN, MAC, MAIL, "patricia"):
                    self.assertNotIn(value, out.lower())

    def test_private_addresses(self):
        rules = gpc.Rules()
        ula = "fd12:" + "3456::1"
        for text in (f"The server is {LAN}.", f"{LAN}:8080", f"{LAN}.nip.io", f"app.{LAN}.nip.io", f"srv{LAN}", f"backup_{LAN}", f"{LAN}/24",
                     "100." + "64.3.2", "172." + "31.0.9", "10." + "1.2.3", ula, f"{ula}: up",
                     "fe80:" + ":1c2f:3ff:fe44:5566%eth0"):
            with self.subTest(text):
                self.assertIn(("private-ip", ""), rules.scan(text))

    def test_public_addresses_and_versions(self):
        rules = gpc.Rules()
        for text in ("100.20.1.1", "172.32.0.1", "192.0.2.10", "8.8.8.8", "v10.1.2.3", "1.192.168.1.1",
                     "10.0.0.0/8", "fc00::/7", "face:b00c", "10.300.1.1"):
            with self.subTest(text):
                self.assertEqual([], rules.scan(text))

    def test_mac(self):
        rules = gpc.Rules()
        eui64 = MAC + ":0a:1b"
        for text in (MAC, MAC.upper().replace(":", "-"), f"[{eui64}]"):
            self.assertIn(("mac", ""), rules.scan(text), text)
        for text in (":".join([MAC] * 3), "00:00:00:00:00:00", "AA:bb:CC:dd:EE:ff", "12:34:56", "2026-12-22"):
            self.assertEqual([], rules.scan(text), text)

    def test_email(self):
        rules = gpc.Rules()
        for text in (MAIL, "pat" + "@nas.local", f"<{MAIL}>,"):
            self.assertIn(("email", ""), rules.scan(text), text)
        for text in ("git@github.com:me/x.git", "Co-Authored-By: Bot <noreply@some-vendor.com>", "icon@2x.png",
                     "actions/checkout@v7", "backup@daily.service", NOREPLY):
            self.assertEqual([], rules.scan(text), text)

    def test_home_path(self):
        rules = gpc.Rules()
        for text in (HOME, "C:" + r"\Users\patricia\x", "C:" + r"\\Users\\patricia", "file://" + HOME,
                     "/Users" + "/patricia"):
            self.assertIn(("home-path", ""), rules.scan(text), text)
        for text in ("/home/user/x", "/home/$USER/x", "/home/<you>/x", "https://site.example/home/page",
                     r"C:\Users\%USERNAME%"):
            self.assertEqual([], rules.scan(text), text)

    def test_accents_and_encodings(self):
        for name, raw in {"utf-8": "chez zoé".encode(), "decomposed": "chez zoe\u0301".encode(),
                          "latin-1": "chez zoé".encode("latin-1"), "no accent": b"chez ZOE"}.items():
            with self.subTest(name):
                self.assertEqual(self.file(raw)[0], 1)

    def test_whole_words(self):
        write(self.config, 'whole_words = ["eva"]\n')
        self.assertEqual(self.file("evaluate, medieval, eva2x")[0], 0)
        for text in ("Eva", "eva_nas", "(eva)", "nas-eva2", "eva01"):
            self.assertEqual(self.file(text)[0], 1, text)


class OtherSpellings(Case):
    """The same private values as other programs write them."""

    def test_addresses(self):
        dashes, encoded = LAN.replace(".", "-"), LAN.replace(".", "_")
        self.assert_each_found("private-ip", {
            "after a written line break": f'print("server:\\n{LAN}")', "in an encoded URL": f"http%3A%2F%2F{LAN}%3A80",
            "encoded twice": f"x%252F{LAN}", "JSON with escaped slashes": '"http:\\/\\/' + LAN + '"',
            "leading zeros": "192.168." + "007.023", "before a date": f"{LAN}.20261222.tar", "after a letter": f"host{LAN}",
            "wildcard DNS": f"https://{dashes}.nip.io", "entity name": f"device_tracker.{encoded}",
            "cloud host name": "ip-10-" + "3-7-23.ec2.internal", "reverse DNS": "23.7." + "168.192.in-addr.arpa",
            "after a color": "\x1b[32m10." + "3.7.23", "after a written color": '"\\u001b[32m10.' + '3.7.23"',
        })

    def test_macs(self):
        self.assert_each_found("mac", {
            "after a written line break": f'"\\n{MAC}"', "DHCP client id": f"id:01:{MAC}", "underscores": MAC.replace(":", "_"),
            "Cisco": "3c7a.5e01" + ".b294",
        })

    def test_home_folders(self):
        user = "patricia"
        self.assert_each_found("home-path", {
            "Git Bash": f"/c/Users/{user}/x", "WSL": f"/mnt/c/Users/{user}/x", "Cygwin": f"/cygdrive/c/Users/{user}",
            "lower case": rf"c:\users\{user}\x", "Fedora Atomic": f"/var/home/{user}/x", "backup": f"/mnt/disk1/old/home/{user}/x",
            "NAS": f"/volume1/homes/{user}/x", "command option": f"docker run -v/home/{user}:/d", "after a written line break": f'"\\n/home/{user}/x"',
            "escaped twice": f"C:\\\\\\\\Users\\\\\\\\{user}", "network share": rf"\\pc\c$\Users\{user}",
            "WSL from Windows": rf"\\wsl$\Ubuntu\home\{user}\x", "file URL": f"file:///C:/Users/{user}/x",
            "encoded URL": f"C%3A%5CUsers%5C{user}", "JSON with escaped slashes": f'"\\/home\\/{user}\\/x"',
        })

    def test_emails(self):
        self.assert_each_found("email", {
            "encoded URL": MAIL.replace("@", "%40"), "HTML": MAIL.replace("@", "&#64;"), "before a dash": f"{MAIL}-2024",
            "not ASCII": "pat@" + "почта.рф",
        })

    def test_words(self):
        write(self.config, 'words = ["zebrafish", "Zoé", "Elm Street", "sacre-coeur", "lukasz"]\n')
        self.assert_each_found("word", {
            "JSON": '{"n": "Zo\\u00e9"}', "JavaScript": r"Zo\u{e9}", "Python bytes": r"b'Zo\xc3\xa9'", "git": r'"Zo\303\251.txt"',
            "HTML": "Zo&eacute;", "URL": "Zo%C3%A9", "latin-1 URL": "Zo%E9", "line with a bad byte": "Zoé ".encode() + b"\xff",
            "DOS console": "Zoé".encode("cp850"), "two spaces": "Elm  Street", "dash": "elm-street", "URL space": "Elm%20Street",
            "shell space": "cd Elm\\ Street", "soft hyphen": "zebra\u00adfish", "zero width space": "zebra\u200bfish",
            "ligature": "Sacré-Cœur", "stroke": "Łukasz",
        })

    def test_no_new_false_alarm(self):
        for text in ("GET /users/list", "/api/users/bob", "https://a.example/home/page", r"App\Users\Controller", r"C:\new\table",
                     "fd00::/8", "2026-12-22-10-30", "2026_12_22_10", "build10.1.2.3", "10.1.2.3.4", "01-02-03-04", "abcd.ef01.py",
                     "chacha20-poly1305@openssh.com", "curve25519-sha256@libssh.org", "pkg@1.2.3-beta.1", r"\033[0m", "100%", "&section=1"):
            with self.subTest(text):
                code, out = self.file(text)
                self.assertEqual(code, 0, out)


class Secrets(Case):
    def setUp(self):
        super().setUp()
        self.password, self.token, self.in_url = (secrets.token_hex(12) for _ in range(3))
        write(self.tmp / ".env", f"# comment\nTZ=Europe/Paris\nexport DB_PASSWORD='{self.password}'\n"
              f"API_TOKEN={self.token} # main\nDATABASE_URL=postgres://app:{self.in_url}@db/app\nPIN_KEY=1234\n"
              "OTHER_SECRET_FILE=/run/secrets/other\nREF_TOKEN=${API_TOKEN}\n")
        write(self.config, f"env_files = ['{self.tmp / '.env'}']\n")

    def test_known_values_are_found(self):
        for value, name in ((self.password, "DB_PASSWORD"), (self.token, "API_TOKEN"), (self.in_url, "DATABASE_URL")):
            code, out = self.file(f"curl -u x:{value}")
            self.assertEqual(code, 1)
            self.assertIn(f"secret ({name} in .env)", out)
            self.assertNotIn(value, out)

    def test_other_values_are_not_secrets(self):
        code, out = self.file("TZ is Europe/Paris, file /run/secrets/other, ${API_TOKEN}, 1234")
        self.assertEqual(code, 0, out)
        self.assertIn("1 secret value(s) under 8 characters", out)
        self.assertIn("3 secret values known", out)

    def test_yaml_and_password_file(self):
        write(self.tmp / "secrets.yaml", f'mqtt_password: "{self.password}"\n')
        write(self.tmp / "pw", f"{self.token}==\n")
        write(self.config, f"env_files = ['{self.tmp / 'secrets.yaml'}']\npassword_files = ['{self.tmp / 'pw'}']\n")
        self.assertEqual(self.file(self.password)[0], 1)
        self.assertEqual(self.file(self.token + "==")[0], 1)

    def test_allow_does_not_hide_a_secret(self):
        with self.config.open("a") as f:
            f.write(f'allow = ["{self.token}"]\n')
        self.assertEqual(self.file(self.token)[0], 1)

    def test_ways_to_write_a_secret(self):
        for name, text in {
            "starts with a dollar": "DB_PASSWORD='$2y$10${}'", "PSK": "WIFI_PSK={}", "PW": "DB_PW={}", "AUTH": "AUTHORIZATION={}",
            "compose list": "      - DB_PASSWORD={}", "quoted compose list": '  - "DB_PASSWORD={}"', "JSON": '  "password": "{}",',
            "JSON on one line": '{{"db": {{"port": 1, "password": "{}"}}}}', "YAML block": "api_key: |\n  {}", "YAML list": "tokens:\n- {}",
            "YAML braces": "db: {{user: a, password: {}}}", "YAML brackets": "tokens: [aaaaaaaaaa, {}]", "TOML": 'token = """{}"""',
            "under a secret name": "mqtt_credentials:\n  user: bob\n  value: {}", "several lines": 'PRIVATE_KEY="---\n{}\n---"',
            "written line breaks": 'PRIVATE_KEY="---\\n{}\\n---"', "default value": "DB_PASSWORD=${{PW:-{}}}",
            "systemd": 'Environment="DB_PASSWORD={}"', "command option": "command: serve --api-key={} --port 1",
            "Windows": 'set "DB_PASSWORD={}"', "Dockerfile": "ENV DB_PASSWORD {}", "netrc": "machine h login u password {}",
            "XML": "<ApiKey>{}</ApiKey>", "one key in JSON": '{{"db": {{"password": "{}"}}}}', "indented JSON": '"tokens": {{\n  "main": "{}"\n}}',
            "indented JSON list": '"tokens": [\n  "{}"\n]', "dollar and capitals": "DB_PASSWORD=$ecret{}", "YAML anchor": "password: &main {}",
            "YAML type": "password: !!str {}", "Kubernetes": "- name: DB_PASSWORD\n  value: {}", "token in a URL": "REPO=https://{}@example.com/a.git",
            "after a quote never closed": "NOTE='abc\nDB_PASSWORD={}",
        }.items():
            with self.subTest(name):
                value = secrets.token_hex(12)
                write(self.tmp / ".env", f"OTHER_TOKEN={secrets.token_hex(12)}\n{text.format(value)}\n")
                code, out = self.file(f"x {value} $2y$10${value} $ecret{value}")
                self.assertEqual(code, 1, out)
                self.assertNotIn(value, out)

    def test_not_secret(self):
        write(self.tmp / ".env", f"REAL_TOKEN={self.token}\nAUTH_METHOD=internal\nPOSTGRES_PASSWORD=temperature\n")
        text = "the internal temperature"
        self.assertEqual(self.file(text)[0], 1)
        with self.config.open("a") as f:
            f.write('not_secret = ["AUTH_METHOD", "temperature"]\n')
        self.assertEqual(self.file(text)[0], 0)
        self.assertEqual(self.file(self.token)[0], 1)

    def test_escapes_in_the_source_or_in_the_text(self):
        value = secrets.token_hex(12)
        for name, line, text in (
            ("escaped quote", f'DB_PASSWORD="ab\\"{value}"', f'ab"{value}'), ("Compose dollar", f"DB_PASSWORD=$$2y${value}", f"$2y${value}"),
            ("encoded in the source", f"URL=postgres://a:{value}%40x@db/a", f"{value}@x"), ("at sign in a URL", f"URL=p://a:{value}@x@db/a", f"{value}@x"),
            ("encoded in the text", f"DB_PASSWORD=p@ss/{value}", f"p%40ss%2F{value}"), ("JSON in the text", f"DB_PASSWORD='a\"{value}'", f'"a\\"{value}"'),
        ):
            with self.subTest(name):
                write(self.tmp / ".env", f"OTHER_TOKEN={secrets.token_hex(12)}\n{line}\n")
                self.assertEqual(self.file(text)[0], 1)

    def test_what_is_not_a_secret(self):
        write(self.tmp / ".env", "AUTHENTIK_HOST=auth.example.com\nAUTHOR=someone-long\nKEYBOARD=azertyuiop\nDB_PASSWORD=${DB_PASSWORD}\n"
              "http_password: !secret http_password\nsecrets:\n  db_password:\n    file: ./db_password.txt\n"
              f"REAL_TOKEN={self.token}\n")
        code, out = self.file("auth.example.com someone-long azertyuiop ${DB_PASSWORD} !secret http_password ./db_password.txt")
        self.assertEqual(code, 0, out)
        self.assertIn("1 secret values known", out)
        self.assertNotIn("note", out)

    def test_secret_in_a_comment_is_announced(self):
        with (self.tmp / ".env").open("a") as f:
            f.write(f"#OLD_PASSWORD={secrets.token_hex(12)}\n# TOKEN = see the wiki for this one\n")
        self.assertIn("1 secret value(s) in comments not checked", self.file("hello")[1])

    def test_utf16_sources(self):
        """As saved by Notepad and PowerShell 5, with and without a last line break."""
        for end in ("", "\r\n"):
            with self.subTest(repr(end)):
                write(self.tmp / "words", f"Kingfisher{end}".encode("utf-16"))
                write(self.tmp / "pw", f"{self.token}{end}".encode("utf-16"))
                write(self.config, f"words_files = ['{self.tmp / 'words'}']\npassword_files = ['{self.tmp / 'pw'}']\n")
                self.assertIn("word (words, line 1)", self.file("a kingfisher")[1])
                self.assertIn("secret (line 1 in pw)", self.file(self.token)[1])
        write(self.tmp / "words", "Kingfisher\n".encode("utf-16-le"))  # nothing says what it is
        self.assertEqual(self.file("a kingfisher")[0], 2)

    def test_source_without_any_secret_stops(self):
        write(self.tmp / ".env", "TZ=Europe/Paris\n")
        code, out = self.file("hello")
        self.assertEqual(code, 2)
        self.assertIn("no secret", out)


class Config(Case):
    def test_mistakes_stop_the_check(self):
        for text, message in {
            'word = ["x"]': "unknown key", 'words = "abc"': "must be a list", 'words = ["ab"]': "too short",
            'disable = ["macs"]': "unknown check", 'allow = ["("]': "bad regular expression",
            'words_files = ["/does/not/exist"]': "can't read", "words = [": "config.toml",
            'words = ["abcdef"]\nallow = ["abcdef"]': "can never match", 'allow = [".*"]': "hides every",
            r"allow = ['192\.168\.\d+\.\d+']": "hides every address in 192.168.0.0/16", r"allow = ['C:.Users.\w+']": "hides every home-path",
            '[[patterns]]\nname = "x"\nregex = "a+"\nexample = "b"': "its own example",
            '[[patterns]]\nname = "x"\nregex = "a+"': "needs name, regex and example",
        }.items():
            with self.subTest(text):
                write(self.config, text)
                code, out = self.file("hello")
                self.assertEqual(code, 2, out)
                self.assertIn(message, out)

    def test_allow_disable_patterns_and_words_file(self):
        write(self.tmp / "list", "# names\n\nKingfisher\n")
        write(self.config, f"words = ['pat']\nwords_files = ['{self.tmp / 'list'}']\nallow = ['pat-dev']\n"
              "disable = ['mac']\n[[patterns]]\nname = 'ticket'\nregex = 'TICKET-\\d+'\nexample = 'TICKET-1'\n")
        self.assertEqual(self.file(f"github.com/pat-dev {MAC}")[0], 0)
        self.assertEqual(self.file("pat-dev and pat")[0], 1)
        self.assertIn("email", self.file("pat-dev@" + "corp-mail.net")[1])
        self.assertIn("home-path", self.file("/home/" + "pat-dev/x")[1])
        self.assertIn("word (list, line 3)", self.file("a kingfisher")[1])
        self.assertIn("pattern (ticket)", self.file("see TICKET-42")[1])

    def test_missing_config_stops_unless_asked(self):
        path = write(self.tmp / "folder" / "a.txt", "hello")
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.tmp / "nowhere")}):
            self.assertEqual(self.run_tool(path)[0], 2)
            self.assertEqual(self.run_tool("--no-config", path)[0], 0)

    def test_bug_is_not_a_result(self):
        with mock.patch.object(gpc.Rules, "scan", side_effect=ValueError(LAN)):
            code, out = self.file("hello")
        self.assertEqual(code, 2)
        self.assertIn("ValueError in", out)
        self.assertNotIn(LAN, out)

    def test_example_config_is_valid(self):
        gpc.Rules(gpc.load_config(Path(gpc.__file__).with_name("config.example.toml")))

    def test_bad_arguments(self):
        for args in (["--rep", "."], ["--unknown"], [], ["--base", "x", "."], ["--pre-push", "origin", "."],
                     ["--head", "."], ["--repo", ".", "--head", "--base", "x"], ["--pre-push", "x", "--repo", ".", "--head"]):
            with self.subTest(args):
                code, out = self.check(*args)
                self.assertEqual(code, 2)
                self.assertIn("usage:", out)
        self.assertEqual(self.check("/does/not/exist")[0], 2)


class Folder(Case):
    def setUp(self):
        super().setUp()
        self.folder = self.tmp / "folder"
        write(self.folder / "ok.txt", "fine\n")

    def test_dot_github_is_checked_and_dot_git_is_not(self):
        write(self.folder / ".git" / "config", LAN)
        self.assertEqual(self.check(self.folder)[0], 0)
        write(self.folder / ".github" / "workflows" / "ci.yml", f"host: {LAN}\n")
        code, out = self.check(self.folder)
        self.assertEqual(code, 1)
        self.assertIn(".github/workflows/ci.yml:1: private-ip", out)

    def test_file_name(self):
        write(self.folder / "zebrafish" / "notes.txt", "fine\n")
        self.assertIn("file name: word", self.check(self.folder)[1])

    def test_binary_has_to_be_looked_at(self):
        write(self.folder / "img" / "a.png", b"\x89PNG\0\0")
        code, out = self.check(self.folder)
        self.assertEqual(code, 3)
        self.assertIn("img/a.png", out)
        self.assertEqual(self.check("--binary-ok", "img/*.png", self.folder)[0], 0)
        self.assertEqual(self.check("--binary-ok", "*.jpg", self.folder)[0], 3)

    def test_text_that_hides_something_has_to_be_looked_at(self):
        """Without a zero byte these are text for git, but the value isn't in any line."""
        page = base64.a85encode(zlib.compress(f"BT ({LAN}) Tj ET".encode()), adobe=True)
        blob = bytes(range(256)) * 4  # not random, "zoe" could be in it
        for name, content in {
            "scan.pdf": b"%PDF-1.4\n<< /Filter [ /ASCII85Decode /FlateDecode ] >> stream\n" + page + b"\nendstream\n",
            "page.html": b'<img src="data:image/png;base64,' + base64.b64encode(blob[:300]) + b'">', "min.js": base64.b64encode(blob * 2),
            "photo.b64": base64.encodebytes(blob), "photo.uu": b"begin 644 a.png\n" + binascii.b2a_uu(blob[:45]) + b"end\n",
            "notebook.ipynb": b'{"data": {"image' + b'/png": "iVBORw0KGgo="}}', "overwritten.txt": b"z\be\bb\br\ba",
            "photo.jpg": b"version https://git-lfs.github.com/spec/v1\noid sha256:" + b"ab12" * 16 + b"\nsize 12345\n",
        }.items():
            with self.subTest(name):
                path = write(self.tmp / "opaque" / name, content)
                code, out = self.check(path)
                self.assertEqual(code, 3, out)
                self.assertIn(name, out)
                self.assertEqual(self.check("--binary-ok", name, path)[0], 0)

    def test_empty_folder_is_not_a_pass(self):
        (self.tmp / "empty").mkdir()
        self.assertEqual(self.check(self.tmp / "empty")[0], 2)

    @unittest.skipIf(os.name == "nt", "needs symbolic links")
    def test_link_target(self):
        (self.folder / "link").symlink_to(HOME)
        self.assertIn("link: link target: home-path", self.check(self.folder)[1])

    @unittest.skipIf(os.name == "nt", "needs symbolic links")
    def test_link_given_as_argument(self):
        write(self.tmp / "real.txt", LAN)
        (self.tmp / "link.txt").symlink_to("real.txt")
        self.assertIn("link.txt:1: private-ip", self.check(self.tmp / "link.txt")[1])

    @unittest.skipIf(os.name == "nt", "Windows has no such file names")
    def test_file_name_can_not_forge_the_output(self):
        write(self.folder / "x\nCLEAN \x1b[2J.txt", LAN)
        self.assertIn(r"x\nCLEAN \x1b[2J.txt:1: private-ip", self.check(self.folder)[1])

    @unittest.skipIf(os.name == "nt" or os.geteuid() == 0, "needs file permissions")
    def test_unreadable_folder_stops(self):
        closed = self.folder / "closed"
        closed.mkdir()
        closed.chmod(0)
        self.addCleanup(closed.chmod, 0o700)
        self.assertEqual(self.check(self.folder)[0], 2)


class GitCase(Case):
    def setUp(self):
        super().setUp()
        # no global git settings in the tests
        env = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        self.identity(NAME, NOREPLY)
        self.git("config", "core.autocrlf", "false")
        self.commit({"a.txt": "one\n"}, "First commit")

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True).stdout.decode().strip()

    def identity(self, name, email):
        self.git("config", "user.name", name)
        self.git("config", "user.email", email)

    def commit(self, files, message="Change"):
        for name, content in files.items():
            write(self.repo / name, content)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def check_repo(self, *args):
        return self.check("--repo", self.repo, *args)


class History(GitCase):
    def test_clean(self):
        code, out = self.check_repo()
        self.assertEqual(code, 0, out)

    def test_line_removed_by_a_later_commit(self):
        sha = self.commit({"b.txt": f"one\n\n{LAN}\n"})
        self.commit({"b.txt": "one\n"})
        code, out = self.check_repo()
        self.assertEqual(code, 1)
        self.assertIn(f"commit {sha[:10]}: b.txt:3: private-ip", out)

    def test_base_leaves_out_what_is_already_public(self):
        base = self.commit({"b.txt": LAN + "\n"})
        self.assertEqual(self.check_repo("--base", base)[0], 2)  # nothing after it
        self.commit({"b.txt": LAN + "\nmore\n"})
        self.assertEqual(self.check_repo("--base", base)[0], 0)
        self.assertEqual(self.check_repo("--base", "nope")[0], 2)

    def test_lines_that_look_like_diff_syntax(self):
        for text in ("++ zebrafish", "-- a\n++ zebrafish", "@@ -1 +1 @@\nzebrafish", "a\x0czebrafish", "a\rzebrafish",
                     "diff --git a/x b/x\ndeleted file mode 100644\nzebrafish"):
            with self.subTest(text):
                base = self.git("rev-parse", "HEAD")
                self.commit({"b.txt": text + "\n"})
                self.assertEqual(self.check_repo("--base", base)[0], 1)
                self.commit({"b.txt": "x\n"})

    def test_message_name_and_authors(self):
        self.commit({"zebrafish.txt": "x"})
        self.assertIn("zebrafish.txt: file name: word", self.check_repo()[1])
        base = self.commit({}, "Tidy")
        self.commit({}, f"Tidy up\n\nseen on {LAN}")
        self.assertIn("message:3: private-ip", self.check_repo("--base", base)[1])
        base = self.git("rev-parse", "HEAD")
        self.identity("Pat", MAIL)
        self.commit({})
        code, out = self.check_repo("--base", base)
        self.assertEqual(code, 1)
        self.assertIn("author: identity", out)
        self.assertIn("committer: identity", out)
        self.assertNotIn(MAIL, out)

    def test_only_the_configured_identity(self):
        write(self.config, f'identity = ["{NAME} <{NOREPLY}>"]\n')
        self.assertEqual(self.check_repo()[0], 0)
        self.identity("someone-else", NOREPLY)
        self.commit({})
        self.assertEqual(self.check_repo()[0], 1)

    def test_special_file_names(self):
        self.commit({"été 1.txt": "x", "a b/c b/c.txt": LAN})
        self.assertIn("a b/c b/c.txt:1: private-ip", self.check_repo()[1])
        self.assertEqual(gpc.header_name(b'diff --git "a/x\\ty\\303\\251" "b/x\\ty\\303\\251"'), "x\tyé".encode())

    def test_rename_and_delete(self):
        base = self.commit({"zebrafish.txt": f"{LAN}\n" * 20})
        self.git("mv", "zebrafish.txt", "ok.txt")
        self.commit({})
        self.assertEqual(self.check_repo("--base", base)[0], 0)
        base = self.git("rev-parse", "HEAD")
        self.git("mv", "ok.txt", "zebrafish2.txt")
        self.commit({})
        self.assertIn("file name: word", self.check_repo("--base", base)[1])

    def test_merge(self):
        base = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "-b", "side")
        self.commit({"a.txt": "side\n"})
        self.git("checkout", "-q", "main")
        public = self.commit({"a.txt": "main\n", "c.txt": LAN + "\n"})
        self.git("checkout", "-q", "side")
        subprocess.run(["git", "-C", str(self.repo), "merge", "-q", "main"], capture_output=True, check=False)
        self.commit({"a.txt": "merged\nzebrafish\n"}, "Merge main")
        self.assertEqual(len(self.git("rev-list", "--parents", "-1", "HEAD").split()), 3)
        _, out = self.check_repo("--base", public)
        self.assertIn("a.txt:2: word", out)  # typed while solving the conflict, in no other commit
        self.assertNotIn("c.txt", out)  # came with main, already public
        self.assertIn("c.txt:1: private-ip", self.check_repo("--base", base)[1])

    def test_binary(self):
        base = self.commit({"img/a b.png": b"\x89PNG\0\0"})
        code, out = self.check_repo()
        self.assertEqual(code, 3)
        self.assertIn("img/a b.png", out)
        self.assertEqual(self.check_repo("--binary-ok", "img/*")[0], 0)
        (self.repo / "img" / "a b.png").rename(self.tmp / "gone.png")
        self.commit({})
        self.assertEqual(self.check_repo("--base", base)[0], 0)

    def test_tags(self):
        self.git("tag", "-a", "v1", "-m", f"tested on {LAN}")
        self.assertIn("tag v1: message:1: private-ip", self.check_repo()[1])
        self.identity("Pat", MAIL)
        self.git("tag", "-a", "v2", "-m", "ok")
        self.assertIn("tag v2: tagger: identity", self.check_repo()[1])
        self.git("tag", "zebrafish-1")
        self.assertIn("tag zebrafish-1: name: word", self.check_repo()[1])

    def test_all_branches_and_their_names(self):
        self.git("checkout", "-q", "-b", "side")
        self.commit({"side.txt": LAN + "\n"})
        self.git("tag", "-a", "v9", "-m", "ok")
        self.git("checkout", "-q", "main")
        self.assertIn("side.txt:1: private-ip", self.check_repo()[1])
        code, out = self.check_repo("--head")
        self.assertEqual(code, 0, out)
        self.assertIn("note: 2 other branches and tags not checked", out)
        self.git("checkout", "-q", "-b", "zebrafish")
        for args in ([], ["--head"]):
            self.assertIn("branch zebrafish: name: word", self.check_repo(*args)[1])

    def test_branch_whose_name_ends_with_head(self):
        self.git("checkout", "-q", "-b", "side/HEAD")
        self.commit({"side.txt": LAN + "\n"})
        self.git("checkout", "-q", "main")
        clone = self.tmp / "clone"
        subprocess.run(["git", "clone", "-q", str(self.repo), str(clone)], check=True, capture_output=True)
        self.assertIn("side.txt:1: private-ip", self.check("--repo", clone)[1])

    def test_branch_that_is_only_on_the_server(self):
        self.git("checkout", "-q", "-b", "side")
        self.commit({"side.txt": LAN + "\n"})
        self.git("checkout", "-q", "main")
        clone = self.tmp / "clone"
        subprocess.run(["git", "clone", "-q", str(self.repo), str(clone)], check=True, capture_output=True)
        self.assertIn("side.txt:1: private-ip", self.check("--repo", clone)[1])
        subprocess.run(["git", "clone", "-q", "--bare", str(self.repo), str(self.tmp / "bare")], check=True, capture_output=True)
        (self.tmp / "bare" / "HEAD").write_text("ref: refs/heads/gone\n")
        self.assertIn("side.txt:1: private-ip", self.check("--repo", self.tmp / "bare")[1])

    def test_tag_inside_a_tag(self):
        self.git("tag", "-a", "inner", "-m", f"tested on {LAN}")
        self.git("tag", "-a", "v1", "-m", "ok", "inner")
        self.git("tag", "-d", "inner")
        self.assertIn("tag v1: message:1: private-ip", self.check_repo()[1])

    def test_old_name_inside_a_renamed_tag(self):
        self.git("tag", "-a", "zebrafish-1", "-m", "ok")
        self.git("tag", "v1", "zebrafish-1")
        self.git("tag", "-d", "zebrafish-1")
        self.assertIn("tag v1: tag:1: word", self.check_repo()[1])

    def test_tag_on_a_file_or_a_folder(self):
        write(self.repo / "zebrafish.txt", LAN)
        self.git("add", "-A")
        self.git("tag", "folder", self.git("write-tree"))
        self.git("tag", "file", self.git("hash-object", "zebrafish.txt"))
        self.git("rm", "-q", "--cached", "zebrafish.txt")
        (self.repo / "sub").mkdir()
        self.assertIn("tag folder: zebrafish.txt:1: private-ip", self.check("--repo", self.repo / "sub")[1])
        out = self.check_repo()[1]
        self.assertIn("tag folder: zebrafish.txt: file name: word", out)
        self.assertIn("tag folder: zebrafish.txt:1: private-ip", out)
        self.assertIn("tag file:1: private-ip", out)

    def raw_commit(self, change):
        raw = change(self.git("cat-file", "commit", "HEAD") + "\n")
        sha = subprocess.run(["git", "-C", str(self.repo), "hash-object", "-t", "commit", "-w", "--stdin"], input=raw.encode(),
                             check=True, capture_output=True).stdout.decode().strip()
        self.git("update-ref", "refs/heads/main", sha)

    def test_merged_signed_tag(self):
        """Git copies the signed tag, with its author and message, in the merge commit."""
        head = self.git("rev-parse", "HEAD")
        tag = (f"mergetag object {head}\n type commit\n tag v0\n tagger Pat <{MAIL}> 1766000000 +0100\n \n tested on {LAN}\n"
               " -----BEGIN PGP SIGNATURE-----\n \n abcd\n -----END PGP SIGNATURE-----\n")
        self.raw_commit(lambda raw: raw.replace("\n\n", f"\n{tag}\n", 1))
        out = self.check_repo()[1]
        self.assertIn("merged tag: tagger: identity", out)
        self.assertIn("merged tag: message:1: private-ip", out)

    def test_signature(self):
        """Its base64 can have a short word in it, but only that is left out."""
        noise = "zebrafish".ljust(64, "A")
        signature = "-----BEGIN PGP SIGNATURE-----\n\n{}\n-----END PGP SIGNATURE-----"
        self.commit({}, "Signed\n\n" + signature.format(noise))
        self.assertEqual(self.check_repo()[0], 0)
        for text in (signature.format(LAN), signature.format("zebrafish"), "-----BEGIN PGP SIGNATURE-----\n" + noise):
            with self.subTest(text[:40]):
                base = self.git("rev-parse", "HEAD")
                self.commit({}, "Not a signature\n\n" + text)
                self.assertEqual(self.check_repo("--base", base)[0], 1)

    def test_other_refs_are_announced(self):
        self.git("update-ref", "refs/pull/1/head", "HEAD")
        code, out = self.check_repo()
        self.assertEqual(code, 0)
        self.assertIn("note: 1 in refs/pull not checked", out)

    def test_unknown_commit_header(self):
        self.raw_commit(lambda raw: raw.replace("\n\n", f"\nmachine {LAN}\n\n", 1))
        self.assertIn("machine:1: private-ip", self.check_repo()[1])

    def test_notes_and_message_encoding(self):
        self.git("notes", "add", "-m", f"tested on {LAN}")
        self.assertIn("private-ip", self.check_repo()[1])
        self.git("notes", "remove", "HEAD")
        write(self.config, 'words = ["Зоя"]\n')
        write(self.tmp / "message", "у Зоя".encode("koi8-r"))
        self.git("-c", "i18n.commitEncoding=KOI8-R", "commit", "-q", "--allow-empty", "-F", str(self.tmp / "message"))
        self.assertIn("message:1: word", self.check_repo()[1])

    def test_what_hides_history(self):
        self.commit({"b.txt": LAN + "\n"})
        self.commit({"b.txt": "x\n"})
        write(self.repo / ".git" / "info" / "grafts", self.commit({"c.txt": "x\n"}) + "\n")
        self.assertIn("b.txt:1: private-ip", self.check_repo()[1])

    def test_git_variables_do_not_change_the_repository(self):
        self.commit({"b.txt": LAN + "\n"})
        subprocess.run(["git", "clone", "-q", "--bare", str(self.repo), str(self.tmp / "other")], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.tmp / "other"), "update-ref", "refs/heads/main", "HEAD~1"], check=True)
        with mock.patch.dict(os.environ, {"GIT_DIR": str(self.tmp / "other")}):
            self.assertIn("b.txt:1: private-ip", self.check_repo()[1])

    def test_utf16_forced_into_a_text_diff(self):
        self.commit({".gitattributes": "*.reg diff\n", "x.reg": LAN.encode("utf-16")})
        self.assertIn("x.reg:1: private-ip", self.check_repo()[1])

    def test_pointer_or_pdf_changed_far_from_its_first_line(self):
        pointer = "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize 12345\n"
        base = self.commit({"a.jpg": pointer.format("ab12" * 16), "b.pdf": "%PDF-1.4\n" + "x\n" * 9})
        self.commit({"a.jpg": pointer.format("cd34" * 16), "b.pdf": "%PDF-1.4\n" + "x\n" * 8 + "y\n"})
        code, out = self.check_repo("--base", base)
        self.assertEqual(code, 3)
        self.assertIn("a.jpg", out)
        self.assertIn("b.pdf", out)

    def test_merges_git_counts_wrong(self):
        """With no context lines, git log -p says one line less than there are when a merge removes the end of a file."""
        for name, side in {"end removed": {"side.txt": "x\n"}, "no such file on the other side": {"news.md": None}}.items():
            with self.subTest(name):
                self.commit({"news.md": "a\nb\nc\nd\n"}, name)
                self.git("checkout", "-q", "-b", name.replace(" ", "-"))
                if side == {"news.md": None}:
                    self.git("rm", "-q", "news.md")
                    side = {}
                self.commit(side)
                self.git("checkout", "-q", "main")
                self.commit({"other.md": name})
                base = self.git("rev-parse", "HEAD")
                subprocess.run(["git", "-C", str(self.repo), "merge", "-q", "--no-commit", "--no-ff", name.replace(" ", "-")],
                               capture_output=True, check=False)
                self.commit({"news.md": f"a\n{LAN}\nb\n"}, "Merge")
                code, out = self.check_repo("--base", base)
                self.assertEqual(code, 1, out)
                self.assertIn("news.md:2: private-ip", out)
                self.commit({"news.md": "x\n"})

    def test_unexpected_line_from_git_stops(self):
        patch = b"\0abc\n\ndiff --git a/x b/x\n@@ -0,0 +1 @@\n+one\n+two\n"
        with self.assertRaises(gpc.CannotCheck):
            list(gpc.parse_patches(io.BytesIO(patch)))

    def test_patch_cut_in_the_middle_stops(self):
        patch = b"\0abc\n\ndiff --git a/x b/x\n@@ -0,0 +1,3 @@\n+one\n"
        with self.assertRaisesRegex(gpc.CannotCheck, "middle"):
            list(gpc.parse_patches(io.BytesIO(patch)))

    def test_git_log_that_fails_stops(self):
        with gpc.Repo(self.repo) as repo, self.assertRaisesRegex(gpc.CannotCheck, "git log failed"):
            list(repo.patches(["0" * 39 + "1"]))

    def test_object_that_can_not_be_read_stops(self):
        blob = self.git("hash-object", "a.txt")
        self.git("tag", "file", blob)
        path = self.repo / ".git" / "objects" / blob[:2] / blob[2:]
        path.chmod(0o600)
        path.write_bytes(b"broken")
        self.assertEqual(self.check_repo()[0], 2)

    def test_user_git_settings_do_not_hide_anything(self):
        self.commit({"sub/b.txt": LAN + "\n"})
        for key, value in {"color.ui": "always", "diff.noprefix": "true", "diff.mnemonicPrefix": "true",
                           "diff.external": "true", "diff.relative": "true", "log.showRoot": "false",
                           "diff.context": "5", "core.quotePath": "true"}.items():
            self.git("config", key, value)
        self.assertIn("sub/b.txt:1: private-ip", self.check_repo()[1])

    def test_shallow_clone_stops(self):
        self.commit({"b.txt": "x"})
        clone = self.tmp / "clone"
        subprocess.run(["git", "clone", "-q", "--depth", "1", self.repo.as_uri(), str(clone)], check=True, capture_output=True)
        code, out = self.check("--repo", clone)
        self.assertEqual(code, 2)
        self.assertIn("shallow", out)

    def test_not_a_repository(self):
        with mock.patch.dict(os.environ, {"GIT_CEILING_DIRECTORIES": str(self.tmp)}):
            (self.tmp / "plain").mkdir()
            self.assertEqual(self.check("--repo", self.tmp / "plain")[0], 2)


class PrePush(GitCase):
    """Through a real git push, with the tool installed as the hook."""

    def setUp(self):
        super().setUp()
        self.remote = self.tmp / "remote.git"
        subprocess.run(["git", "init", "-q", "--bare", str(self.remote)], check=True)
        self.git("remote", "add", "origin", str(self.remote))
        tool = Path(gpc.__file__).as_posix()
        hook = write(self.repo / ".git" / "hooks" / "pre-push",
                     f'#!/bin/sh\nexec "{Path(sys.executable).as_posix()}" "{tool}" '
                     f'--config "{self.config.as_posix()}" --pre-push "$2"\n')
        hook.chmod(0o755)

    def push(self, *args):
        r = subprocess.run(["git", "-C", str(self.repo), "push", "-q", *args], capture_output=True, check=False)
        return r.returncode, (r.stdout + r.stderr).decode()

    def on_remote(self):
        return subprocess.run(["git", "-C", str(self.remote), "for-each-ref", "--format=%(refname)"],
                              check=True, capture_output=True).stdout.decode().split()

    def test_push(self):
        self.assertEqual(self.push("origin", "main")[0], 0)
        self.commit({"b.txt": LAN})
        self.commit({"b.txt": "clean"})
        code, out = self.push("origin", "main")
        self.assertNotEqual(code, 0)
        self.assertIn("b.txt:1: private-ip", out)
        self.assertEqual(self.push("--no-verify", "origin", "main")[0], 0)
        self.commit({"c.txt": "new"})  # what the remote already has is not checked again
        self.assertEqual(self.push("origin", "main", "main:refs/heads/other")[0], 0)
        self.assertEqual(self.push("origin", ":other")[0], 0)
        self.assertEqual(self.push("origin", "main")[0], 0)  # nothing to push

    def test_two_push_addresses(self):
        """What only one of them has is still new for the other."""
        self.commit({"b.txt": LAN})
        self.commit({"b.txt": "clean"})
        self.assertEqual(self.push("--no-verify", "origin", "main")[0], 0)
        other = self.tmp / "other.git"
        subprocess.run(["git", "init", "-q", "--bare", str(other)], check=True)
        for address in (self.remote, other):
            self.git("remote", "set-url", "--add", "--push", "origin", str(address))
        with gpc.Repo(self.repo) as repo:
            self.assertEqual(repo.published("origin"), [])

    def test_remote_that_changed_address(self):
        """Its tracking branch still says that everything is online."""
        self.commit({"b.txt": LAN})
        self.commit({"b.txt": "clean"})
        self.assertEqual(self.push("--no-verify", "origin", "main")[0], 0)
        self.remote = self.tmp / "public.git"
        subprocess.run(["git", "init", "-q", "--bare", str(self.remote)], check=True)
        for command in (["set-url"], ["set-url", "--push"]):
            with self.subTest(command):
                self.git("remote", *command, "origin", str(self.remote))
                code, out = self.push("origin", "main")
                self.assertNotEqual(code, 0)
                self.assertIn("b.txt:1: private-ip", out)
                self.assertEqual(self.on_remote(), [])
                code, out = self.pushed(self.git("rev-parse", "HEAD"), "refs/heads/main", "origin")  # by its name
                self.assertEqual(code, 1, out)

    def test_push_names_and_tags(self):
        self.assertNotEqual(self.push("origin", "main:refs/heads/zebrafish")[0], 0)
        self.assertEqual(self.push("origin", "main")[0], 0)
        self.git("tag", "-a", "v1", "-m", "zebrafish")
        code, out = self.push("origin", "v1")
        self.assertNotEqual(code, 0)
        self.assertIn("tag v1: message:1: word", out)
        self.assertEqual(self.on_remote(), ["refs/heads/main"])

    def pushed(self, sha, ref, remote=None):
        return self.check("--repo", self.repo, "--pre-push", remote or self.remote, stdin=f"{ref} {sha} {ref} {'0' * 40}\n")

    def test_branch_name_with_an_accent(self):
        """Git writes it in UTF-8, whatever the encoding of the console is."""
        self.assertIn("name: word", self.pushed(self.git("rev-parse", "HEAD"), "refs/heads/chez-zoé")[1])

    def test_file_without_a_tag(self):
        write(self.repo / "b.txt", LAN)
        self.assertIn("private-ip", self.pushed(self.git("hash-object", "-w", "b.txt"), "refs/x/y")[1])

    def test_wrong_input_stops(self):
        self.assertEqual(self.check("--repo", self.repo, "--pre-push", self.remote, stdin="hello\n")[0], 2)

    def test_hook_with_two_commands(self):
        """The second hook of the README, with another command in place of git lfs."""
        hook = self.repo / ".git" / "hooks" / "pre-push"
        run = hook.read_text(encoding="utf-8").removeprefix("#!/bin/sh\nexec ").strip()
        write(hook, f"#!/bin/sh\nrefs=$(cat)\nprintf '%s\\n' \"$refs\" | {run} || exit 1\nprintf '%s\\n' \"$refs\" | cat > .git/seen\n")
        self.assertEqual(self.push("origin", "main")[0], 0)
        self.assertIn("refs/heads/main", (self.repo / ".git" / "seen").read_text())
        self.assertEqual(self.push("origin", "main")[0], 0)  # nothing to push
        self.commit({"b.txt": LAN})
        self.assertNotEqual(self.push("origin", "main")[0], 0)

    def test_list_read_by_another_command_stops(self):
        code, out = self.check("--repo", self.repo, "--pre-push", self.remote, stdin="")
        self.assertEqual(code, 2, out)
        self.assertIn("no list", out)

    def test_unknown_remote_stops(self):
        for remote in ("", self.tmp / "nowhere"):
            with self.subTest(remote):
                code, _ = self.check("--repo", self.repo, "--pre-push", remote,
                                     stdin=f"refs/heads/main {self.git('rev-parse', 'HEAD')} refs/heads/main {'0' * 40}\n")
                self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
