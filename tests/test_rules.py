"""Rulepack regression tests: secrets next to secret-ish keys are still caught, and code
that merely USES a secret-ish name is never matched (the engine rewrites raw blob bytes,
so a match in code position breaks compilation). Values are invented.

    python -m pytest tests/test_rules.py
"""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path

import pytest
import yaml

RULES = Path(__file__).resolve().parents[1] / "rules"
PATTERNS = yaml.safe_load((RULES / "regex" / "pii_patterns.yaml").read_text())["patterns"]
DENY = yaml.safe_load((RULES / "policies.yaml").read_text())["deny_globs"]


def _values(name: str, text: str, *, as_bytes: bool) -> list[str]:
    """Group-1 values (or whole matches) of every rule called `name`, compiled the way the
    engine compiles them (bytes + MULTILINE) or the way residual_scan does (str + M)."""
    out = []
    for p in PATTERNS:
        if p["name"] != name:
            continue
        pat = p["pattern"]
        rx = re.compile(pat.encode() if as_bytes else pat, re.M)
        for m in rx.finditer(text.encode() if as_bytes else text):
            v = m.group(1) if m.re.groups and m.group(1) is not None else m.group()
            out.append(v.decode() if isinstance(v, bytes) else v)
    return out


def values(name: str, text: str) -> list[str]:
    s, b = _values(name, text, as_bytes=False), _values(name, text, as_bytes=True)
    assert s == b, f"str and bytes regexes disagree on {text!r}: {s} vs {b}"
    return s


def test_patterns_are_ascii_for_the_bytes_engine():
    for name in ("config_assignment_secret", "cli_password"):
        for p in PATTERNS:
            if p["name"] == name:
                assert p["pattern"].isascii(), name


# ── config_assignment_secret ─────────────────────────────────────────────────
CAS_POSITIVE = {
    # The examples in the rule's own comment (quoted ConfigMap values).
    "BITRIX24_SECRET_KEY: 'i0np28pkmxfd7i00'": "i0np28pkmxfd7i00",
    "  DB_PASSWORD: '93V8M0412TJXE'": "93V8M0412TJXE",
    "  MAIL_PASSWORD: 'nrS-Ws2-JwY-7yr'": "nrS-Ws2-JwY-7yr",
    "  IQSMS_PASSWORD: '274495'": "274495",
    '  AWS_SECRET_ACCESS_KEY: "Zq7-aB3d-Kp9x-Lm2w"': "Zq7-aB3d-Kp9x-Lm2w",
    # Unquoted config lines.
    "DB_PASSWORD: Xk29vbQ7": "Xk29vbQ7",
    "DB_PASSWORD=Xk29vbQ7": "Xk29vbQ7",
    "DB_PASSWORD=supersecretword": "supersecretword",
    "export API_TOKEN=Tk_8823nnsd": "Tk_8823nnsd",
    "api_key=abcdefghij": "abcdefghij",
    "  - REDIS_PASSWORD=Rp_55aa77  # dev": "Rp_55aa77",
    # Quoted values in code (masking string content is always safe).
    'const dbPassword = "Qw3rty-Inv3nted"': "Qw3rty-Inv3nted",
    'dbPassword := "Qw3rty-Inv3nted"': "Qw3rty-Inv3nted",
    '  apiKey: "Zx9-invented-value-123",': "Zx9-invented-value-123",
    '{"api_key": "abcd1234efgh"}': "abcd1234efgh",
    'const adminPassword: string = "s3cr3t-Value";': "s3cr3t-Value",
    'let api_key: &str = "k-1234-abcd";': "k-1234-abcd",
    "client_secret: 'cs-0099-aabb'": "cs-0099-aabb",
    # Command-line flag.
    "curl --api-token=Tk88aa99bb https://x": "Tk88aa99bb",
}

# Code shapes a customer audit found corrupted, plus near relatives: never a match.
CODE_NEGATIVE = [
    'var ErrExpiredToken = errors.New("token is expired")',
    '\tErrExpiredToken = errors.New("token is expired")',
    "    let api_key = self.api_key.clone();",
    "  const token = await generateJwtToken(u);",
    "  token = await gen(u)",
    "  const signed = jwt.sign(payload, secret);",
    "  password: string;",
    "  password: string",
    "interface Creds { password: string; }",
    '  "jsonwebtoken": "^9.0.0",',
    '"jsonwebtoken": "~8.5.1"',
    "  return X{PartnerToken: req.PartnerToken}",
    "    PartnerToken: req.PartnerToken",
    "local token = redis.call('GET', key)",
    "    api_key = api_key",
    "    token = access_token",
    "  password: userPassword",
    "  password: hashedPassword",
    "    secret_key = settings.SECRET_KEY",
    "    password = request.form['password']",
    "    password = getpass()",
    "password = getpass.getpass()",
    "  apiKey: process.env.API_KEY",
    "DB_PASSWORD: ${DB_PASSWORD}",
    "DB_PASSWORD=$DB_PASSWORD",
    "  token = None",
    "  token: Option<String>,",
    "    pub api_key: String,",
    "TOKEN = os.environ['TOKEN']",
    "secret = Secret(name)",
    "  access_token = resp.json()['access_token']",
    'from google.protobuf.internal import builder',
    '    let url = format!("http://{}/api/{}/topology", host, id);',
]


@pytest.mark.parametrize("line,value", CAS_POSITIVE.items())
def test_config_assignment_secret_catches(line, value):
    assert values("config_assignment_secret", line) == [value]


@pytest.mark.parametrize("line", CODE_NEGATIVE)
def test_no_secret_rule_matches_code(line):
    for name in ("config_assignment_secret", "cli_password", "generic_api_key"):
        assert values(name, line) == [], name


@pytest.mark.parametrize("line", CODE_NEGATIVE)
def test_no_rule_at_all_matches_code(line):
    hits = [p["name"] for p in PATTERNS if p["pattern"].isascii()
            and re.search(p["pattern"].encode(), line.encode(), re.M)]
    assert hits == []


# ── cli_password (line-start `password = x`) ─────────────────────────────────
@pytest.mark.parametrize("line,value", {
    "password = Hunter2x": "Hunter2x",
    "password=hunter": "hunter",
    "pass: s3cr3t!": "s3cr3t!",
    "  password = p@ssw0rd ; c": "p@ssw0rd",
    'PASSWORD="Pw\\$7wxyz"': "Pw\\$7wxyz",
    "$MYSQL -uroot -phunter2 -e x": "hunter2",
}.items())
def test_cli_password_catches(line, value):
    assert value in values("cli_password", line)


# ── deny_globs: config files go, same-named source files stay ────────────────
def _denied(path: str) -> bool:
    """The engine's history filter: fnmatch on the basename against the glob's last part."""
    name = path.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(name, g.split("/")[-1]) for g in DENY if g.split("/")[-1] not in ("*", "**"))


@pytest.mark.parametrize("path", [
    "src/config.go", "app/settings.py", "db/database.py", "pkg/token/token.go", "src/token.ts",
    "internal/vault_client.go", "lib/private.rs", "proj/local_settings.py", "x/application.java",
    "src/Config.java", "web/settings.ts",
])
def test_source_files_are_not_denied(path):
    assert not _denied(path)


@pytest.mark.parametrize("path", [
    "config.yaml", "conf/config.json", "conf/settings.json", "application.properties",
    "application-prod.yml", "database.yml", ".env", ".env.local", "secrets.yaml", "private.key",
    "cert.pem", "vault.yml", "group_vars/vault_pass.txt", "token.json", "config.toml",
    "local_settings.ini", "database.php", "id_rsa",
])
def test_config_and_secret_files_are_denied(path):
    assert _denied(path)
