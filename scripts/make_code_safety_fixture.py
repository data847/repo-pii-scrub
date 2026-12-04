#!/usr/bin/env python3
"""Synthetic repo for the code-safety gate: code that merely USES secret-ish names (must stay
byte-identical) next to genuine secrets inside string literals (must be redacted).

    python3 scripts/make_code_safety_fixture.py <dest-dir>

Every value is invented. check_code_safety.sh runs the pipeline on it; the lines and values
it checks are exported below (KEEP_LINES, SECRETS, KEEP_FILES).
"""
import os
import subprocess
import sys
from pathlib import Path

# Code shapes a customer audit found corrupted (rebuilt generically). Each must survive as is.
KEEP_LINES = [
    'var ErrExpiredToken = errors.New("token is expired")',
    "\treturn Bid{PartnerToken: req.PartnerToken}",
    "        let api_key = self.api_key.clone();",
    '        let url = format!("http://{}/api/{}/topology", host, id);',
    "from google.protobuf.internal import builder",
    "    password = request.form['password']",
    "    password = getpass()",
    "  const token = await generateJwtToken(u);",
    "  const signed = jwt.sign(payload, secret);",
    "interface Creds { password: string; }",
    '    "jsonwebtoken": "^9.0.0",',
    "local token = redis.call('GET', key)",
    "var apiKey = os.Getenv(\"API_KEY\")",
]
# Genuine secrets inside string literals next to secret-ish keys: must be gone everywhere.
SECRETS = [
    "Qw3rty-Inv3nted-91x",      # Go: const dbPassword = "..."
    "Zx9-invented-value-123",   # JS: apiKey: "..."
    "s3cr3t-Value-77aa",        # TS: const adminPassword: string = "..."
    "Dp9-hist-only-4455",       # Python, added in one commit and deleted in the next
]
# Source files named like config files (must not be deleted), and source under build/.
KEEP_FILES = ["svc/config.go", "app/settings.py", "build/gen.go"]

FILES = {
    "go.mod": "module fixturesvc\n\ngo 1.21\n",
    "svc/auth.go": (
        "package svc\n\nimport \"errors\"\n\n"
        'var ErrExpiredToken = errors.New("token is expired")\n\n'
        'const dbPassword = "Qw3rty-Inv3nted-91x"\n\n'
        "type Req struct{ PartnerToken string }\ntype Bid struct{ PartnerToken string }\n\n"
        "func bid(req Req) Bid {\n\treturn Bid{PartnerToken: req.PartnerToken}\n}\n"
    ),
    "svc/config.go": "package svc\n\nimport \"os\"\n\nvar apiKey = os.Getenv(\"API_KEY\")\n",
    "build/gen.go": "package build\n\n// Gen is real source under build/.\nfunc Gen() int { return 1 }\n",
    "src/dispatch.rs": (
        "struct Client { api_key: String }\n\nimpl Client {\n    fn dispatch(&self, host: &str, id: u32) -> String {\n"
        "        let api_key = self.api_key.clone();\n"
        '        let url = format!("http://{}/api/{}/topology", host, id);\n'
        "        format!(\"{}{}\", url, api_key)\n    }\n}\n"
    ),
    "app/settings.py": (
        "from google.protobuf.internal import builder\n\n\ndef login(request):\n"
        "    password = request.form['password']\n    return password\n\n\ndef ask():\n"
        "    password = getpass()\n    return password\n"
    ),
    "web/login.js": (
        "async function login(u, payload, secret) {\n"
        "  const token = await generateJwtToken(u);\n"
        "  const signed = jwt.sign(payload, secret);\n"
        '  const config = { apiKey: "Zx9-invented-value-123" };\n'
        "  return [token, signed, config];\n}\n"
    ),
    "web/types.ts": (
        "interface Creds { password: string; }\n"
        'export const adminPassword: string = "s3cr3t-Value-77aa";\n'
    ),
    "package.json": (
        '{\n  "name": "fixture-web",\n  "dependencies": {\n'
        '    "jsonwebtoken": "^9.0.0",\n    "express": "4.18.2"\n  }\n}\n'
    ),
    "scripts/cache.lua": "local key = KEYS[1]\nlocal token = redis.call('GET', key)\nreturn token\n",
}


def main(dest: str) -> None:
    root = Path(dest)
    root.mkdir(parents=True)
    env = {**os.environ, "GIT_AUTHOR_NAME": "Fixture Bot", "GIT_AUTHOR_EMAIL": "fixture-bot@example.invalid",
           "GIT_COMMITTER_NAME": "Fixture Bot", "GIT_COMMITTER_EMAIL": "fixture-bot@example.invalid"}

    def git(*a):
        subprocess.run(["git", *a], cwd=root, check=True, capture_output=True, env=env)

    def w(rel, data):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(data)

    git("init", "-q", "-b", "main")
    for rel, data in FILES.items():
        w(rel, data)
    git("add", "-A")
    git("commit", "-qm", "initial import")
    w("ops/deploy.py", 'DEPLOY_TOKEN = "Dp9-hist-only-4455"\n')   # a secret that only history has
    git("add", "-A")
    git("commit", "-qm", "deploy helper")
    (root / "ops/deploy.py").unlink()
    git("add", "-A")
    git("commit", "-qm", "remove deploy helper")
    print(root)


if __name__ == "__main__":
    main(sys.argv[1])
