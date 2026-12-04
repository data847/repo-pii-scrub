"""Code-safety gate (steps.code_safety_check) on synthetic before/after repos.

Needs git and ast-grep-py only. Placeholder digests and values are invented.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

import steps

GIT_ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
H = "0123456789ab"  # 12-hex digest stand-in


def repo(path: Path, commits: list[dict[str, str | None]]) -> Path:
    """A repo with one commit per dict ({path: content, or None to delete})."""
    path.mkdir(parents=True)
    git = lambda *a: subprocess.run(["git", *a], cwd=path, check=True, capture_output=True, env=GIT_ENV)
    git("init", "-q", "-b", "main")
    for i, files in enumerate(commits):
        for rel, content in files.items():
            f = path / rel
            if content is None:
                f.unlink()
            else:
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(content)
        git("add", "-A")
        git("commit", "-qm", f"c{i}")
    return path


# ── placeholder placement, per language ───────────────────────────────────────
SAFE = {
    "go": f'package p\n// owner REDACTED_{H}\nconst dbPassword = "REDACTED_{H}"\nvar u = `x {H}0000.example.invalid`\n',
    "rust": f'fn f() {{ let k = "REDACTED_{H}"; }} // ANON_PER_{H}\n/* user_{H}@example.invalid */\n',
    "python": f'API = "REDACTED_{H}"  # REDACTED_{H}\nx = f"a REDACTED_{H} {{y}}"\n',
    "javascript": f'const c = {{ apiKey: "REDACTED_{H}" }}; // c\nconst t = `REDACTED_{H} ${{x}}`;\n',
    "typescript": f'const p: string = "REDACTED_{H}"; /* ANON_ORG_{H} */\n',
    "tsx": f'const a = <div title="REDACTED_{H}">ANON_PER_{H}</div>;\n',
    "java": f'class A {{ String k = "REDACTED_{H}"; }} // ANON_PER_{H}\n',
    "scala": f'object A {{ val k = "REDACTED_{H}" }}\n',
    "bash": f"K='REDACTED_{H}'; U=\"user_{H}@example.invalid\" # x\n",
    "csharp": f'class A {{ string v = @"REDACTED_{H}"; }}\n',
    "bash_args": f"mongoexport -u app -p REDACTED_{H} --db x\n$MYSQL -uroot -pREDACTED_{H} -e q\nP=REDACTED_{H}\n",
    "ruby": f"k = 'REDACTED_{H}' # ANON_PER_{H}\n",
    "php": f"<?php $k = 'REDACTED_{H}'; // ANON_PER_{H}\n",
}

BROKEN = {  # the shapes a customer audit found, rebuilt with invented digests
    "go": f'package p\nvar ErrExpiredToken = REDACTED_{H}("token is expired")\n',
    "rust": f"fn f() {{ let api_key = REDACTED_{H}(); }}\n",
    "python": f"from {H}00.example.invalid import builder\n",
    "javascript": f"async function f() {{ const token = REDACTED_{H} gen(u); }}\n",
    "typescript": f"interface Creds {{ password: REDACTED_{H}; }}\n",
    "java": f"class A {{ void f() {{ REDACTED_{H}.call(); }} }}\n",
    "python_interp": f'x = f"a {{REDACTED_{H}}} b"\n',
    "bash_cmd": f"REDACTED_{H} --host db1\n",
}


@pytest.mark.parametrize("key,src", SAFE.items())
def test_placeholders_in_strings_and_comments_pass(key, src):
    lang = "bash" if key == "bash_args" else key
    assert steps.placeholder_findings(src, lang) == []


@pytest.mark.parametrize("key,src", BROKEN.items())
def test_placeholders_in_code_fail(key, src):
    lang = key.split("_")[0]
    found = steps.placeholder_findings(src, lang)
    assert found and not any(f["rename"] for f in found), found
    assert "REDACTED_" not in json.dumps(found) and H not in json.dumps(found)  # value-free


# ── ANON_* in identifiers: a warning only when the run's brand map made it ────
RENAMED = f"class ReportUtilANON_PER_{H} {{ void a() {{}} }}\n"
MAP = frozenset({f"ANON_PER_{H}"})


def test_brand_map_rename_inside_identifier_is_a_warning():
    found = steps.placeholder_findings(RENAMED, "java", MAP)
    assert found and all(f["rename"] for f in found)


def test_anon_inside_identifier_not_in_brand_map_fails():
    # e.g. an engine NER person literal (its own hash) that renamed a function
    other = frozenset({"ANON_PER_ffffffffffff"})
    found = steps.placeholder_findings(f"fn ANON_PER_{H}() {{}}\n", "rust", other)
    assert found and not any(f["rename"] for f in found)


def test_anon_inside_identifier_without_brand_map_fails():
    found = steps.placeholder_findings(RENAMED, "java")  # no brand pass: empty set
    assert found and not any(f["rename"] for f in found)


def test_anon_outside_identifier_fails_even_if_in_brand_map():
    found = steps.placeholder_findings(f"async function f() {{ const t = ANON_PER_{H} gen(u); }}\n",
                                       "javascript", MAP)
    assert found and not any(f["rename"] for f in found)


def test_brand_map_replacements_reads_write_brand_map(tmp_path, monkeypatch):
    monkeypatch.setenv("REPO_SANITIZER_SALT", "test-salt")
    path = steps.write_brand_map(["Jordan", "Acme"], tmp_path, person=frozenset({"jordan"}),
                                 literal=frozenset({"acme"}))
    assert steps.brand_map_replacements(path) == {steps.person_pseudonym("Jordan"), steps.brand_pseudonym("Acme")}
    assert steps.brand_map_replacements(None) == frozenset()
    assert steps.brand_map_replacements(tmp_path / "missing.json") == frozenset()


def test_check_uses_brand_map(tmp_path, monkeypatch):
    monkeypatch.setenv("REPO_SANITIZER_SALT", "test-salt")
    tok = steps.person_pseudonym("Jordan")
    src = repo(tmp_path / "src", [{"R.java": "class ReportUtilJordan { }\n"}])
    cln = repo(tmp_path / "cln", [{"R.java": f"class ReportUtil{tok} {{ }}\n"}])
    bm = steps.write_brand_map(["Jordan"], tmp_path / "run", person=frozenset({"jordan"}))
    ok = steps.code_safety_check(src, cln, [], brand_map=bm)
    assert ok["passed"] and ok["identifier_renames"]["count"] == 1
    bad = steps.code_safety_check(src, cln, [])                 # fast mode, no brand map
    assert not bad["passed"] and bad["by_rule"] == {"placeholder_in_code": 1}


def test_language_map():
    assert steps.code_language("a/b/c.go") == "go"
    assert steps.code_language("x.TSX") == "tsx"
    assert steps.code_language("config.yaml") is None


# ── full check on before/after repos ──────────────────────────────────────────
ORIG_GO = 'package p\n\nimport "errors"\n\nvar ErrExpiredToken = errors.New("token is expired")\n'
ORIG_TS = 'interface Creds { password: string; }\nexport const k = "Inv3nted-Value-1";\n'


def test_clean_scrub_passes(tmp_path):
    src = repo(tmp_path / "src", [{"a.go": ORIG_GO, "b.ts": ORIG_TS, "config.go": "package p\n"}])
    cln = repo(tmp_path / "cln", [{"a.go": ORIG_GO, "b.ts": ORIG_TS.replace("Inv3nted-Value-1", f"REDACTED_{H}"),
                                   "config.go": "package p\n"}])
    r = steps.code_safety_check(src, cln, [], expected_source_head=None)
    assert r["passed"], r
    assert r["missing_code_files"]["count"] == 0
    assert r["head_code_files"] == 3 and r["history_code_blobs"] >= 3


def test_broken_head_and_history_fail(tmp_path):
    src = repo(tmp_path / "src", [{"a.go": ORIG_GO, "b.ts": ORIG_TS, "settings.py": "X = 1\n", "gone.rs": "fn x() {}\n"}])
    broken_go = ORIG_GO.replace("errors.New", f"REDACTED_{H}")
    broken_ts = ORIG_TS.replace("password: string", f"password: REDACTED_{H} gen")
    cln = repo(tmp_path / "cln", [
        # history only: a corrupted blob that HEAD no longer has
        {"a.go": broken_go, "b.ts": ORIG_TS, "settings.py": "X = 1\n"},
        {"a.go": ORIG_GO, "b.ts": broken_ts},
    ])
    r = steps.code_safety_check(src, cln, ["*.sql"])
    assert not r["passed"]
    rules = {(f["rule"], f["file"]) for f in r["failures"]}
    assert ("parse_regression", "b.ts") in rules
    assert ("placeholder_in_code", "a.go") in rules       # found in history, not at HEAD
    assert ("placeholder_in_code", "b.ts") in rules
    assert r["missing_code_files"]["files"] == ["gone.rs"]  # settings.py is still in clean HEAD
    blob = json.dumps(r)
    assert "REDACTED_" not in blob and "Inv3nted" not in blob


def test_pruned_files_are_not_reported_missing(tmp_path):
    src = repo(tmp_path / "src", [{"a.go": ORIG_GO, "third_party/x.go": "package x\n"}])
    cln = repo(tmp_path / "cln", [{"a.go": ORIG_GO}])
    r = steps.code_safety_check(src, cln, steps.prune_patterns())
    assert r["missing_code_files"]["count"] == 0


def test_changed_source_fails(tmp_path):
    src = repo(tmp_path / "src", [{"a.go": ORIG_GO}])
    cln = repo(tmp_path / "cln", [{"a.go": ORIG_GO}])
    r = steps.code_safety_check(src, cln, [], expected_source_head="0" * 40)
    assert not r["passed"] and r["by_rule"] == {"source_changed": 1}


def test_delivery_copy_drops_source_paths():
    report = {"passed": True, "failure_count": 0, "by_rule": {}, "failures": [],
              "identifier_renames": {"count": 0, "samples": []},
              "missing_code_files": {"count": 2, "files": ["acme/x.go", "acme/y.go"]},
              "source_head": "f" * 40}
    out = steps.delivery_code_safety(report)
    assert "acme" not in json.dumps(out)
    assert out["missing_code_files"] == {"count": 2, "by_extension": {".go": 2}}
