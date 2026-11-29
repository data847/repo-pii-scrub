#!/usr/bin/env python3
"""Synthetic repo with the leak shapes behind the second verification-report fixes.

    python3 scripts/make_report_fixes_fixture.py <dest-dir>

Every value is invented. check_report_fixes.sh runs the pipeline on it and checks
each fix; the planted values are listed there.
"""
import os
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
root.mkdir(parents=True)
ENV = {**os.environ, "GIT_AUTHOR_NAME": "Dana Reyes", "GIT_AUTHOR_EMAIL": "dana.reyes@examplecorp.com",
       "GIT_COMMITTER_NAME": "Dana Reyes", "GIT_COMMITTER_EMAIL": "dana.reyes@examplecorp.com"}


def git(*a):
    subprocess.run(["git", *a], cwd=root, check=True, capture_output=True, env=ENV)


def w(rel, data):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data if isinstance(data, bytes) else data.encode())


git("init", "-q", "-b", "main")
w("README.md", "Examplecorp catalogue service.\n")
# Enough ordinary PII that the scrubbed output carries many tokens (the check feeds that
# output back in and expects it to be refused as an earlier scrub's output).
w("docs/OWNERS.txt", "".join(f"owner{i}: user{i}.reviewer{i}@mailhost{i}.net\n" for i in range(12)))
# An Excel 97 workbook with no extension (OLE header), carrying an email and a name.
w("tools/indexer/productsSheetPath",
  b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64 + "pat.lee@gmail.com Pat Lee Examplecorp".encode("utf-16-le"))
git("add", "-A")
git("commit", "-qm", "initial import")
(root / "tools/indexer/productsSheetPath").unlink()
# Password forms the earlier rules missed.
w("scripts/export.sh", "mongoexport --host db1 -u catalog -p Pw\\$7wxyz --db items\n")
w("scripts/load.sh", 'PASSWORD="Pw\\$7wxyz"\necho "password=Pw\\$7wxyz" >> ~/.my.cnf\n')
w("setup/db_setup.sh", '$MYSQL -uroot -phunter2 -e "create database items"\n')
# A supplied person's name inside identifiers, next to code that must survive.
w("src/ReportUtilJordan.java",
  "class ReportUtilJordan { void jordanUtils(){ cache.computeIfAbsent(k, f); } }\n")
git("add", "-A")
git("commit", "-qm", "scripts and utils")
print(root)
