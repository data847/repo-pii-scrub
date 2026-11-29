#!/usr/bin/env bash
# Runs the pipeline on a synthetic repo (make_report_fixes_fixture.py) and checks the
# second verification-report fixes, printing PASS/FAIL per check. Exit code = failures.
#
#   bash scripts/check_report_fixes.sh
#
# Needs git, repo-sanitizer, git-filter-repo and gitleaks on PATH (or in .venv/bin and
# .tools/bin). Uses REPO_SANITIZER_SALT or .salt if set, else a throwaway test salt.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$ROOT/.venv/bin:$ROOT/.tools/bin:$PATH"
PY="${PYTHON:-$(command -v python3)}"; [ -x "$ROOT/.venv/bin/python" ] && PY="$ROOT/.venv/bin/python"
if [ -z "${REPO_SANITIZER_SALT:-}" ]; then
  if [ -f "$ROOT/.salt" ]; then export REPO_SANITIZER_SALT="$(cat "$ROOT/.salt")"
  else export REPO_SANITIZER_SALT="report-fixes-check-$RANDOM$RANDOM"; fi
fi
O="$ROOT/scripts/orchestrator.py"
STAMP=$(date +%Y%m%d-%H%M%S)
SRC="$ROOT/fixtures/report-fixes-$STAMP"; RID="_verification/report-fixes-$STAMP"; RD="$ROOT/outputs/$RID"
fails=0
check() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fails=$((fails+1)); fi; }

echo "== building fixture"; "$PY" "$ROOT/scripts/make_report_fixes_fixture.py" "$SRC" >/dev/null || exit 1
echo "== running pipeline ($RD)"
"$PY" "$O" init --run-id "$RID" --repo-slug examplecorp__catalog --source "$SRC" \
  --company Examplecorp --domain examplecorp.com --person Jordan --internal-cidr 11.0.0.0/8 >/dev/null || exit 1
for g in clone sanitize brand-map; do
  "$PY" "$O" $g --run-dir "$RD" >"$RD.$g.log" 2>&1 || { echo "gate $g failed: $RD.$g.log"; exit 1; }
done

echo "== checks"
check "zip name containing a company term is refused" \
  '! "$PY" "$O" package --run-dir "$RD" >"$RD.pkg1.log" 2>&1 && grep -q "Give a neutral name" "$RD.pkg1.log"'
"$PY" "$O" package --run-dir "$RD" --zip-name delivery-check >"$RD.pkg2.log" 2>&1 || { echo "package failed: $RD.pkg2.log"; exit 1; }
Z="$RD/delivery-check.zip"; C="$RD/clean"
check "zip MANIFEST.json carries no terms, names, ranges, slug or source" \
  '! unzip -p "$Z" MANIFEST.json RESIDUAL.json gitleaks.json | grep -qiE "examplecorp|jordan|dana|11\.0\.0|repo_slug|\"source\""'
check "manifest records a code digest" 'unzip -p "$Z" MANIFEST.json | grep -q "\"code_digest\": \"[0-9a-f]"'
H() { git -C "$C" log --all -p --format=%B; git -C "$C" log --all --name-only --format=; }
check "mongo / quoted \\\$ / echo password= values gone from all history" '! H | grep -q "Pw\\\\\$7wxyz"'
check "\$MYSQL -uroot -p<pw> value gone" '! H | grep -q "hunter2"'
check "extension-less Excel (OLE) file pruned from history" \
  '! git -C "$C" cat-file --batch-all-objects --batch-check="%(objectname) %(objecttype)" | awk "\$2==\"blob\"{print \$1}" | while read b; do git -C "$C" cat-file blob $b | head -c 8 | od -An -tx1 | tr -d " \n"; echo; done | grep -q "^d0cf11e0"'
check "supplied name masked as a camelCase part (ReportUtil<Name>, <name>Utils)" '! H | grep -qiE "ReportUtilJordan|jordanUtils"'
check "computeIfAbsent left intact (no over-redaction)" 'grep -rq computeIfAbsent "$C/src"'
"$PY" "$O" init --run-id "$RID-again" --repo-slug x --source "$C" >/dev/null
check "an already-scrubbed source is refused" \
  '! "$PY" "$O" clone --run-dir "$RD-again" >"$RD.again.log" 2>&1 && grep -q "output of an earlier scrub" "$RD.again.log"'

echo; [ $fails -eq 0 ] && echo "ALL CHECKS PASSED  (run dir: $RD)" || echo "$fails CHECK(S) FAILED  (run dir: $RD)"
exit $fails
