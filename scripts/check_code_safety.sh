#!/usr/bin/env bash
# Runs the pipeline (--fast) on a synthetic repo (make_code_safety_fixture.py) and checks that
# scrubbing leaves code intact while still removing secrets, printing PASS/FAIL per check.
# Exit code = failures.
#
#   bash scripts/check_code_safety.sh
#
# Needs git, repo-sanitizer, git-filter-repo, gitleaks and ast-grep-py (pip install -r
# requirements.txt) on PATH (or in .venv/bin and .tools/bin). Uses REPO_SANITIZER_SALT or
# .salt if set, else a throwaway test salt.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$ROOT/.venv/bin:$ROOT/.tools/bin:$PATH"
PY="${PYTHON:-$(command -v python3)}"; [ -x "$ROOT/.venv/bin/python" ] && PY="$ROOT/.venv/bin/python"
if [ -z "${REPO_SANITIZER_SALT:-}" ]; then
  if [ -f "$ROOT/.salt" ]; then export REPO_SANITIZER_SALT="$(cat "$ROOT/.salt")"
  else export REPO_SANITIZER_SALT="code-safety-check-$RANDOM$RANDOM"; fi
fi
O="$ROOT/scripts/orchestrator.py"
STAMP=$(date +%Y%m%d-%H%M%S)
SRC="$ROOT/fixtures/code-safety-$STAMP"; RID="_verification/code-safety-$STAMP"; RD="$ROOT/outputs/$RID"
fails=0
check() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fails=$((fails+1)); fi; }

echo "== building fixture"; "$PY" "$ROOT/scripts/make_code_safety_fixture.py" "$SRC" >/dev/null || exit 1
echo "== running pipeline --fast ($RD)"
"$PY" "$O" init --run-id "$RID" --repo-slug fixture__code-safety --source "$SRC" --fast >/dev/null || exit 1
for g in clone sanitize; do
  "$PY" "$O" $g --run-dir "$RD" >"$RD.$g.log" 2>&1 || { echo "gate $g failed: $RD.$g.log"; exit 1; }
done
# Fast mode goes straight to package unless the run has brand/person terms.
if grep -q '"current_gate": "brand"' "$RD/run_state.json"; then
  "$PY" "$O" brand-map --run-dir "$RD" >"$RD.brand-map.log" 2>&1 || { echo "gate brand-map failed: $RD.brand-map.log"; exit 1; }
fi

echo "== checks"
"$PY" "$O" package --run-dir "$RD" --zip-name code-safety-check >"$RD.package.log" 2>&1; pkg=$?
check "package gate passes (code-safety gate included)" '[ $pkg -eq 0 ]'
check "CODE_SAFETY.json: passed, zero failures" \
  '"$PY" -c "import json,sys; r=json.load(open(sys.argv[1])); sys.exit(0 if r[\"passed\"] and r[\"failure_count\"]==0 else 1)" "$RD/CODE_SAFETY.json"'
C="$RD/clean"; Z="$RD/code-safety-check.zip"
FX() { PYTHONPATH="$ROOT/scripts" "$PY" -c "import make_code_safety_fixture as f, sys; print('\n'.join(getattr(f, sys.argv[1])))" "$1"; }
check "every audited code line is byte-identical at HEAD" \
  'FX KEEP_LINES | while IFS= read -r l; do git -C "$C" grep -qF -e "$l" HEAD -- || { echo "  missing: $l"; exit 1; }; done'
H() { git -C "$C" log --all -p --format=%B; }
check "every secret is gone from HEAD and all history" \
  'FX SECRETS | while IFS= read -r s; do ! H | grep -F -e "$s" >/dev/null || { echo "  leaked: $s"; exit 1; }; done'
check "secrets replaced by placeholders inside their strings" \
  'git -C "$C" grep -qE "dbPassword = \"REDACTED_[0-9a-f]+\"" HEAD -- svc/auth.go && git -C "$C" grep -qE "apiKey: \"REDACTED_[0-9a-f]+\"" HEAD -- web/login.js'
check "config.go / settings.py / build/gen.go present at HEAD" \
  'FX KEEP_FILES | while IFS= read -r f; do git -C "$C" cat-file -e "HEAD:$f" || { echo "  missing: $f"; exit 1; }; done'
check "build/ source is in the zip" 'unzip -l "$Z" | grep "clean/build/gen.go" >/dev/null'
check "zip carries CODE_SAFETY.json" 'unzip -l "$Z" | grep " CODE_SAFETY.json" >/dev/null'
check "MANIFEST.json records the code-safety result" \
  'unzip -p "$Z" MANIFEST.json | grep "\"code_safety\"" >/dev/null'

echo; [ $fails -eq 0 ] && echo "ALL CHECKS PASSED  (run dir: $RD)" || echo "$fails CHECK(S) FAILED  (run dir: $RD)"
exit $fails
