#!/usr/bin/env python3
"""Run repo-pii-scrub pipeline on a batch of local repo paths."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ORCH = ROOT / "scripts" / "orchestrator.py"
sys.path.insert(0, str(ROOT / "scripts"))
from batch_env import load_env_file, worker_env_from  # noqa: E402

DEFAULT_BATCH_ID = "batch"
BATCH_ROOT = ROOT / "outputs" / DEFAULT_BATCH_ID


DEFAULT_GATE_TIMEOUT = 10800


def gate_timeout() -> int | None:
    """Wall-clock cap per orchestrator gate; 0 disables it."""
    raw = os.environ.get("PII_SCRUB_GATE_TIMEOUT", "").strip()
    if not raw:
        return DEFAULT_GATE_TIMEOUT
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_GATE_TIMEOUT
    return value if value > 0 else None


def run_step(cmd: list[str], env: dict) -> tuple[int, str]:
    limit = gate_timeout()
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=limit)
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        return 124, f"{stdout}{stderr}\nTIMEOUT: gate exceeded {limit}s"
    out = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, out


def _write_repo_log(slug: str, log: list[str], batch_root: Path | None = None) -> None:
    root = batch_root or BATCH_ROOT
    log_dir = root / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / f"{slug}.log").write_text("\n".join(log), encoding="utf-8")



def _ensure_fast_state(run_dir: Path, *, fast: bool) -> None:
    state_path = run_dir / "run_state.json"
    if not fast or not state_path.is_file():
        return
    state = json.loads(state_path.read_text())
    if state.get("fast_mode"):
        return
    state["fast_mode"] = True
    state_path.write_text(json.dumps(state, indent=2) + "\n")


def _reset_stuck_sanitize(run_dir: Path, *, fast: bool) -> None:
    """Drop partial slow-mode sanitize work so fast mode can re-run cleanly."""
    if not fast:
        return
    clean = run_dir / "clean"
    sanitized = run_dir / "sanitized"
    if clean.is_dir():
        return
    if sanitized.is_dir():
        import shutil

        shutil.rmtree(sanitized)
    state_path = run_dir / "run_state.json"
    if state_path.is_file():
        state = json.loads(state_path.read_text())
        completed = state.get("gates_completed", [])
        if state.get("current_gate") == "clone" or "clone" not in completed:
            return
        if state.get("current_gate") == "sanitize" or "sanitize" not in completed:
            state["current_gate"] = "sanitize"
            state["gates_completed"] = [g for g in completed if g != "sanitize"]
            state_path.write_text(json.dumps(state, indent=2) + "\n")


def pipeline_repo(
    slug: str,
    source: Path,
    *,
    batch_id: str,
    batch_root: Path | None = None,
    env: dict,
    fast: bool,
    brand_terms: list[str] | None = None,
    init_args: list[str] | None = None,
) -> dict:
    log: list[str] = []
    root = batch_root or BATCH_ROOT
    if not source.is_dir() or not (source / ".git").exists():
        result = {"slug": slug, "status": "skip", "reason": f"no git repo at {source}"}
        _write_repo_log(slug, log, root)
        return result

    run_dir = root / slug
    run_id = f"{batch_id}/{slug}"

    def step(name: str, cmd: list[str]) -> int:
        code, out = run_step(cmd, env)
        log.append(f"=== {name} (exit {code}) ===\n{out[-4000:]}")
        return code

    _reset_stuck_sanitize(run_dir, fast=fast)

    if not (run_dir / "run_state.json").is_file():
        init_cmd = [
            sys.executable,
            str(ORCH),
            "init",
            "--run-id",
            run_id,
            "--repo-slug",
            slug,
            "--source",
            str(source),
        ]
        if fast:
            init_cmd.append("--fast")
        init_cmd.extend(init_args or ())
        step("init", init_cmd)
    elif fast:
        _ensure_fast_state(run_dir, fast=True)

    state_path = run_dir / "run_state.json"
    if state_path.is_file():
        state = json.loads(state_path.read_text())
        gate = state.get("current_gate", "clone")
    else:
        gate = "clone"

    if gate == "clone":
        if step("clone", [sys.executable, str(ORCH), "clone", "--run-dir", str(run_dir)]):
            result = {"slug": slug, "status": "fail", "gate": "clone", "log": log}
            _write_repo_log(slug, log, root)
            return result

    state = json.loads(state_path.read_text())
    gate = state.get("current_gate", "sanitize")

    if gate == "sanitize":
        if step("sanitize", [sys.executable, str(ORCH), "sanitize", "--run-dir", str(run_dir)]):
            result = {"slug": slug, "status": "fail", "gate": "sanitize", "log": log}
            _write_repo_log(slug, log, root)
            return result

    state = json.loads(state_path.read_text())
    gate = state.get("current_gate", "brand")

    if gate == "brand":
        brand_cmd = [sys.executable, str(ORCH), "brand-map", "--run-dir", str(run_dir)]
        for term in brand_terms or ():
            brand_cmd.extend(["--term", term])
        if step("brand-map", brand_cmd):
            result = {"slug": slug, "status": "fail", "gate": "brand", "log": log}
            _write_repo_log(slug, log, root)
            return result

    state = json.loads(state_path.read_text())
    gate = state.get("current_gate", "package")

    if gate == "package":
        if step("package", [sys.executable, str(ORCH), "package", "--run-dir", str(run_dir)]):
            result = {"slug": slug, "status": "fail", "gate": "package", "log": log}
            _write_repo_log(slug, log, root)
            return result

    final = json.loads(state_path.read_text()) if state_path.is_file() else {}
    zip_path = run_dir / final.get("zip", f"{slug}_sanitized.zip")
    result = {
        "slug": slug,
        "status": "done",
        "zip": str(zip_path) if zip_path.is_file() else None,
        "log": log,
    }
    _write_repo_log(slug, log, root)
    return result


def _pipeline_repo_worker(payload: dict) -> dict:
    """ProcessPool entrypoint."""
    global BATCH_ROOT
    BATCH_ROOT = Path(payload["batch_root"])
    env = payload["env"]
    for key, val in env.items():
        os.environ[key] = val
    try:
        result = pipeline_repo(
            payload["slug"],
            Path(payload["source"]),
            batch_id=payload["batch_id"],
            batch_root=BATCH_ROOT,
            env=env,
            fast=payload["fast"],
            brand_terms=payload.get("brand_terms"),
            init_args=payload.get("init_args"),
        )
    except Exception as exc:  # noqa: BLE001
        result = {"slug": payload["slug"], "status": "fail", "gate": "worker", "error": str(exc), "log": []}
        _write_repo_log(payload["slug"], [str(exc)], BATCH_ROOT)
    return result


def _should_skip_resume(slug: str, *, batch_root: Path | None = None) -> bool:
    root = batch_root or BATCH_ROOT
    if (root / slug / f"{slug}_sanitized.zip").is_file():
        return True
    state_path = root / slug / "run_state.json"
    if not state_path.is_file():
        return False
    return json.loads(state_path.read_text()).get("current_gate") == "done"


def discover_repos(repos_file: Path) -> list[tuple[str, Path]]:
    """Load `slug<TAB|whitespace>path` lines, or a JSON list/mapping, from *repos_file*.

    Blank lines and `#` comments are ignored. When only a path is given, the slug
    is derived from the directory name. Duplicate slugs keep the first entry.
    """
    if not repos_file.is_file():
        raise SystemExit(f"Repo list not found: {repos_file}")

    items: list[tuple[str, Path]] = []
    text = repos_file.read_text(encoding="utf-8")

    if repos_file.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, dict):
            items = [(slug, Path(path)) for slug, path in data.items()]
        else:
            for entry in data:
                if isinstance(entry, dict):
                    path = Path(entry["path"])
                    items.append((entry.get("slug") or path.name, path))
                else:
                    items.append((Path(entry).name, Path(entry)))
    else:
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(maxsplit=1)
            if len(parts) == 2:
                items.append((parts[0], Path(parts[1]).expanduser()))
            else:
                path = Path(parts[0]).expanduser()
                items.append((path.name, path))

    seen: set[str] = set()
    out: list[tuple[str, Path]] = []
    for slug, path in items:
        if slug in seen:
            continue
        seen.add(slug)
        out.append((slug, path))
    return out


def main() -> int:
    p = argparse.ArgumentParser(description="Batch PII scrub pipeline")
    p.add_argument("--batch-id", default=DEFAULT_BATCH_ID)
    p.add_argument(
        "--repos-file",
        required=True,
        help="Repo list: 'slug <path>' lines (or JSON). See README.",
    )
    p.add_argument(
        "--fast",
        action="store_true",
        help="Fast mode: NER off, symlink source, no brand pass (regex/secrets only)",
    )
    p.add_argument("--env-file", default=str(ROOT / ".env"))
    p.add_argument("--limit", type=int, default=0, help="Max repos (0 = all)")
    p.add_argument("--workers", type=int, default=1, help="Parallel repo workers (default 1)")
    p.add_argument("--resume", action="store_true", help="Skip repos already past sanitize / packaged")
    p.add_argument("--slug", action="append", help="Run only these slugs")
    p.add_argument("--company", action="append", default=[], help="Your company/brand name (repeatable); redacted in code, domains and history")
    p.add_argument("--domain", action="append", default=[], help="Company domain (repeatable)")
    p.add_argument("--prune", action="append", default=[], help="Extra path/glob to delete from history first (repeatable; `dir/` = any-depth directory)")
    p.add_argument("--no-default-prune", action="store_true", help="Keep the default prune set (data dumps, non-build xml, vendored code, binaries, images, editor files)")
    p.add_argument("--author-names", choices=["full", "all", "off"], default="full", help="Redact git author names found in text: full (default) | all (also single names) | off")
    p.add_argument("--no-auto-domains", action="store_true", help="Do not derive brand terms from author email domains")
    p.add_argument("--person", action="append", default=[], help="Person's name to redact as a whole word (repeatable)")
    p.add_argument("--internal-cidr", action="append", default=[], help="Company's own non-RFC1918 range, e.g. 11.0.0.0/8 (repeatable)")
    p.add_argument("--keep-images", action="store_true", help="Do not prune images from history")
    args = p.parse_args()

    global BATCH_ROOT
    BATCH_ROOT = ROOT / "outputs" / args.batch_id
    batch_root = BATCH_ROOT

    salt_path = ROOT / ".salt"
    if not os.environ.get("REPO_SANITIZER_SALT"):
        if salt_path.is_file():
            os.environ["REPO_SANITIZER_SALT"] = salt_path.read_text().strip()
        else:
            import secrets

            val = secrets.token_hex(32)
            salt_path.write_text(val + "\n")
            os.environ["REPO_SANITIZER_SALT"] = val

    tools = ROOT / ".tools" / "bin"
    venv = ROOT / ".venv" / "bin"
    env = os.environ.copy()
    env["PATH"] = f"{venv}:{tools}:{env.get('PATH', '')}"

    repos = discover_repos(Path(args.repos_file).expanduser())
    if args.slug:
        want = set(args.slug)
        repos = [(s, p) for s, p in repos if s in want]

    if args.limit:
        repos = repos[: args.limit]

    load_env_file(env, Path(args.env_file) if args.env_file else None)

    if args.resume:
        pending: list[tuple[str, Path]] = []
        for slug, path in repos:
            if _should_skip_resume(slug, batch_root=batch_root):
                print(f"SKIP (resume) {slug}", flush=True)
            else:
                pending.append((slug, path))
        repos = pending

    init_args: list[str] = []
    for flag, vals in (("--company", args.company), ("--domain", args.domain), ("--prune", args.prune),
                       ("--person", args.person), ("--internal-cidr", args.internal_cidr)):
        for v in vals:
            init_args += [flag, v]
    if args.no_default_prune:
        init_args.append("--no-default-prune")
    if args.no_auto_domains:
        init_args.append("--no-auto-domains")
    if args.keep_images:
        init_args.append("--keep-images")
    init_args += ["--author-names", args.author_names]

    worker_env = worker_env_from(env)

    payloads = [
        {
            "slug": slug,
            "source": str(path),
            "batch_id": args.batch_id,
            "batch_root": str(batch_root),
            "env": worker_env,
            "fast": args.fast,
            "init_args": init_args,
        }
        for slug, path in repos
    ]

    results: list[dict] = []
    workers = max(1, args.workers)
    if workers == 1:
        for slug, path in repos:
            print(f"\n>>> {slug}", flush=True)
            results.append(
                pipeline_repo(
                    slug,
                    path,
                    batch_id=args.batch_id,
                    batch_root=batch_root,
                    env=env,
                    fast=args.fast,
                    init_args=init_args,
                )
            )
    else:
        print(f"Running {len(payloads)} repos with {workers} parallel workers", flush=True)
        with ProcessPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(_pipeline_repo_worker, p): p["slug"] for p in payloads}
            for fut in as_completed(futures):
                slug = futures[fut]
                try:
                    result = fut.result()
                except Exception as exc:  # noqa: BLE001
                    result = {"slug": slug, "status": "fail", "gate": "worker", "error": str(exc)}
                print(f"{result.get('status', '?'):8} {slug}", flush=True)
                results.append(result)
        results.sort(key=lambda r: r.get("slug", ""))

    summary_path = BATCH_ROOT / "batch_summary.json"
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "batch_id": args.batch_id,
        "at": datetime.now(timezone.utc).isoformat(),
        "total": len(results),
        "done": sum(1 for r in results if r["status"] == "done"),
        "partial": sum(1 for r in results if r["status"] == "partial"),
        "fail": sum(1 for r in results if r["status"] == "fail"),
        "skip": sum(1 for r in results if r["status"] == "skip"),
        "fast": args.fast,
        "results": results,
    }
    summary_path.write_text(json.dumps(payload, indent=2) + "\n")
    print(json.dumps({k: payload[k] for k in ("total", "done", "partial", "fail", "skip")}, indent=2))
    print(f"Summary: {summary_path}")
    return 0 if payload["fail"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
