"""Pipeline step implementations for repo PII scrub."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path


DEFAULT_STEP_TIMEOUT = 7200

# What the sanitizer substitutes for a secret. The digest is high-entropy, so
# gitleaks flags every placeholder; the post-trim gate filters these out.
PLACEHOLDER_SECRET = re.compile(r"REDACTED_[0-9a-f]{6,}")


def step_timeout() -> int | None:
    """Wall-clock cap per external command; 0 disables it."""
    raw = os.environ.get("PII_SCRUB_STEP_TIMEOUT", "").strip()
    if not raw:
        return DEFAULT_STEP_TIMEOUT
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_STEP_TIMEOUT
    return value if value > 0 else None


def run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict | None = None,
    timeout: int | None = -1,
) -> subprocess.CompletedProcess:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    limit = step_timeout() if timeout == -1 else timeout
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            env=merged,
            capture_output=True,
            text=True,
            timeout=limit,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Command timed out after {limit}s: {' '.join(cmd)}") from exc
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def require_tool(name: str) -> None:
    proc = subprocess.run(["which", name], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"Required tool not found on PATH: {name}")


def repair_macos_case_collisions(repo: Path) -> bool:
    """Remove duplicate git paths that collide on case-insensitive macOS (e.g. README.md vs readme.md)."""
    if not (repo / ".git").exists():
        return False
    subprocess.run(["git", "config", "core.ignorecase", "true"], cwd=repo, check=False)
    proc = subprocess.run(["git", "ls-files"], cwd=repo, capture_output=True, text=True)
    if proc.returncode != 0:
        return False
    by_lower: dict[str, list[str]] = {}
    for path in proc.stdout.splitlines():
        if path:
            by_lower.setdefault(path.lower(), []).append(path)
    drop_paths: list[str] = []
    for variants in by_lower.values():
        if len(variants) <= 1:
            continue
        # Prefer mixed/upper-case basename (README.md over readme.md)
        keep = sorted(variants, key=lambda p: (p == p.lower(), p))[0]
        drop_paths.extend(p for p in variants if p != keep)
    if not drop_paths:
        return False
    cmd = ["git", "filter-repo", "--force", "--invert-paths", *[f"--path={p}" for p in drop_paths]]
    run(cmd, cwd=repo)
    return True


def check_prerequisites() -> None:
    for tool in ("git", "gitleaks", "repo-sanitizer", "git-filter-repo"):
        require_tool(tool)
    if not os.environ.get("REPO_SANITIZER_SALT", "").strip():
        raise RuntimeError("REPO_SANITIZER_SALT must be set (never commit this value)")
    try:
        import ast_grep_py  # noqa: F401  (the Gate 3 code-safety check parses code with it)
    except ImportError as exc:
        raise RuntimeError("ast-grep-py is not installed: pip install -r requirements.txt") from exc


def _sanitizer_fast_args(fast: bool) -> list[str]:
    """NER wiring shared by scan/sanitize/gate calls.

    A shared NER service (PII_SCRUB_NER_SERVICE_URL) keeps parallel workers from
    each loading the ~700 MB transformer model, which otherwise deadlocks.
    """
    if fast:
        return ["--ner-scope", "off"]

    args: list[str] = []
    scope = os.environ.get("PII_SCRUB_NER_SCOPE", "").strip()
    if scope:
        args.extend(["--ner-scope", scope])

    service_url = os.environ.get("PII_SCRUB_NER_SERVICE_URL", "").strip()
    if service_url:
        args.extend(["--ner-service-url", service_url])
    else:
        device = os.environ.get("PII_SCRUB_NER_DEVICE", "cpu").strip()
        if device:
            args.extend(["--ner-device", device])
    return args


def clone_or_copy_source(source: str, dest: Path, *, fast: bool = False, mutate: bool = False) -> None:
    """`mutate`: the copy will be rewritten (pruned), so never symlink the original."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() or dest.is_symlink():
        if dest.is_symlink():
            dest.unlink()
        else:
            shutil.rmtree(dest)
    src_path = Path(source)
    if src_path.is_dir():
        if fast and not mutate:
            dest.symlink_to(src_path.resolve(), target_is_directory=True)
        else:
            shutil.copytree(src_path, dest, symlinks=True)
    else:
        run(["git", "clone", source, str(dest)])


# ── Pre-sanitize pruning ──────────────────────────────────────────────────────
# Files and directories removed from EVERY commit before any redaction runs. Data
# dumps (.sql/.csv/.log) can carry secrets and PII in shapes no regex covers, and
# vendored library code is third-party, not the author's, so both are dropped
# outright rather than scrubbed. A trailing "/" means "a directory of this name at
# any depth"; anything else is a raw git-filter-repo --path-glob.
DEFAULT_PRUNE = (
    "*.sql", "*.csv", "*.tsv", "*.log", "*.dump",
    # XML is pruned EXCEPT build/config XML, which the code needs to build (it is redacted
    # like any other text instead). See XML_PRUNE_REGEX.
    "re:" + r"^(?!(?:.*/)?(?:pom|build|ivy[\w.-]*|settings|web|beans|persistence|AndroidManifest|"
    r"log4j2?[\w.-]*|logback[\w.-]*|applicationContext[\w.-]*|[\w.-]*-context|[\w.-]*-servlet|"
    r"checkstyle[\w.-]*|findbugs[\w.-]*|spotbugs[\w.-]*|pmd[\w.-]*|proguard[\w.-]*|struts[\w.-]*|"
    r"hibernate[\w.-]*|ehcache[\w.-]*|faces-config|assembly|plugin)\.xml$)(?!(?:.*/)?res/[^/]+/[^/]+\.xml$)"
    r".*\.xml$",
    "node_modules/", "bower_components/", "jspm_packages/", "vendor/", "third_party/",
    "third-party/", "Pods/", "Carthage/", "site-packages/", ".venv/", "venv/",
    "*.min.js", "*.min.css",
    # Files that are lists of people.
    "AUTHORS", "*/AUTHORS", "AUTHORS.*", "*/AUTHORS.*", "CONTRIBUTORS", "*/CONTRIBUTORS",
    "CONTRIBUTORS.*", "*/CONTRIBUTORS.*", "MAINTAINERS", "*/MAINTAINERS", "OWNERS", "*/OWNERS",
    ".mailmap", "*/.mailmap",
    # Compiled artifacts and archives: the text scanner never opens them, and a JAR can carry
    # credentials, `Built-By:` names and whole company packages. Extension-less ones are
    # caught by content (binary_blob_ids).
    "*.jar", "*.war", "*.ear", "*.aar", "*.class", "*.job", "*.exec", "*.jfr", "*.hprof",
    "*.so", "*.dll", "*.dylib", "*.exe", "*.o", "*.a", "*.lib", "*.obj", "*.pyc", "*.pyo",
    "*.zip", "*.tar", "*.gz", "*.tgz", "*.bz2", "*.xz", "*.7z", "*.rar", "*.apk", "*.ipa",
    "*.dmg", "*.pkg", "*.deb", "*.rpm", "*.msi", "*.bin", "*.dat", "*.db", "*.sqlite", "*.sqlite3",
    # Office documents and PDFs (author metadata, screenshots, customer data).
    "*.pdf", "*.doc", "*.docx", "*.xls", "*.xlsx", "*.ppt", "*.pptx", "*.odt", "*.ods", "*.odp",
    # Editor, IDE, VCS and backup leftovers (lock files carry user + machine names).
    "*~", "*.swp", "*.swo", "*.swn", "*.bak", "*.bkup", "*.backup", "*.orig", "*.rej", "*.tmp",
    ".~lock.*", "*/.~lock.*", "~$*", "*/~$*", ".DS_Store", "*/.DS_Store", "Thumbs.db", "*/Thumbs.db",
    "ajcore.*", "*/ajcore.*", ".idea/", ".settings/", ".svn/", ".hg/", ".vscode/", ".classpath",
    "*/.classpath", ".project", "*/.project", "*.userlibraries", "*.iml", "*.launch",
)
# Images go too unless --keep-images: logos and screenshots identify the company and
# show names, hosts and schemas that no text rule can see.
IMAGE_PRUNE = (
    "*.png", "*.jpg", "*.jpeg", "*.gif", "*.bmp", "*.webp", "*.ico", "*.tif", "*.tiff",
    "*.psd", "*.heic", "*.svgz",
)


def prune_patterns(extra: list[str] | None = None, *, defaults: bool = True,
                   images: bool = True) -> list[str]:
    """Expand the prune list to git-filter-repo path matchers: globs (fnmatch; `*` crosses
    `/`) and, for items prefixed `re:`, Python regexes over the whole path."""
    out: list[str] = []
    base = [*(DEFAULT_PRUNE if defaults else ()), *(IMAGE_PRUNE if defaults and images else ())]
    for item in [*base, *(extra or ())]:
        item = item.strip()
        if not item:
            continue
        if item.startswith("re:"):
            out.append(item)
        elif item.endswith("/"):
            name = item.rstrip("/")
            out += [f"{name}/*", f"*/{name}/*"]
        else:
            out.append(item)
    return list(dict.fromkeys(out))


# Leading bytes of blobs that are compiled code or archives whatever their file name:
# ZIP/JAR/WAR/DOCX, Java class, ELF, Mach-O (+ fat), gzip, 7z, RAR, xz, bzip2.
BINARY_MAGIC = (
    b"PK\x03\x04", b"PK\x05\x06", b"\xca\xfe\xba\xbe", b"\x7fELF", b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a\x07", b"\xfd7zXZ\x00", b"BZh",
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",  # OLE compound file: .xls/.doc/.ppt/.msg, often extension-less
    b"%PDF-",
)
IMAGE_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"BM", b"II*\x00", b"MM\x00*", b"RIFF")


def binary_blob_ids(repo: Path, *, images: bool = True) -> list[str]:
    """Every blob in history whose CONTENT is an archive / compiled artifact (and, with
    `images`, an image), so extension-less JARs (`build123@11.0.0.5`) are caught too."""
    check = subprocess.run(
        ["git", "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)"],
        cwd=str(repo), capture_output=True, text=True, check=True,
    ).stdout
    blobs = [ln.split()[0] for ln in check.splitlines() if ln.endswith(" blob")]
    magic = BINARY_MAGIC + (IMAGE_MAGIC if images else ())
    found: list[str] = []
    proc = subprocess.Popen(["git", "cat-file", "--batch"], cwd=str(repo),
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    assert proc.stdin and proc.stdout
    try:
        for sha in blobs:
            proc.stdin.write(sha.encode() + b"\n")
            proc.stdin.flush()
            header = proc.stdout.readline().split()
            size = int(header[2])
            data = proc.stdout.read(size)
            proc.stdout.read(1)  # trailing newline
            head = data[:16]
            if head.startswith(b"BM") and (len(data) < 26 or b"\0" not in data[:64]):
                continue  # "BM..." text, not a bitmap
            if head.startswith(b"RIFF") and data[8:12] != b"WEBP":
                continue
            if head.startswith(b"BZh") and not (len(head) > 3 and head[3:4].isdigit()):
                continue
            if any(head.startswith(m) for m in magic):
                found.append(sha)
    finally:
        proc.stdin.close()
        proc.wait()
    return found


def prune_history(repo: Path, globs: list[str], *, images: bool = True,
                  by_content: bool = True) -> dict:
    """Delete every path matching `globs` (and every archive/compiled blob, by content)
    from the whole history of `repo` (in place)."""
    blob_ids = binary_blob_ids(repo, images=images) if by_content else []
    if not globs and not blob_ids:
        return {"pruned_globs": [], "pruned_binary_blobs": 0}
    if globs:
        cmd = ["git", "filter-repo", "--force", "--invert-paths"]
        for g in globs:
            cmd += ["--path-regex", g[3:]] if g.startswith("re:") else ["--path-glob", g]
        run(cmd, cwd=repo)
    if blob_ids:
        ids = repo.resolve() / ".git" / "pii-scrub-strip-blobs.txt"
        ids.write_text("\n".join(blob_ids) + "\n")
        try:
            run(["git", "filter-repo", "--force", "--strip-blobs-with-ids", str(ids)], cwd=repo)
        finally:
            ids.unlink(missing_ok=True)
    return {"pruned_globs": globs, "pruned_binary_blobs": len(blob_ids)}



# ── Run-specific rules ────────────────────────────────────────────────────────
_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"


def cidr_regex(cidr: str) -> str:
    """`11.0.0.0/8` -> a regex for every address in it (octet-aligned prefixes only).
    Also matches after a JSON/JS escape (`\\u003d11.0.1.56`)."""
    net, _, bits = cidr.strip().partition("/")
    octets = net.split(".")
    if len(octets) != 4 or not all(o.isdigit() and int(o) < 256 for o in octets):
        raise ValueError(f"not an IPv4 network: {cidr!r}")
    n = int(bits or 32)
    if n not in (8, 16, 24, 32):
        raise ValueError(f"--internal-cidr supports /8, /16, /24 and /32 only: {cidr!r}")
    keep = n // 8
    parts = [re.escape(o) for o in octets[:keep]] + [_OCTET] * (4 - keep)
    return (r"(?:(?<=\\u00[0-9a-fA-F]{2})|(?<![0-9A-Za-z._-]))" + r"\.".join(parts)
            + r"(?![0-9]|\.[0-9])")


def run_rulepack(base: Path, run_dir: Path, internal_cidrs: list[str] | None) -> Path:
    """The rulepack for one run: `base` itself, or a copy under the run dir with rules for
    the company's own non-RFC1918 address ranges appended (masked like private IPs)."""
    if not internal_cidrs:
        return base
    dest = run_dir / "rulepack"
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(base, dest)
    lines = ["", "  # ── Run-specific: the company's own address ranges (--internal-cidr) ──"]
    for cidr in internal_cidrs:
        pat = cidr_regex(cidr).replace("'", "''")
        lines += [f"  - name: private_ipv4", f"    # internal range {cidr}",
                  f"    pattern: '{pat}'", "    category: ENDPOINT", "    severity: HIGH", ""]
    with (dest / "regex" / "pii_patterns.yaml").open("a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return dest


# ── Company / domain seeds for the brand pass ─────────────────────────────────
# Author-email domains that say nothing about the company (and must never become a
# brand term, or every `gmail` in the code would be rewritten).
FREE_MAIL = {
    "gmail", "googlemail", "yahoo", "ymail", "outlook", "hotmail", "live", "msn", "icloud",
    "me", "mac", "aol", "proton", "protonmail", "pm", "gmx", "mail", "yandex", "ya", "rambler",
    "qq", "163", "126", "zoho", "hey", "fastmail", "github", "gitlab", "bitbucket", "example",
    "localhost", "localdomain", "users", "noreply", "invalid", "local", "internal", "test",
}
_SLD_SUFFIX = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne"}


def domain_label(domain: str) -> str | None:
    """`test.snapdeal.com` -> `snapdeal`; `foo.co.uk` -> `foo`; None for free-mail etc."""
    parts = [p for p in domain.lower().strip(".").split(".") if p]
    if len(parts) < 2:
        return None
    parts = parts[:-1]                                   # drop the TLD
    if len(parts) > 1 and parts[-1] in _SLD_SUFFIX:
        parts = parts[:-1]
    label = parts[-1]
    if len(label) < 4 or label in FREE_MAIL or not re.fullmatch(r"[a-z0-9-]+", label):
        return None
    return label


def company_terms(companies: list[str] | None, domains: list[str] | None) -> list[str]:
    """User-supplied company names and domains -> brand terms (a domain also seeds its label)."""
    terms: dict[str, None] = {}
    for c in companies or ():
        c = c.strip()
        if len(c) >= 3:
            terms.setdefault(c, None)
    for d in domains or ():
        d = re.sub(r"^https?://", "", d.strip().lower()).split("/")[0].lstrip("*.")
        if not d:
            continue
        # The name label covers every subdomain/TLD (test.acme.com, acme.io); a separate
        # `acme.com` row would map the same hosts to a *different* pseudonym.
        label = domain_label(d)
        terms.setdefault(label or d, None)
    return list(terms)


def author_domain_terms(repo: Path) -> list[str]:
    """Brand terms derived from the commit author/committer email domains."""
    out = run(["git", "log", "--all", "--format=%ae%n%ce"], cwd=repo).stdout
    seen: dict[str, None] = {}
    for line in out.splitlines():
        if "@" in line:
            label = domain_label(line.rsplit("@", 1)[1])
            if label:
                seen.setdefault(label, None)
    return list(seen)


# ── Author names from git history (no NER) ────────────────────────────────────
# The people who committed are the people whose names turn up in comments, strings
# and messages with no `@author` tag in front of them. Their identities are read
# from `git log` and redacted as literals everywhere (case-insensitive).
_GENERIC_IDENTITY = frozenset(
    {
        "bot", "jenkins", "github", "gitlab", "bitbucket", "noreply", "admin", "administrator", "root",
        "unknown", "ubuntu", "build", "system", "runner", "deploy", "release", "automation", "service",
        "support", "info", "team", "dev", "test", "user", "git", "ci", "ec2", "svc", "server", "ops",
        "devops", "jira", "gerrit", "sonar", "nobody", "anonymous", "default", "master", "main",
    }
)


def _is_generic_identity(text: str) -> bool:
    """Token-wise, so `Devendra`/`Gitanjali` are people but `ec2-user`/`ci-bot` are not."""
    toks = [t for t in re.split(r"[^a-z]+", text.lower()) if t]
    return not toks or any(t in _GENERIC_IDENTITY or t.endswith("bot") for t in toks)


COMMON_WORDS = frozenset(
    {
        "about", "above", "after", "again", "agent", "alert", "alpha", "angel", "apple", "basic",
        "begin", "being", "below", "black", "blank", "blind", "block", "board", "brain", "brown",
        "build", "carry", "chain", "chart", "check", "chief", "child", "clean", "clear", "click",
        "close", "cloud", "coach", "color", "count", "cover", "craft", "cross", "crown", "daily",
        "dance", "delta", "depth", "dream", "drive", "early", "earth", "eight", "email", "empty",
        "enter", "entry", "equal", "error", "event", "every", "extra", "field", "final", "first",
        "flash", "float", "floor", "focus", "force", "frame", "fresh", "front", "grand", "grant",
        "graph", "green", "group", "guard", "guest", "guide", "happy", "heart", "heavy", "hello",
        "horse", "hotel", "house", "human", "hunter", "image", "index", "inner", "input", "issue",
        "jordan", "judge", "known", "label", "large", "later", "layer", "learn", "least", "leave",
        "level", "light", "limit", "local", "logic", "loose", "lower", "lucky", "major", "march",
        "match", "mason", "maybe", "media", "merge", "metal", "might", "minor", "model", "month",
        "mount", "mouse", "movie", "music", "never", "night", "noble", "noise", "north", "notes",
        "novel", "other", "paper", "party", "patch", "peace", "phase", "phone", "photo", "piece",
        "pilot", "pitch", "place", "plain", "plane", "plant", "point", "power", "press", "price",
        "pride", "prime", "print", "prior", "proof", "queen", "quick", "quiet", "radio", "range",
        "rapid", "ratio", "reach", "ready", "right", "river", "robot", "rough", "round", "route",
        "royal", "scale", "scene", "scope", "score", "sense", "setup", "seven", "shape", "share",
        "sharp", "sheet", "shift", "short", "sight", "since", "skill", "sleep", "small", "smart",
        "smith", "solid", "solve", "sorry", "sound", "south", "space", "speed", "spend", "split",
        "sport", "staff", "stage", "stand", "start", "state", "steam", "steel", "stick", "still",
        "stock", "stone", "store", "storm", "story", "strip", "study", "style", "sugar", "super",
        "sweet", "table", "taken", "taste", "teach", "thank", "their", "theme", "there", "thing",
        "think", "third", "three", "throw", "tight", "title", "today", "token", "total", "touch",
        "tower", "track", "trade", "train", "treat", "trend", "trial", "truck", "trust", "truth",
        "twice", "under", "union", "unity", "until", "upper", "urban", "usage", "usual", "value",
        "video", "visit", "voice", "waste", "watch", "water", "wheel", "where", "which", "while",
        "white", "whole", "whose", "woman", "world", "worry", "worth", "would", "write", "wrong",
        "young", "youth",
    }
)


def author_name_terms(repo: Path, mode: str = "full", *, limit: int = 1500) -> list[str]:
    """Literals for the people in `git log`: full names (+ first.last / first_last /
    `Last, First` forms) and email handles. mode "all" also adds single first/last name
    tokens of 5+ letters that are not common English words; "off" returns []."""
    if mode == "off":
        return []
    out = run(["git", "log", "--all", "--format=%an%x09%ae%n%cn%x09%ce"], cwd=repo).stdout
    freq: dict[str, int] = {}
    spell: dict[str, str] = {}
    for line in out.splitlines():
        name, _, email = line.partition("\t")
        name = re.sub(r"\s+", " ", name).strip()
        cands: list[str] = []
        if name and "@" not in name and not _is_generic_identity(name):
            toks = re.findall(r"[^\W\d_]{2,}", name)
            if len(toks) >= 2 and len(" ".join(toks)) >= 5:
                first, last = toks[0], toks[-1]
                cands += [" ".join(toks), f"{first} {last}", f"{last}, {first}", f"{first}.{last}", f"{first}_{last}"]
                if len(first + last) >= 8:
                    cands.append(f"{first}{last}")
            elif mode == "all" and len(toks) == 1:
                cands.append(toks[0])
            if mode == "all":
                cands += [t for t in toks if len(t) >= 5 and t.lower() not in COMMON_WORDS]
        if "@" in email:
            lp = email.split("@", 1)[0].split("+", 1)[0]
            if (len(lp) >= 5 and re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]+", lp)
                    and not _is_generic_identity(lp)
                    and (re.search(r"[._-]", lp) or len(lp) >= 6)):
                cands.append(lp)
        for c in cands:
            c = c.strip()
            if len(c) >= 5 and c.lower() not in BRAND_STOPWORDS and c.lower() not in NOISE_TERMS:
                freq[c.lower()] = freq.get(c.lower(), 0) + 1
                spell.setdefault(c.lower(), c)
    ranked = sorted(freq, key=lambda k: -freq[k])
    return [spell[k] for k in ranked[:limit]]


# ── Company name from copyright headers ───────────────────────────────────────
# `Copyright 2016 Acme Technologies (P) Limited. All rights reserved.` names the
# legal entity in every file header. Entities with a legal-form suffix that occur in
# >= 2 files are seeded automatically, except well-known public licensors.
_PUBLIC_LICENSORS = (
    "apache", "foundation", "oracle", "sun microsystems", "google", "microsoft", "facebook",
    "meta platforms", "mozilla", "eclipse", "jetbrains", "red hat", "jboss", "pivotal", "vmware",
    "spring", "ibm", "amazon", "the regents", "free software", "mit", "gnu", "intel", "nvidia",
    "twitter", "netflix", "linkedin", "square", "stripe", "elastic", "hashicorp", "docker",
    "the authors", "contributors", "all rights", "your name", "company name", "yourcompany",
)
_COPYRIGHT_RE = re.compile(
    r"(?i)copyright\s*(?:\(c\)|\u00a9|&copy;)?\s*(?:19|20)\d{2}(?:\s*[-\u2013,]\s*(?:19|20)\d{2})*\.?\s+(?:by\s+)?"
    r"([A-Z][A-Za-z0-9&.,'\- ]{1,70}?)\s*(?:\(P\)\s*)?"
    r"(?:Private\s+Limited|Pvt\.?\s*Ltd\.?|Limited|Ltd\.?|Incorporated|Inc\.?|LLC|GmbH|Corporation|Corp\.?)\b"
)


def copyright_terms(repo: Path, *, min_files: int = 2, company: tuple[str, ...] = ()) -> list[str]:
    """Legal-entity names found in copyright headers of the checked-out tree that belong to
    the company: an entity is kept only if it contains one of the `company` terms (user
    company names, domain labels, author-email labels). Other entities are third-party
    copyright holders (licensed code) and are left alone."""
    proc = subprocess.run(
        ["git", "grep", "-I", "-i", "-E", "copyright[^a-z]*(19|20)[0-9]{2}"],
        cwd=str(repo), capture_output=True, text=True, errors="replace",
    )
    counts: dict[str, set[str]] = {}
    for line in proc.stdout.splitlines():
        path, _, text = line.partition(":")
        for m in _COPYRIGHT_RE.finditer(text):
            name = re.sub(r"\s+", " ", m.group(1)).strip(" .,-")
            low = name.lower()
            if len(name) < 3 or any(p in low for p in _PUBLIC_LICENSORS):
                continue
            counts.setdefault(name, set()).add(path)
    keys = [c.lower() for c in company if len(c) >= 3]
    return [n for n, files in sorted(counts.items(), key=lambda kv: -len(kv[1]))
            if len(files) >= min_files and any(k in n.lower() for k in keys)]


def record_baseline(repo: Path, work_root: Path) -> dict:
    total = run(["git", "rev-list", "--count", "HEAD"], cwd=repo).stdout.strip()
    head = run(["git", "log", "-1", "--format=%H %ci %s"], cwd=repo).stdout.strip()
    work_root.mkdir(parents=True, exist_ok=True)
    (work_root / "commit_count_before.txt").write_text(total + "\n")
    (work_root / "head_before.txt").write_text(head + "\n")
    return {"commits_before": int(total), "head_before": head}


def scan_pre(source: Path, rulepack: Path, out: Path, *, fast: bool = False) -> int:
    """Read-only pre-scan. Returns the finding count.

    `repo-sanitizer scan` exits non-zero simply to signal "findings exist", which
    is the normal case for any real repo, so a written report counts as success.
    """
    out.mkdir(parents=True, exist_ok=True)
    cmd = [
        "repo-sanitizer",
        "scan",
        str(source),
        "--rulepack",
        str(rulepack),
        "--out",
        str(out),
        *_sanitizer_fast_args(fast),
    ]
    report = out / "artifacts" / "scan_report_pre.json"
    try:
        run(cmd)
    except RuntimeError:
        if not report.is_file():
            raise
    if not report.is_file():
        return 0
    try:
        return len(json.loads(report.read_text()))
    except (OSError, json.JSONDecodeError):
        return 0


def sanitize(source: Path, rulepack: Path, out: Path, *, fast: bool = False) -> list[str]:
    """Run Pass-1. Returns the brand-worklist gates that still fail (empty = fully clean).

    A brand-only gate failure is expected and resolved by Pass-2/Pass-3; anything
    else re-raises.
    """
    out.mkdir(parents=True, exist_ok=True)
    gate_args = ["--no-gate"] if fast else ["--gate"]
    cmd = [
        "repo-sanitizer",
        "sanitize",
        str(source),
        "--rulepack",
        str(rulepack),
        "--out",
        str(out),
        *gate_args,
        *_sanitizer_fast_args(fast),
    ]
    try:
        run(cmd)
    except RuntimeError:
        result = load_result_json(out)
        failing = failing_gates(result)
        bundle = out / "output" / "sanitized.bundle"
        if not failing or (failing - BRAND_WORKLIST_GATES) or not bundle.is_file():
            raise
        return sorted(failing)
    return []


# Brand/org findings are a Pass-2 worklist by design: Pass-1 never auto-rewrites a
# brand, so these gates fail until the brand map is applied (Pass-3 apply-map).
# Any OTHER failing gate is a hard stop.
BRAND_WORKLIST_GATES = frozenset(
    {"ORG_NAME", "BRAND_IDENTIFIER", "BRAND_PATH", "PACKAGE_NAMESPACE"}
)

# Generic descriptors dropped when reducing a flagged span to the brand token
# ("AcmePay Payments Platform" -> "AcmePay").
BRAND_STOPWORDS = frozenset(
    {
        "the", "and", "of", "for", "app", "api", "sdk", "web", "www", "inc", "llc",
        "ltd", "limited", "corp", "corporation", "company", "co", "group", "holding",
        "holdings", "gmbh", "pvt", "private", "plc", "sa", "bv", "ag", "oy", "ab",
        "payments", "payment", "platform", "service", "services", "solution",
        "solutions", "system", "systems", "software", "technologies", "technology",
        "tech", "labs", "lab", "studio", "digital", "media", "team", "project",
        "product", "products", "cloud", "data", "analytics", "engineering",
        "internal", "global", "online", "mobile", "backend", "frontend", "server",
        "client", "portal", "dashboard", "core", "common", "shared", "main",
    }
)

# Any-script word of 3+ chars (Cyrillic brand forms must match too).
_BRAND_TOKEN = re.compile(r"[^\W\d_][^\W_]{2,}")


def failing_gates(result: dict) -> set[str]:
    """Blocking gates that did not pass."""
    return {
        name
        for name, gate in (result.get("gates") or {}).items()
        if not gate.get("passed", True) and gate.get("blocking", True)
    }


# Machine names, OS words and account names that the Pass-1 worklist picks up from
# author identities / hostnames. As global case-insensitive substring rules they
# rewrite ordinary code (`com`, `test`, `user`, `new`) and are not brands.
NOISE_TERMS = frozenset(
    {
        "com", "org", "net", "io", "www", "test", "tests", "testing", "user", "users",
        "admin", "administrator", "administrators", "root", "host", "localhost", "local",
        "new", "non", "pro", "mac", "macbook", "imac", "laptop", "latitude", "lenovo",
        "thinkpad", "ubuntu", "machine", "virtual", "compute", "side", "apple", "apples",
        "exclusively", "default", "demo", "sample", "example", "dev", "prod", "stage",
        "staging", "build", "master", "main", "windows", "linux", "desktop", "server",
    }
)
MIN_WORKLIST_LEN = 4


def _collides_with_pseudonyms(term: str, terms: list[str]) -> bool:
    """A term that occurs inside `ANON_ORG_<hash>` (or any other pseudonym) would match
    its own replacement, so apply-map's re-check can never pass (`non` in `ANON_ORG`)."""
    t = term.lower()
    return (
        any(t in brand_pseudonym(o).lower() or t in person_pseudonym(o).lower() for o in terms)
        or t in "anon_org_" or t in "anon_per_"
    )


def brand_worklist_terms(
    sanitized_out: Path,
    extra_terms: tuple[str, ...] = (),
    *,
    seeds: tuple[str, ...] = (),
    auto_seeds: tuple[str, ...] = (),
    person_seeds: tuple[str, ...] = (),
    use_worklist: bool = True,
) -> list[str]:
    """Brand terms to map.

    * `seeds` — company names / domain labels the user (or the author-email derivation)
      supplied: taken VERBATIM (never split on `.`), exempt from the noise filter.
    * `auto_seeds` — company terms the pipeline derived (author-email domains, copyright
      entities): verbatim, but plain dictionary words are dropped.
    * Pass-1 worklist findings + `extra_terms` — tokenised, then filtered: stopwords,
      machine/account noise, terms < 4 chars, and anything that would match inside a
      pseudonym. `use_worklist=False` (fast mode) skips the findings altogether.
    """
    report = sanitized_out / "artifacts" / "scan_report_post.json"
    work = sanitized_out / "work"
    spans: list[str] = []

    if use_worklist and report.is_file():
        try:
            findings = json.loads(report.read_text())
        except (OSError, json.JSONDecodeError):
            findings = []
        for finding in findings if isinstance(findings, list) else []:
            if finding.get("category") not in {"ORG_NAME", "BRAND", "CODENAME", "CLIENT"}:
                continue
            text = _resolve_span(work, finding)
            if text:
                spans.append(text)

    terms: dict[str, str] = {}                      # lower-case key -> first spelling
    for seed in seeds:
        seed = seed.strip()
        if seed:
            terms.setdefault(seed.lower(), seed)
    for seed in auto_seeds:                         # derived company terms: no plain words
        seed = seed.strip()
        if seed and not is_dictionary_word(seed):
            terms.setdefault(seed.lower(), seed)
    for p in person_seeds:                          # git author names: verbatim, after the company
        p = p.strip()
        if p:
            terms.setdefault(p.lower(), p)
    for raw in ([*spans, *extra_terms] if use_worklist else list(extra_terms)):
        for token in _BRAND_TOKEN.findall(raw):
            low = token.lower()
            if (low in BRAND_STOPWORDS or low in NOISE_TERMS or len(token) < MIN_WORKLIST_LEN
                    or is_dictionary_word(token)):
                continue
            terms.setdefault(low, token)
    # Rows are case-insensitive, so `Snapdeal`/`snapdeal` is ONE row (two rows collide).
    out = list(terms.values())
    out = [t for t in out if not _collides_with_pseudonyms(t, out)]
    return sorted(out, key=lambda t: (-len(t), t.lower()))


def _resolve_span(work: Path, finding: dict) -> str:
    """Recover the literal text a finding points at (offsets are line-relative)."""
    rel = finding.get("file_path")
    start, end = finding.get("offset_start"), finding.get("offset_end")
    if not rel or start is None or end is None:
        return ""
    path = work / rel
    if not path.is_file():
        return ""
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return ""
    line_no = finding.get("line") or 1
    if 1 <= line_no <= len(lines):
        candidate = lines[line_no - 1][start:end]
        if candidate.strip():
            return candidate.strip()
    return ""


def brand_pseudonym(term: str) -> str:
    salt = os.environ.get("REPO_SANITIZER_SALT", "")
    digest = hashlib.sha256(f"{salt}:org:{term.lower()}".encode()).hexdigest()[:12]
    return f"ANON_ORG_{digest}"


def person_pseudonym(term: str) -> str:
    salt = os.environ.get("REPO_SANITIZER_SALT", "")
    digest = hashlib.sha256(f"{salt}:per:{term.lower()}".encode()).hexdigest()[:12]
    return f"ANON_PER_{digest}"


# Words that are never a company or person by themselves. Global substring rules built from
# them corrupt code (`compute` -> computeIfAbsent, `unicode`). Used for terms the pipeline
# DERIVED (NER worklist, author-email domains); never for terms the user passed.
TECH_WORDS = frozenset(
    {
        "compute", "computer", "unicode", "ascii", "utf", "json", "yaml", "http", "https", "html",
        "script", "string", "integer", "number", "boolean", "object", "array", "class", "method",
        "function", "module", "package", "import", "export", "public", "private", "static", "final",
        "abstract", "interface", "service", "controller", "manager", "handler", "helper", "utils",
        "util", "config", "configuration", "context", "session", "request", "response", "client",
        "server", "socket", "thread", "worker", "queue", "cache", "cluster", "node", "kafka", "redis",
        "mysql", "mongo", "oracle", "spring", "apache", "google", "amazon", "microsoft", "linux",
        "android", "java", "python", "kotlin", "swift", "scala", "groovy", "maven", "gradle", "docker",
        "kubernetes", "jenkins", "github", "gitlab", "bitbucket", "atlassian", "jira", "slack",
        "notification", "engine", "pipeline", "scheduler",
    }
)
_DICT_PATHS = ("/usr/share/dict/words", "/usr/dict/words")
_ENGLISH: frozenset[str] | None = None


def english_words() -> frozenset[str]:
    """Lower-case English dictionary (system word list when present) plus TECH_WORDS."""
    global _ENGLISH
    if _ENGLISH is None:
        words: set[str] = set(TECH_WORDS) | set(COMMON_WORDS) | set(NOISE_TERMS) | set(BRAND_STOPWORDS)
        for p in _DICT_PATHS:
            try:
                # Only all-lower-case entries: capitalised ones are proper names (Hans, Rahul).
                words |= {w.strip() for w in Path(p).read_text(errors="replace").split() if w.islower()}
                break
            except OSError:
                continue
        _ENGLISH = frozenset(words)
    return _ENGLISH


def is_dictionary_word(term: str) -> bool:
    t = term.strip().lower()
    return bool(re.fullmatch(r"[a-z]+", t)) and t in english_words()


def boundary_pattern(term: str) -> str:
    """Case-insensitive whole-token match: `Rahul` matches `Rahul,` `rahul_x` `/Rahul/` but
    not `Rahulnagar` or `computeIfAbsent`-style substrings."""
    return r"(?i)(?<![A-Za-z0-9])" + re.escape(term) + r"(?![A-Za-z0-9])"


def camel_pattern(term: str) -> str:
    """Whole token (any case) as in `boundary_pattern`, plus the name as a camelCase part:
    `ReportUtilJane`, `janeUtils`, `getJaneData`. Only for names the operator supplied:
    automatically found terms stay whole-token, since a camelCase match on a common word
    (`compute` in `computeIfAbsent`) breaks code."""
    low = term.lower()
    if not re.fullmatch(r"[a-z]{3,}", low):
        return boundary_pattern(term)
    cap = re.escape(low[0].upper() + low[1:])
    first = f"[{low[0]}{low[0].upper()}]" + re.escape(low[1:])
    return (
        rf"(?<![A-Za-z0-9])(?i:{re.escape(low)})(?![A-Za-z0-9])"   # whole token, any case
        rf"|(?<=[a-z0-9]){cap}(?![a-z])"                            # ...Util|Jane|, getJane|Data
        rf"|(?<![A-Za-z0-9]){first}(?=[A-Z0-9_])"                   # jane|Utils, Jane|Util
    )


def write_brand_map(terms: list[str], work_root: Path, person: frozenset[str] = frozenset(),
                    literal: frozenset[str] = frozenset(), camel: frozenset[str] = frozenset()) -> Path:
    """Pass-2: deterministic brand map. Terms whose lower-case form is in `literal` (company
    names and domains: they must also be caught inside identifiers like `AcmeUtils`) are
    case-insensitive substring rows; every other term (people, NER finds) matches whole
    tokens only. Terms in `person` map to ANON_PER_<hash>, the rest to ANON_ORG_<hash>."""
    work_root.mkdir(parents=True, exist_ok=True)
    rows = []
    for term in terms:
        is_lit = term.lower() in literal
        rows.append(
            {
                "pattern": term if is_lit else (camel_pattern(term) if term.lower() in camel
                                                 else boundary_pattern(term)),
                "replacement": person_pseudonym(term) if term.lower() in person else brand_pseudonym(term),
                "is_regex": not is_lit,
                "preserve_case": False,
            }
        )
    path = work_root / "brand_map.json"
    path.write_text(json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def apply_brand_map(sanitized_out: Path, brand_map: Path, out: Path) -> Path:
    """Pass-3: rewrite mapped brands across all history and re-bundle."""
    out.mkdir(parents=True, exist_ok=True)
    run(
        [
            "repo-sanitizer",
            "apply-map",
            str(sanitized_out / "work"),
            "--brand-map",
            str(brand_map),
            "--out",
            str(out),
        ]
    )
    bundle = out / "output" / "sanitized.bundle"
    if not bundle.is_file():
        raise RuntimeError(f"apply-map did not produce a bundle: {bundle}")
    return bundle


def materialize_clean(bundle: Path, clean: Path) -> None:
    if clean.exists():
        shutil.rmtree(clean)
    run(
        ["git", "clone", str(bundle), str(clean)],
        env={"GIT_LFS_SKIP_SMUDGE": "1"},
    )


def load_result_json(sanitized_out: Path) -> dict:
    path = sanitized_out / "artifacts" / "result.json"
    if not path.is_file():
        return {}
    return json.loads(path.read_text())


def assert_no_secrets(clean: Path, work_root: Path) -> int:
    """Fail if gitleaks finds a real secret in the deliverable. Returns hits ignored.

    An independent second opinion on the sanitizer's own gates, and cheap enough
    (~0.2s) to run unconditionally before packaging.

    The sanitizer's placeholders are high-entropy, so gitleaks reports every one
    as a generic-api-key. Those are filtered out by value, which means the scan
    must run unredacted; the raw report is deleted immediately afterwards so only
    a redacted summary is kept on disk.
    """
    clean = clean.resolve()
    work_root.mkdir(parents=True, exist_ok=True)
    raw = work_root / "gitleaks.raw.json"
    proc = subprocess.run(
        [
            "gitleaks",
            "detect",
            "--source",
            str(clean),
            "--report-path",
            str(raw),
            "--exit-code",
            "0",
        ],
        capture_output=True,
        text=True,
    )
    log = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0:
        raw.unlink(missing_ok=True)
        raise RuntimeError(f"gitleaks could not scan {clean} ({proc.returncode}): {log}")

    try:
        findings = json.loads(raw.read_text()) if raw.is_file() else []
    except json.JSONDecodeError as exc:
        raw.unlink(missing_ok=True)
        raise RuntimeError(f"gitleaks wrote an unreadable report: {exc}") from exc
    finally:
        raw.unlink(missing_ok=True)

    real = [f for f in findings if not PLACEHOLDER_SECRET.fullmatch(f.get("Secret", "").strip())]
    # Location only — never persist or surface the matched secret itself.
    summary = [
        {"rule": f.get("RuleID"), "file": f.get("File"), "line": f.get("StartLine")} for f in real
    ]
    (work_root / "gitleaks.json").write_text(json.dumps(summary, indent=2) + "\n")
    (work_root / "gitleaks.log").write_text(log, encoding="utf-8")

    ignored = len(findings) - len(real)
    if real:
        where = ", ".join(f"{s['rule']} @ {s['file']}:{s['line']}" for s in summary[:5])
        raise RuntimeError(
            f"gitleaks found {len(real)} real secret(s) in the deliverable: {where}"
            f"{' ...' if len(real) > 5 else ''}"
        )
    return ignored


def residual_scan(clean: Path, rules: Path, *, per_rule_cap: int = 25) -> dict:
    """Re-apply the rulepack's patterns to the FINISHED tree and history head: anything
    that still matches is a miss. Report-only (never blocks) and value-free: just
    rule, file and line, so the report itself carries no PII."""
    import yaml

    pats = yaml.safe_load((rules / "regex" / "pii_patterns.yaml").read_text())["patterns"]
    compiled = []
    for p in pats:
        try:
            compiled.append((p["name"], re.compile(p["pattern"], re.M)))
        except re.error:
            continue
    skip = ("REDACTED_", "ANON_ORG_", "ANON_PER_", "example.invalid", "203.0.113.", "2001:db8")
    counts: dict[str, int] = {}
    samples: dict[str, list[dict]] = {}
    files = run(["git", "ls-files", "-z"], cwd=clean).stdout.split("\0")
    for rel in filter(None, files):
        path = clean / rel
        try:
            if not path.is_file() or path.is_symlink():
                continue
            raw = path.read_bytes()
            if b"\0" in raw[:8192]:
                continue
            text = raw.decode("utf-8", "replace")
        except OSError:
            continue
        for name, rx in compiled:
            for m in rx.finditer(text):
                val = m.group(1) if (m.groups() and m.group(1)) else m.group()
                if any(k in val for k in skip) or name in {"credit_card"}:
                    continue
                counts[name] = counts.get(name, 0) + 1
                lst = samples.setdefault(name, [])
                if len(lst) < per_rule_cap:
                    lst.append({"file": rel, "line": text.count("\n", 0, m.start()) + 1})
    leftover_binaries = binary_blob_ids(clean, images=True)
    if leftover_binaries:
        counts["binary_blob_in_history"] = len(leftover_binaries)
        samples["binary_blob_in_history"] = [{"blob": b} for b in leftover_binaries[:per_rule_cap]]
    return {"total": sum(counts.values()), "by_rule": dict(sorted(counts.items(), key=lambda kv: -kv[1])), "samples": samples}


# ── Code-safety gate (Gate 3) ─────────────────────────────────────────────────
# The engine rewrites history by applying regexes to raw blob bytes, with no idea of the
# language: a match in CODE position (`errors.New` -> `REDACTED_x`, `await` -> a mask)
# breaks compilation. This gate parses every code file with ast-grep (tree-sitter) and
# fails the package step when (a) a HEAD file that parsed cleanly before scrubbing has a
# syntax error after it, or (b) any of the pipeline's placeholder tokens, in HEAD or any
# blob of the rewritten history, sits outside string content or a comment.
CODE_LANGUAGES = {
    ".go": "go", ".rs": "rust", ".py": "python", ".pyi": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".rb": "ruby", ".php": "php",
    ".cs": "csharp", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
    ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp", ".swift": "swift", ".scala": "scala",
    ".sc": "scala", ".lua": "lua", ".sh": "bash", ".bash": "bash",
}
# Leaf kinds whose whole text is literal content or a comment (a placeholder there is
# data, never code). Kinds a grammar lacks raise RuntimeError and are skipped.
_CONTENT_KINDS = (
    "comment", "line_comment", "block_comment", "multiline_comment", "doc_comment", "comment_content",
    "string_content", "string_fragment", "interpreted_string_literal_content",
    "raw_string_literal_content", "raw_string_content", "string_literal_content",
    "multiline_string_fragment", "line_str_text", "multi_line_str_text", "jsx_text",
    "heredoc_content", "escape_sequence",
)
# Whole string literals: allowed minus their code children (interpolations), so grammars
# without a content leaf kind (Scala, C# verbatim, Bash single quotes) are still covered.
_LITERAL_KINDS = (
    "string", "string_literal", "raw_string", "raw_string_literal", "verbatim_string_literal",
    "interpreted_string_literal", "template_string", "encapsed_string", "line_string_literal",
    "multi_line_string_literal", "interpolated_string", "heredoc_body", "nowdoc_body",
    "character_literal", "char_literal",
)
_IDENTIFIER_KINDS = ("constant", "name", "simple_identifier")
# Shell: an unquoted argument / assignment value is a literal word (data), so a mask there
# cannot break syntax. The command name itself stays code.
_DATA_WORD_KINDS = {"bash": ("word",)}
_CODE_WORD_PARENTS = ("command_name",)
# The pipeline's own tokens (engine masks, brand/person pseudonyms, pseudonymous emails and
# hosts). Group names say which class a hit is; the report never carries the token itself.
PLACEHOLDER_TOKEN = re.compile(
    r"(?P<email>(?:user|author)_[0-9a-f]{12}@example\.invalid)"
    r"|(?P<host>[0-9a-f]{8,}\.example\.invalid)"
    r"|(?P<anon>ANON_(?:PER|ORG)_[0-9a-f]{12})"
    r"|(?P<redacted>REDACTED_(?:[A-Z0-9_]+_)?[0-9a-f]{12}|REDACTED_[0-9a-f]{6,}|TERM_[0-9a-f]{12})"
)
# A brand/person pseudonym inside an identifier is a deliberate, repo-wide rename ONLY when the
# run's brand map produced it (`AcmeUtils` -> `ANON_ORG_<h>Utils`, Gate 2b): reported, not
# failed. Any other ANON_* in code (e.g. an engine NER person literal that renamed a function)
# fails, as does every other placeholder outside string content / comments.


def brand_map_replacements(brand_map: Path | None) -> frozenset[str]:
    """The `replacement` tokens of the run's brand_map.json (write_brand_map); empty when the
    run had no brand pass (fast mode without terms)."""
    if brand_map is None or not brand_map.is_file():
        return frozenset()
    rows = json.loads(brand_map.read_text(encoding="utf-8"))
    return frozenset(r["replacement"] for r in rows if isinstance(r, dict) and r.get("replacement"))


def _sg_root(text: str, lang: str):
    try:
        from ast_grep_py import SgRoot
    except ImportError as exc:  # fail closed: the gate cannot run without the parser
        raise RuntimeError("ast-grep-py is required for the code-safety gate: pip install -r requirements.txt") from exc
    return SgRoot(text, lang).root()


def _find_kind(root, kind: str) -> list:
    try:
        return root.find_all(kind=kind)
    except RuntimeError:  # this grammar has no such kind
        return []


def code_language(path: str) -> str | None:
    return CODE_LANGUAGES.get(os.path.splitext(path)[1].lower())


def _allowed_spans(root, lang: str = "") -> list[tuple[int, int]]:
    """Character spans of string content and comments (and shell argument words)."""
    spans = []
    for kind in _DATA_WORD_KINDS.get(lang, ()):
        for n in _find_kind(root, kind):
            parent = n.parent()
            if parent is None or parent.kind() not in _CODE_WORD_PARENTS:
                r = n.range()
                spans.append((r.start.index, r.end.index))
    for kind in _CONTENT_KINDS:
        for n in _find_kind(root, kind):
            r = n.range()
            spans.append((r.start.index, r.end.index))
    for kind in _LITERAL_KINDS:
        for n in _find_kind(root, kind):
            r = n.range()
            start, end = r.start.index, r.end.index
            cuts = sorted(
                (c.range().start.index, c.range().end.index) for c in n.named_children()
                if c.kind() not in _CONTENT_KINDS
            )
            for cs, ce in cuts:
                if cs > start:
                    spans.append((start, cs))
                start = max(start, ce)
            if end > start:
                spans.append((start, end))
    return spans


def _node_at(root, start: int, end: int):
    """Deepest node covering [start, end)."""
    node = root
    while True:
        for c in node.children():
            r = c.range()
            if r.start.index <= start and end <= r.end.index:
                node = c
                break
        else:
            return node


def _first_error_line(root) -> int | None:
    err = root.find(kind="ERROR")
    return err.range().start.line + 1 if err is not None else None


def placeholder_findings(text: str, lang: str, renames: frozenset[str] = frozenset()) -> list[dict]:
    """Every placeholder token in `text` that is not wholly inside string content or a
    comment: [{"class", "line", "node", "rename"}] (value-free). `rename` is True only for an
    ANON_* token inside an identifier node that is one of `renames` (the brand map's tokens)."""
    hits = list(PLACEHOLDER_TOKEN.finditer(text))
    if not hits:
        return []
    root = _sg_root(text, lang)
    spans = _allowed_spans(root, lang)
    out = []
    for m in hits:
        s, e = m.start(), m.end()
        if any(a <= s and e <= b for a, b in spans):
            continue
        node = _node_at(root, s, e)
        kind = node.kind()
        in_error = kind == "ERROR" or any(a.kind() == "ERROR" for a in node.ancestors())
        # tree-sitter recovers around a mask that replaced a keyword (`const t = <mask> gen(u)`):
        # the mask parses as an identifier and the ERROR lands on a sibling, so look there too.
        parent = node.parent()
        in_error = in_error or (parent is not None and parent.find(kind="ERROR") is not None)
        rename = (m.lastgroup == "anon" and not in_error and m.group() in renames
                  and ("identifier" in kind or kind in _IDENTIFIER_KINDS))
        out.append({"class": m.lastgroup, "line": text.count("\n", 0, s) + 1, "node": kind, "rename": rename})
    return out


def _git_lines(repo: Path, *args: str) -> list[str]:
    return run(["git", *args], cwd=repo).stdout.splitlines()


def _head_files(repo: Path) -> dict[str, str]:
    """path -> blob sha for every regular file at HEAD (symlinks and submodules skipped)."""
    out = run(["git", "ls-tree", "-r", "-z", "HEAD"], cwd=repo).stdout
    files = {}
    for rec in filter(None, out.split("\0")):
        meta, _, path = rec.partition("\t")
        mode, typ, sha = meta.split()
        if typ == "blob" and mode in ("100644", "100755"):
            files[path] = sha
    return files


class _BlobReader:
    """One `git cat-file --batch` process for many blobs."""

    def __init__(self, repo: Path):
        self.proc = subprocess.Popen(["git", "cat-file", "--batch"], cwd=str(repo),
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def text(self, sha: str) -> str | None:
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(sha.encode() + b"\n")
        self.proc.stdin.flush()
        header = self.proc.stdout.readline().split()
        if len(header) < 3 or header[1] != b"blob":
            return None
        data = self.proc.stdout.read(int(header[2]))
        self.proc.stdout.read(1)
        if b"\0" in data[:8192]:
            return None
        return data.decode("utf-8", "replace")

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.wait()


def _history_code_blobs(repo: Path) -> dict[str, str]:
    """blob sha -> a path it appears under, for every code-language blob in any commit."""
    listing = subprocess.run(["git", "rev-list", "--objects", "--all"], cwd=str(repo),
                             capture_output=True, check=True).stdout
    check = subprocess.run(
        ["git", "cat-file", "--batch-check=%(objectname) %(objecttype) %(rest)"],
        cwd=str(repo), input=listing, capture_output=True, check=True,
    ).stdout.decode("utf-8", "replace")
    blobs: dict[str, str] = {}
    for line in check.splitlines():
        parts = line.split(" ", 2)
        if len(parts) == 3 and parts[1] == "blob" and code_language(parts[2]):
            blobs.setdefault(parts[0], parts[2])
    return blobs


def _prune_matcher(prune_globs) -> callable:
    from fnmatch import fnmatch

    globs = [g for g in (prune_globs or []) if not g.startswith("re:")]
    regexes = [re.compile(g[3:]) for g in (prune_globs or []) if g.startswith("re:")]
    return lambda p: any(fnmatch(p, g) for g in globs) or any(r.search(p) for r in regexes)


def code_safety_check(source: Path, clean: Path, prune_globs=None, *,
                      expected_source_head: str | None = None, brand_map: Path | None = None,
                      sample_cap: int = 200) -> dict:
    """Gate 3 code-safety report (value-free: rule, file, line, blob, node kind).

    (a) parse_regression — HEAD code file parsed without ERROR nodes in `source` (the
        pruned original) but has one in `clean`.
    (b) placeholder_in_code — a placeholder token outside string content / comments, in
        HEAD or in any unique blob of the rewritten history. Exception, reported as
        `identifier_renames`: a `brand_map` replacement token inside an identifier.
    (c) missing_code_files — report only: code files in source HEAD, absent from clean
        HEAD and not covered by `prune_globs`.
    `failures` lists (a) and (b); the caller fails the gate when it is non-empty."""
    source, clean = source.resolve(), clean.resolve()
    rename_tokens = brand_map_replacements(brand_map)
    failures: list[dict] = []
    renames: list[dict] = []
    source_head = run(["git", "rev-parse", "HEAD"], cwd=source).stdout.strip()
    if expected_source_head and source_head != expected_source_head:
        failures.append({"rule": "source_changed", "file": None, "line": None})

    src_files, cln_files = _head_files(source), _head_files(clean)
    src_reader, cln_reader = _BlobReader(source), _BlobReader(clean)
    langs: dict[str, int] = {}
    parsed = 0
    try:
        # (a) parse regression at HEAD
        for path, sha in sorted(cln_files.items()):
            lang = code_language(path)
            if not lang or path not in src_files:
                continue
            langs[lang] = langs.get(lang, 0) + 1
            if src_files[path] == sha:
                continue  # unchanged blob: cannot have regressed
            after = cln_reader.text(sha)
            before = src_reader.text(src_files[path])
            if after is None or before is None:
                continue
            parsed += 1
            err = _first_error_line(_sg_root(after, lang))
            if err is not None and _first_error_line(_sg_root(before, lang)) is None:
                failures.append({"rule": "parse_regression", "file": path, "line": err})

        # (b) placeholder placement over HEAD + every unique blob in history
        blobs = _history_code_blobs(clean)
        for path, sha in cln_files.items():
            if code_language(path):
                blobs[sha] = path  # prefer the HEAD path in the report
        cache: dict[tuple[str, str], list[dict]] = {}
        for sha, path in sorted(blobs.items(), key=lambda kv: kv[1]):
            lang = code_language(path)
            key = (sha, lang)
            if key not in cache:
                text = cln_reader.text(sha)
                cache[key] = placeholder_findings(text, lang, rename_tokens) if text is not None else []
            for f in cache[key]:
                rec = {"rule": "placeholder_in_code", "file": path, "line": f["line"], "blob": sha[:12],
                       "token_class": f["class"], "node": f["node"]}
                if f["rename"]:
                    renames.append(rec)
                else:
                    failures.append(rec)
    finally:
        src_reader.close()
        cln_reader.close()

    # (c) code files that disappeared (deny globs / path renames), report only
    pruned = _prune_matcher(prune_globs)
    missing = sorted(p for p in src_files if code_language(p) and p not in cln_files and not pruned(p))

    by_rule: dict[str, int] = {}
    for f in failures:
        by_rule[f["rule"]] = by_rule.get(f["rule"], 0) + 1
    return {
        "passed": not failures,
        "failure_count": len(failures),
        "by_rule": by_rule,
        "failures": failures[:sample_cap],
        "identifier_renames": {"count": len(renames), "samples": renames[:sample_cap]},
        "missing_code_files": {"count": len(missing), "files": missing[:sample_cap]},
        "head_code_files": sum(langs.values()),
        "head_files_reparsed": parsed,
        "history_code_blobs": len(blobs),
        "languages": dict(sorted(langs.items())),
        "source_head": source_head,
    }


def delivery_code_safety(report: dict) -> dict:
    """The CODE_SAFETY.json that ships in the zip. Missing-file paths come from the
    ORIGINAL tree (they can name the company), so only their count and extensions ship."""
    out = {k: v for k, v in report.items() if k not in ("missing_code_files", "source_head")}
    files = report.get("missing_code_files", {}).get("files", [])
    exts: dict[str, int] = {}
    for f in files:
        e = os.path.splitext(f)[1].lower() or "(none)"
        exts[e] = exts.get(e, 0) + 1
    out["missing_code_files"] = {"count": report.get("missing_code_files", {}).get("count", 0), "by_extension": exts}
    return out


def _tool_commit() -> str:
    try:
        return run(["git", "rev-parse", "--short", "HEAD"], cwd=Path(__file__).resolve().parents[1]).stdout.strip()
    except Exception:  # noqa: BLE001 - not a git checkout (installed copy)
        return "unknown"


def _code_digest() -> str:
    """Hash of the pipeline's own scripts, so a run from a copy that is not a git checkout
    (tool_commit "unknown") still identifies the code that produced it."""
    h = hashlib.sha256()
    for f in sorted(Path(__file__).resolve().parent.glob("*.py")):
        h.update(f.name.encode() + b"\0" + hashlib.sha256(f.read_bytes()).digest())
    return h.hexdigest()[:16]


def delivery_terms(state: dict) -> list[str]:
    """Every real value the run was told to hide: these must never appear in anything that
    ships (zip name, the manifest inside the zip)."""
    auto = [t for t in state.get("auto_brand_terms", []) if not is_dictionary_word(t)]
    return [t for t in (*state.get("company_terms", []), *state.get("person_terms", []), *auto)
            if len(t.strip()) >= 3]


def check_zip_name(zip_name: str, terms: list[str]) -> None:
    low = zip_name.lower()
    hits = sorted({t for t in terms if t.lower() in low})
    if hits:
        raise RuntimeError(
            f"Zip name {zip_name!r} contains {len(hits)} term(s) the run redacts. "
            "Give a neutral name with --zip-name."
        )


def delivery_manifest(manifest: dict) -> dict:
    """The copy of MANIFEST.json that ships inside the zip: no source path, repo slug or run
    option values (company terms, people, address ranges, prune paths), only their counts.
    The full manifest stays beside the zip, outside the delivery."""
    out = {k: v for k, v in manifest.items() if k not in ("repo_slug", "source", "options")}
    opts = manifest.get("options") or {}
    out["options"] = {k: (len(v) if isinstance(v, list) else v) for k, v in opts.items()}
    return out


def _tree_digest(root: Path) -> str:
    h = hashlib.sha256()
    for f in sorted(p for p in root.rglob("*") if p.is_file()):
        h.update(str(f.relative_to(root)).encode() + b"\0" + hashlib.sha256(f.read_bytes()).digest())
    return h.hexdigest()[:16]


# POSIX ERE (git grep -E): brand/person pseudonyms, redaction placeholders, pseudonymous emails.
REDACTION_TOKEN = r"ANON_(ORG|PER)_[0-9a-f]{12}|REDACTED_[A-Za-z0-9_]{6,}|[a-z]+_[0-9a-f]{12}@example\.invalid"


def redaction_token_count(repo: Path) -> int:
    """Lines at HEAD plus commit messages that carry this pipeline's own tokens. A source
    with many of them is an earlier OUTPUT: re-scrubbing it cannot undo the first run's
    replacements, so the run must start from the original repository."""
    def git(*a: str) -> str:  # exit 1 = no match, 128 = no HEAD: both mean "none"
        return subprocess.run(["git", *a], cwd=repo, capture_output=True, text=True).stdout

    out = git("grep", "-I", "-c", "-E", REDACTION_TOKEN, "HEAD")
    n = sum(int(l.rsplit(":", 1)[1]) for l in out.splitlines() if l.rsplit(":", 1)[-1].isdigit())
    return n + len(git("log", "--all", "-E", f"--grep={REDACTION_TOKEN}", "--format=%H").split())


def delivery_identity(clean: Path) -> dict:
    """What makes two deliveries the same: HEAD commit, HEAD tree and the object set."""
    objs = run(["git", "cat-file", "--batch-all-objects", "--batch-check=%(objectname)"], cwd=clean).stdout.split()
    return {
        "head_commit": run(["git", "rev-parse", "HEAD"], cwd=clean).stdout.strip(),
        "head_tree": run(["git", "rev-parse", "HEAD^{tree}"], cwd=clean).stdout.strip(),
        "objects": len(objs),
        "objects_sha256": hashlib.sha256("\n".join(sorted(objs)).encode()).hexdigest()[:16],
    }


def check_not_redelivery(identity: dict, previous_manifest: Path) -> None:
    """Refuse to package output identical to an earlier delivery: a 're-delivery' that is the
    same commit and objects means the fixes were never run on this repo."""
    prev = json.loads(previous_manifest.read_text()).get("identity") or {}
    same = [k for k in ("head_commit", "head_tree", "objects_sha256") if prev.get(k) and prev.get(k) == identity.get(k)]
    if same:
        raise RuntimeError(
            f"This output is identical to the delivery in {previous_manifest} ({', '.join(same)} match). "
            "Re-run the pipeline from the original source before delivering again."
        )


def package_deliverable(work_root: Path, repo_slug: str, residual: dict | None = None,
                        previous_manifest: Path | None = None, rulepack: Path | None = None,
                        zip_name: str | None = None, code_safety: dict | None = None) -> Path:
    """Zip `clean/` with MANIFEST.json (value-free copy), RESIDUAL.json, gitleaks.json and
    CODE_SAFETY.json inside the zip, so every delivery carries its own evidence without the
    run's terms."""
    work_root = work_root.resolve()
    clean = work_root / "clean"
    state: dict = {}
    state_path = work_root / "run_state.json"
    if state_path.is_file():
        state = json.loads(state_path.read_text())
    zip_name = zip_name or state.get("zip_name") or f"{repo_slug}_sanitized.zip"
    if not zip_name.endswith(".zip"):
        zip_name += ".zip"
    check_zip_name(zip_name, delivery_terms(state))
    zip_path = work_root / zip_name
    if zip_path.exists():
        zip_path.unlink()

    identity = delivery_identity(clean)
    if previous_manifest is not None:
        check_not_redelivery(identity, previous_manifest)

    commits_before = (work_root / "commit_count_before.txt").read_text().strip()
    bundle_sha = load_result_json(work_root / "sanitized").get("bundle_sha256", "unknown")

    manifest = {
        "repo_slug": repo_slug,
        "source": state.get("source", ""),
        "commits_before": int(commits_before) if commits_before.isdigit() else commits_before,
        # History is delivered whole; the count is read back rather than assumed
        # because the sanitizer drops commits that become empty after redaction.
        "commits_delivered": int(
            run(["git", "rev-list", "--count", "HEAD"], cwd=clean).stdout.strip()
        ),
        "identity": identity,
        "tool_commit": _tool_commit(),
        "code_digest": _code_digest(),
        "rulepack_digest": _tree_digest(rulepack) if rulepack and rulepack.is_dir() else None,
        "options": {k: state.get(k) for k in ("fast_mode", "company_terms", "person_terms", "internal_cidrs",
                                               "prune_globs", "keep_images", "author_names") if k in state},
        "pruned_binary_blobs": state.get("pruned_binary_blobs"),
        "sanitizer_bundle_sha256": bundle_sha,
        "secret_scan": "gitleaks.json",
        "residual_scan": (
            {"total": residual["total"], "by_rule": residual["by_rule"], "details": "RESIDUAL.json"}
            if residual is not None else None
        ),
        "code_safety": (
            {"passed": code_safety["passed"], "failure_count": code_safety["failure_count"],
             "by_rule": code_safety["by_rule"],
             "identifier_renames": code_safety["identifier_renames"]["count"],
             "missing_code_files": code_safety["missing_code_files"]["count"],
             "head_code_files": code_safety["head_code_files"],
             "history_code_blobs": code_safety["history_code_blobs"], "details": "CODE_SAFETY.json"}
            if code_safety is not None else None
        ),
        "zip": zip_name,
    }
    # Full manifest (real option values) stays with the operator; the zip gets the value-free one.
    (work_root / "MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n")
    ship = work_root / "_delivery"
    if ship.exists():
        shutil.rmtree(ship)
    ship.mkdir()
    (ship / "MANIFEST.json").write_text(json.dumps(delivery_manifest(manifest), indent=2) + "\n")
    for n in ("RESIDUAL.json", "gitleaks.json"):
        if (work_root / n).is_file():
            shutil.copy2(work_root / n, ship / n)
    if code_safety is not None:
        (ship / "CODE_SAFETY.json").write_text(json.dumps(delivery_code_safety(code_safety), indent=2) + "\n")

    # `dist/` and `build/` are NOT excluded: in many repos they are real source directories
    # (Go `build/` packages, hand-written `dist/` scripts), and anything tracked in git ships.
    excludes = [
        "*/node_modules/*",
        "*/.venv/*",
        "*/vendor/*",
        "*/.next/*",
        "*/__pycache__/*",
    ]
    run(["zip", "-r", str(zip_path), "clean", *[f"-x{pat}" for pat in excludes]], cwd=work_root)
    evidence = [n for n in ("MANIFEST.json", "RESIDUAL.json", "gitleaks.json", "CODE_SAFETY.json")
                if (ship / n).is_file()]
    run(["zip", str(zip_path), *evidence], cwd=ship)
    shutil.rmtree(ship)
    return zip_path
