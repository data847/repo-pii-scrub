# repo-pii-scrub

A gated pipeline for removing PII, secrets and company-identifying data from Git
repositories — including their entire history — and packaging the result for delivery.

It wraps [`repo-sanitizer`](https://github.com/Fermatix/repo-sanitizer) with an
orchestrator, a brand-anonymization pass, an independent secret assertion, and a
reproducible verification harness that proves the pipeline actually redacts what it
claims to.

## Why the gates matter

Scrubbing a repo is not idempotent and not reversible. Each gate writes its state to
`run_state.json`, so a run can be inspected, resumed, or stopped between steps rather
than being one opaque command that either works or silently ships a leak.

| Gate | Command | What it does |
|------|---------|--------------|
| 0 | `init` | Register source, slug, rulepack |
| 1 | `clone` | Clone/copy the source, record baseline commit count |
| 2 | `sanitize` | Pass-1: redact PII/secrets/endpoints, rewrite all history, run gates |
| 2b | `brand-map` | Pass-2 brand map + Pass-3 `apply-map` across all history |
| 3 | `package` | gitleaks assertion, **code-safety gate** (`CODE_SAFETY.json`), zip the deliverable, write `MANIFEST.json` |

Full git history is delivered. The sanitizer's own gates are what decide whether a repo
is clean, so a `sanitize` failure means the rulepack needs a term added — not that the
gate should be bypassed.

## The code-safety gate (Gate 3)

The engine rewrites history by applying regexes to raw blob bytes, with no idea which
bytes are code. A rule that matches in code position replaces code with a placeholder
(`errors.New(...)` → `REDACTED_<h>(...)`, `await` → a mask) and the delivered repo no
longer compiles, while the engine's own (string/comment-zoned) post-check never sees it.
`package` therefore parses the code itself, with ast-grep (tree-sitter), before zipping:

- **(a) parse regression** — every HEAD code file (Go, Rust, Python, JS, TS/TSX, Java,
  Kotlin, Ruby, PHP, C#, C, C++, Swift, Scala, Lua, Bash, by extension) that parsed
  without errors in `source/` (the pruned original, compared by HEAD objects; the gate
  also checks `source/` HEAD is still the commit recorded at `clone`) but has a syntax
  error in `clean/` fails the gate;
- **(b) placeholder placement** — every placeholder token (`REDACTED_…<hex>`,
  `ANON_PER_/ANON_ORG_<hex>`, `<hex>.example.invalid`, `user_/author_<hex>@example.invalid`)
  in HEAD **and in every unique code blob of the rewritten history** must sit inside string
  content or a comment; anywhere else fails the gate. One exception: an `ANON_ORG_/ANON_PER_`
  token inside an identifier (`AcmeUtils` → `ANON_ORG_<h>Utils`) that is a `replacement` in
  the run's `brand_map.json` is a deliberate repo-wide rename, listed under
  `identifier_renames` and not failed. An `ANON_*` token in an identifier that the brand map
  did not produce (e.g. an engine NER person literal renaming a function), or any run with no
  brand map (fast mode without terms), fails;
- **(c) missing code files** (report only) — code files in `source/` HEAD that are gone
  from `clean/` HEAD and not covered by the prune list (a deny glob or rename removed them).

The result is written to `CODE_SAFETY.json` in the run directory (rule, file, line, blob,
node kind — never a value) and summarised in `MANIFEST.json`; the copy inside the zip lists
missing files by extension only, since their paths come from the original tree. Any (a)/(b)
failure stops `package` with nothing zipped. There is no bypass flag: fix the rule that
matched code and re-run from `clone`.

`bash scripts/check_code_safety.sh` runs the pipeline (`--fast`) on a synthetic repo
(`scripts/make_code_safety_fixture.py`, invented values only) and prints PASS/FAIL per
check: the audited code shapes stay byte-identical, secrets in string literals are
redacted in HEAD and history, the gate passes, `config.go`/`settings.py` survive and
`build/` source is in the zip. `python -m pytest tests/` runs the rule and gate unit tests
(git and ast-grep-py only).

### Rule changes that keep code intact

- `config_assignment_secret` masks a value only when it is quoted, a whole config line
  (`KEY: value`, `KEY=value`, with SCREAMING_CASE key, no spaces around `=`, or a value
  with a digit/symbol), or a `--x-token=value` flag; never a call, `ident.member`,
  keyword/type, semver or `$VAR`. The line-start `password = x` rule follows the same
  logic, so `password = request.form[...]`/`getpass()` stay.
- `deny_globs` no longer use `<name>.*` for config names: the engine matches them on the
  basename in every commit, so `**/config.*` deleted `config.go`, `settings.py`,
  `database.py`, `token.go` and `vault_client.go` from all history. They are now one entry per
  config extension (`json yaml yml ini properties toml env conf cfg xml`).
- The zip no longer excludes `dist/` and `build/`: anything tracked in git ships.

## The brand pass (Gate 2b)

Pass-1 deliberately **never rewrites an organization or brand name**. It reports them
as a *Pass-2 worklist*, which means the `ORG_NAME` / `BRAND_*` gates fail on any repo
that mentions its own company — permanently, no matter how many times you re-run.

Gate 2b closes that loop. It resolves each worklist finding back to its literal text,
reduces it to the brand token (dropping generic descriptors, so
`AcmePay Payments Platform` yields `AcmePay`), assigns a deterministic salted
pseudonym (`ANON_ORG_<hash>`), and runs Pass-3 `apply-map` to substitute it in every
blob, commit message and path name.

Terms come from the worklist plus any you pass explicitly:

```bash
python scripts/orchestrator.py brand-map --run-dir $RUN \
  --term AcmePay --term acmepayments --term АкмеПэй
```

Terms are only ever taken from findings and explicit `--term` flags — never derived
from the repo slug, which would map generic words like `repo` or `app` and corrupt
unrelated content.

## Quick start

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
brew install gitleaks                                   # or your package manager

export REPO_SANITIZER_SALT="$(openssl rand -hex 32)"     # never commit this

RUN=outputs/my-scrub
python scripts/orchestrator.py init --run-id my-scrub \
  --repo-slug org__my-repo --source /path/to/repo
python scripts/orchestrator.py clone     --run-dir $RUN
python scripts/orchestrator.py sanitize  --run-dir $RUN --pre-scan
python scripts/orchestrator.py brand-map --run-dir $RUN --term MyCompany
python scripts/orchestrator.py package   --run-dir $RUN
```

## Company names, domains and pruning

Set these once at the start (`init`, or `run_batch.py` flags that pass through to it):

| Flag | Effect |
|------|--------|
| `--company "Acme Corp"` (repeatable) | Redacted wherever it appears in code and git history. Seeds the brand pass, **also in `--fast` mode**. |
| `--domain acme.com` (repeatable) | The domain and its name label (`acme`) are both redacted, so `test.acme.com` and `stage.acme.com` become `test.ANON_ORG_….com`. |
| `--prune GLOB` (repeatable) | Extra path deleted from **all history before redaction**. A trailing `/` means a directory at any depth. |
| `--no-default-prune` | Keep the default prune set. |
| `--keep-images` | Do not prune images (they are pruned by default: logos and screenshots identify the company and show names and hosts). |
| `--person "Jane Doe"` (repeatable) | A person to redact everywhere as a whole word (`Jane`, `/Jane/`, `jane_x`, `dev-jane-fix`, not `Janet`), and as a camelCase part (`ReportUtilJane`, `janeUtils`). For people who appear in the code but never committed: folder names, S3 keys, branch names, notes. |
| `--internal-cidr 11.0.0.0/8` (repeatable) | The company's own address range when it is not RFC 1918 (`/8`, `/16`, `/24`, `/32`). Masked like a private IP, also inside escaped JSON. |
| `--author-names full\|all\|off` | Redact the names of git authors wherever they appear in text, with no NER. `full` (default): `First Last` forms and email handles; `all`: also single first/last names of 5+ letters that are not common words. |
| `--no-auto-domains` | Do not derive brand terms from commit author email domains. |
| `--zip-name NAME` (also on `package`) | Name of the delivered zip (default `<repo-slug>_sanitized.zip`). Packaging refuses a name that contains any company or person term the run redacts. |

`clone --allow-redacted-source` accepts a source that is already the output of a scrub.
Without it, a source carrying this pipeline's own tokens (`ANON_ORG_…`, `ANON_PER_…`,
`REDACTED_…`) is refused: re-running on an output cannot undo the first run's
replacements, so always start from the original repository.

`bash scripts/check_report_fixes.sh` runs the pipeline on a synthetic repo
(`scripts/make_report_fixes_fixture.py`, invented values only) and prints PASS/FAIL for
each of these safeguards: the zip-name refusal, the value-free manifest, the code digest,
the password forms, extension-less office files, camelCase person names, code left
intact, and the refusal of an already-scrubbed source.

By default the company is also derived from author email domains (free-mail,
GitHub/GitLab and `example`/`localhost` domains are ignored).

Every run also ends with a **residual scan**: the finished tree is re-checked against all
the rules, and any archive, compiled or image blob still in history is counted. `package`
puts `MANIFEST.json`, `RESIDUAL.json`, `gitleaks.json` and `CODE_SAFETY.json` **inside the zip**, so every
delivery carries its evidence. The manifest records the HEAD commit, tree and object set,
the tool commit, a digest of the pipeline code, a rulepack digest and the options used.
The copy inside the zip is value-free: no source path or repo slug, and the options are
counts only (how many company terms, people, ranges), so it cannot map a pseudonym back.
The full manifest stays in the run directory, beside the zip; keep it private. Pass the last delivery's
manifest with `package --previous-manifest` and an identical output is refused: a
"re-delivery" with the same objects means the fixes never ran on that repo.

**Default prune set** (removed from every commit, before any scrubbing, in a copy
of the source):

- data dumps: `*.sql *.csv *.tsv *.log *.dump`, and `*.xml` **except build/config XML**
  (`pom.xml`, `build.xml`, `ivy*.xml`, `settings.xml`, `web.xml`, `AndroidManifest.xml`,
  `log4j*/logback*.xml`, Spring/Hibernate/Struts config, Android `res/*/*.xml`), which is
  kept and redacted so the code still builds;
- vendored library directories (`node_modules/ bower_components/ jspm_packages/ vendor/
  third_party/ third-party/ Pods/ Carthage/ site-packages/ .venv/ venv/`) and `*.min.js *.min.css`;
- people lists: `AUTHORS`, `CONTRIBUTORS`, `MAINTAINERS`, `OWNERS`, `.mailmap`;
- compiled artifacts and archives (`*.jar *.war *.ear *.class *.job *.exec *.so *.dll *.zip
  *.tar *.gz *.7z *.apk …`), **plus any blob whose content is an archive or compiled
  code whatever its name** (an extension-less JAR such as `build123@11.0.0.5` is caught by
  its `PK` header). The text scanner never opens these, and a JAR can hold credentials,
  `Built-By:` names and whole company packages;
- office documents and PDFs, also by content: an Excel/Word 97 file (OLE header) or PDF
  with no extension is removed like one with; images (unless `--keep-images`);
- editor, IDE and backup leftovers: `*~ *.swp *.bak *.bkup *.orig .~lock.* ajcore.* .idea/
  .settings/ .svn/ .vscode/ .classpath .project *.iml *.userlibraries`.

Data dumps can hold secrets and PII in shapes no regex covers, so they are dropped
rather than scrubbed.

**Brand map matching.** Company names and domains (given with `--company`/`--domain`,
or derived from author-email domains) are replaced as substrings, so `AcmeUtils` is
caught. Everything else (people, NER finds) matches whole words only, and derived terms
that are plain dictionary or programming words (`compute`, `unicode`) are never mapped, so
they cannot corrupt longer identifiers. Copyright holders are only treated as the company
when they contain a company term; third-party holders in licensed code are left alone.

```bash
python scripts/run_batch.py --repos-file repos.txt --company "Acme Corp" --domain acme.com
```

## Normal vs fast mode

`--fast` at `init` turns NER off and skips the brand pass. On a 1 MB / 473-file /
42-commit fixture that is ~22 s against ~25 min, and it redacts 57 of 59 planted
values instead of all 59. The two survivors are free-text person names, which only NER
finds — so fast mode is for internal triage, not delivery.

NER accounts for roughly 98% of normal-mode runtime. Every other detector is
negligible: regex PII ~0.2 s, secrets ~0.002 s, endpoints ~0.06 s.

## NER: device and the shared service

`rules/policies.yaml` sets `ner.device`. **On a host without CUDA (Apple Silicon
included) this must be `cpu`.** A `cuda:0` value there makes the model load hang
indefinitely rather than failing fast.

The NER model is roughly 700 MB. Every sanitize worker loads its own copy unless you
give them a shared service, which under parallelism exhausts memory and deadlocks —
processes sit at 0% CPU forever. Start one service and export its URL:

```bash
python scripts/ner_service_manager.py --device cpu --idle-timeout 0
export PII_SCRUB_NER_SERVICE_URL=http://127.0.0.1:8765
```

With the service running, workers stay small (tens of MB) and delegate inference over
HTTP.

| Variable | Default | Purpose |
|----------|---------|---------|
| `PII_SCRUB_NER_SERVICE_URL` | unset | Share one NER service across workers |
| `PII_SCRUB_NER_DEVICE` | `cpu` | `cpu` / `cuda:0` / `auto` |
| `PII_SCRUB_NER_SCOPE` | `head` | `head` = working tree, `all` = history too (slow), `off` |
| `PII_SCRUB_STEP_TIMEOUT` | `7200` | Per-command cap in seconds (`0` = unlimited) |
| `PII_SCRUB_GATE_TIMEOUT` | `10800` | Per-gate cap in seconds (`0` = unlimited) |

The timeouts exist so a wedged subprocess surfaces as a failed gate instead of a job
that appears to run for hours.

## Verifying the pipeline

A privacy pipeline you have not tested is a privacy pipeline you do not have. This
repo ships a fixture generator and a leak scanner.

```bash
python scripts/run_pipeline_verification.py --reuse-fixture
```

`make_pii_fixture.py` builds a medium-sized repo (hundreds of files, tens of commits)
seeded with every PII and secret class in the rulepack — emails, phone numbers, SSNs,
card numbers, IBANs, Russian passport/INN/OGRN/KPP/ФИО, JWTs, PEM keys, AWS/GitHub/
GitLab/Slack/Stripe/SendGrid/Google/npm/PyPI/Twilio/Mailchimp/Telegram credentials,
DSNs for Postgres/MySQL/MongoDB/Redis/AMQP, JDBC URLs, internal hostnames and public
IPs. It plants them in four distinct places:

- the working tree at `HEAD`
- blobs that exist **only in deleted history**
- commit messages
- commit author and committer identities

`verify_pii_fixture.py` then searches the deliverable — working tree, every history
blob, and all commit metadata — for each planted literal.

Crucially, `--check-patterns` first asserts that every planted value still matches its
own detector regex. Without that step a "clean" result is ambiguous: it could mean the
detector worked, or that the test value never matched anything in the first place.

```bash
python scripts/verify_pii_fixture.py --check-patterns
python scripts/verify_pii_fixture.py --repo path/to/clean --zip path/to/deliverable.zip
```

### A note on test IP addresses

Documentation ranges such as `203.0.113.0/24` (RFC 5737) are **intentionally kept** by
the endpoint detector — they are not real deployment fingerprints. A fixture must use a
globally routable address to exercise public-IP redaction at all.

## Batch runs

```bash
python scripts/run_batch.py --repos-file repos.txt --workers 4
```

`repos.txt` takes one repo per line, `slug` then path (a bare path derives the slug
from the directory name). Blank lines and `#` comments are ignored; `.json` files are
also accepted as a list or a `{slug: path}` mapping.

```
org__service-a   /abs/path/to/service-a
org__service-b   /abs/path/to/service-b
/abs/path/to/service-c
```

## Repository layout

```
├── SKILL.md                            # agent-facing workflow contract
├── reference.md                        # step-by-step detail and troubleshooting
├── examples.md
├── rules/                              # rulepack: regex patterns, policies, dictionaries
└── scripts/
    ├── orchestrator.py                 # gates 0–3
    ├── steps.py                        # step implementations
    ├── state.py                        # run-state persistence
    ├── batch_env.py                    # shared environment assembly
    ├── run_batch.py                    # batch driver
    ├── ner_service_manager.py          # shared NER service lifecycle
    ├── make_pii_fixture.py             # fixture generator
    ├── verify_pii_fixture.py           # leak scanner + detector self-check
    ├── run_pipeline_verification.py    # end-to-end verification (also requires a passing CODE_SAFETY.json)
    ├── make_code_safety_fixture.py     # code-shape fixture for the code-safety gate
    └── check_code_safety.sh            # one-command code-safety check
tests/                                  # pytest: rule regression + code-safety gate
```

## Security notes

- `REPO_SANITIZER_SALT` determines every pseudonym. Treat it as a secret: with the
  salt, hashed values become linkable back to their originals.
- `.env`, `.salt`, `outputs/` and `fixtures/` are gitignored. Never commit them.
- The fixture's planted credentials are synthetic, non-functional vendor
  documentation values. Do not replace them with real ones.
- `package` hard-fails if gitleaks finds a real secret in the deliverable. The
  sanitizer's own `REDACTED_<hash>` placeholders are high-entropy and would otherwise
  be reported as generic API keys, so they are filtered out by value. That filtering
  requires an unredacted scan, so the raw report is deleted immediately and only
  locations (rule, file, line) are kept in `gitleaks.json` — a matched secret is never
  written to disk or into an error message.

## Credits

Scrub engine: [Fermatix/repo-sanitizer](https://github.com/Fermatix/repo-sanitizer).
The `rules/` rulepack derives from that project.
