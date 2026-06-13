# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements.  See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to You under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License.  You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Change Advisory Board (CAB) risk assessment for a pull request.

This is a *deterministic* rule engine: it inspects the list of changed files and
the unified diff of a PR and assigns a LOW / MEDIUM / HIGH risk level using the
rules documented in the ``cab/`` directory of the companion knowledge base
(https://github.com/visubobby/kafka-devin-knowledge/tree/main/cab).

The script does not execute any code from the PR; it only reads the diff.

Usage (in CI):
    GH_TOKEN=...  PR_NUMBER=123  GITHUB_REPOSITORY=owner/repo \
        python .github/scripts/cab-risk-assessment.py

The script resolves the changed files and diff via the ``gh`` CLI, computes the
risk level, prints a Markdown report to stdout, appends it to
``$GITHUB_STEP_SUMMARY`` when available, and (unless ``CAB_NO_PUBLISH`` is set)
upserts a sticky PR comment and applies a ``risk:<level>`` label.

For local testing, point it at a local git range instead of a PR:
    python .github/scripts/cab-risk-assessment.py --base origin/trunk --head HEAD
or assess a saved diff:
    python .github/scripts/cab-risk-assessment.py --diff-file /tmp/sample.diff
or run the built-in self test:
    python .github/scripts/cab-risk-assessment.py --selftest

End-of-sprint / monthly CAB batch mode aggregates every PR merged in a date
window into a single risk level:
    GH_TOKEN=...  GITHUB_REPOSITORY=owner/repo \
        python .github/scripts/cab-risk-assessment.py --batch --since-days 30
"""

from __future__ import annotations

import argparse
import logging
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from enum import IntEnum
from typing import Optional

logger = logging.getLogger("cab")
logger.setLevel(logging.DEBUG)
_handler = logging.StreamHandler(sys.stderr)
_handler.setLevel(logging.DEBUG)
logger.addHandler(_handler)

CAB_DOCS_URL = "https://github.com/visubobby/kafka-devin-knowledge/tree/main/cab"
COMMENT_MARKER = "<!-- cab-risk-assessment -->"


class Risk(IntEnum):
    LOW = 0
    MEDIUM = 1
    HIGH = 2

    @property
    def label(self) -> str:
        return f"risk:{self.name.lower()}"

    @property
    def emoji(self) -> str:
        return {Risk.LOW: "🟢", Risk.MEDIUM: "🟡", Risk.HIGH: "🔴"}[self]


@dataclass
class Finding:
    risk: Risk
    rule: str
    detail: str


@dataclass
class FileChange:
    path: str
    # Added / removed content lines for this file (without the leading +/-).
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Path classification helpers
# ---------------------------------------------------------------------------

MESSAGE_JSON_RE = re.compile(
    r"^clients/src/main/resources/common/message/.*\.json$"
)
METADATA_VERSION_PATH = (
    "server-common/src/main/java/org/apache/kafka/server/common/MetadataVersion.java"
)
DEPENDENCIES_GRADLE_PATH = "gradle/dependencies.gradle"

# Modules whose *production* code is HIGH risk (broker critical path / format / consensus).
HIGH_MODULE_PREFIXES = ("core/", "raft/", "metadata/", "storage/")

# Modules that are MEDIUM risk.
MEDIUM_MODULE_PREFIXES = (
    "group-coordinator/",
    "transaction-coordinator/",
    "share-coordinator/",
    "coordinator-common/",
    "connect/",
    "streams/",
    "server/",
)

# Directories that are LOW risk on their own.
LOW_ONLY_PREFIXES = (
    "tools/",
    "trogdor/",
    "jmh-benchmarks/",
    "checkstyle/",
    "docs/",
    "vagrant/",
    "committer-tools/",
    "shell/",
    "examples/",
    "generator/",
    "test-common/",
    "tests/",
)

# Dependency keys whose version bump escalates to HIGH (wire/disk format or security stack).
HIGH_DEP_KEYS = ("lz4", "zstd", "rocksDB", "jetty")

SECURITY_PATH_RE = re.compile(r"(sasl|ssl|acl|oauth|kerberos|scram)", re.IGNORECASE)


def is_test_path(path: str) -> bool:
    return "/src/test/" in path or "/src/test/" in ("/" + path)


def is_main_java(path: str) -> bool:
    return path.endswith(".java") and "/src/main/" in path


def in_module(path: str, prefixes: tuple[str, ...]) -> bool:
    return any(path.startswith(p) for p in prefixes)


# ---------------------------------------------------------------------------
# Diff parsing
# ---------------------------------------------------------------------------

def parse_diff(diff_text: str) -> dict[str, FileChange]:
    """Parse a unified diff into per-file added/removed content lines."""
    files: dict[str, FileChange] = {}
    current: Optional[FileChange] = None
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            # diff --git a/<path> b/<path>
            m = re.match(r"diff --git a/(.+?) b/(.+)$", line)
            if m:
                path = m.group(2)
                current = FileChange(path=path)
                files[path] = current
            else:
                current = None
            continue
        if current is None:
            continue
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+"):
            current.added.append(line[1:])
        elif line.startswith("-"):
            current.removed.append(line[1:])
    return files


# ---------------------------------------------------------------------------
# Rule evaluation
# ---------------------------------------------------------------------------

def _json_schema_lines(lines: list[str]) -> list[str]:
    """Return non-comment, non-blank lines from a message JSON diff side."""
    out = []
    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("//"):
            continue
        out.append(s)
    return out


def assess_message_json(fc: FileChange) -> list[Finding]:
    findings: list[Finding] = []
    added = _json_schema_lines(fc.added)
    removed = _json_schema_lines(fc.removed)

    valid_versions_changed = any("validVersions" in l for l in added + removed)
    # Removed schema lines (other than pure additions) signal modification of an
    # existing definition: field removal/retype/reorder/default change.
    modifies_existing = len(removed) > 0

    if valid_versions_changed:
        findings.append(Finding(
            Risk.HIGH, "protocol/validVersions",
            f"`{fc.path}` changes a `validVersions` range — modifying a released "
            "protocol version is an incompatible change.",
        ))
    if modifies_existing and not valid_versions_changed:
        findings.append(Finding(
            Risk.HIGH, "protocol/modify-existing",
            f"`{fc.path}` removes or edits existing schema lines — possible field "
            "reorder / type / default change (incompatible).",
        ))

    if not findings:
        # Purely additive change to a message file. Adding new tagged fields or
        # new `N+` fields is LOW per KIP-482, but still surface it for review.
        only_tagged = added and all(
            ("\"tag\"" in l or "taggedVersions" in l or "\"about\"" in l
             or l in ("{", "},", "}", "[", "],", "]"))
            for l in added
        ) if added else False
        if only_tagged:
            findings.append(Finding(
                Risk.LOW, "protocol/tagged-fields",
                f"`{fc.path}` appears to only add tagged fields (KIP-482) — no "
                "version bump needed. Verify manually.",
            ))
        else:
            findings.append(Finding(
                Risk.MEDIUM, "protocol/additive",
                f"`{fc.path}` adds protocol fields. Verify they are new `N+`/tagged "
                "fields and do not alter existing versions (see protocol-change-rules).",
            ))
    return findings


_ENUM_ENTRY_RE = re.compile(
    r"IBP_[0-9A-Z_]+\s*\(\s*\d+\s*,.*,\s*(true|false)\s*\)\s*[,;]"
)


def assess_metadata_version(fc: FileChange) -> list[Finding]:
    findings: list[Finding] = []
    new_entries = [l for l in fc.added if "IBP_" in l and "(" in l]
    blocking = []
    for line in new_entries:
        m = _ENUM_ENTRY_RE.search(line.strip())
        if m and m.group(1) == "true":
            blocking.append(line.strip())
    if blocking:
        sample = blocking[0]
        findings.append(Finding(
            Risk.HIGH, "metadata-version/downgrade-blocked",
            "Adds a `MetadataVersion` entry with `didMetadataChange=true` "
            f"(e.g. `{sample}`). Metadata downgrade across this version is NOT "
            "supported — rollback is blocked.",
        ))
    elif new_entries or fc.added or fc.removed:
        findings.append(Finding(
            Risk.HIGH, "metadata-version/change",
            "Modifies `MetadataVersion.java` (cluster metadata / feature flags). "
            "Even with `didMetadataChange=false`, treat as HIGH.",
        ))
    return findings


def assess_dependencies(fc: FileChange) -> list[Finding]:
    findings: list[Finding] = []
    # A version bump shows up as a removed + added line for the same key.
    changed_lines = fc.added + fc.removed
    hit_keys = set()
    for key in HIGH_DEP_KEYS:
        pat = re.compile(rf"\b{re.escape(key)}\s*:")
        if any(pat.search(l) for l in changed_lines):
            hit_keys.add(key)
    if hit_keys:
        notes = []
        if "rocksDB" in hit_keys:
            notes.append("RocksDB bump ⇒ Streams state-store format; rollback needs "
                         "deleting local state stores")
        if "lz4" in hit_keys or "zstd" in hit_keys:
            notes.append("compression codec change affects on-wire/on-disk data")
        if "jetty" in hit_keys:
            notes.append("Jetty is the Connect REST/HTTP stack (security-sensitive)")
        findings.append(Finding(
            Risk.HIGH, "dependency/critical-bump",
            f"`{DEPENDENCIES_GRADLE_PATH}` bumps {', '.join(sorted(hit_keys))}. "
            + "; ".join(notes) + ".",
        ))
    else:
        findings.append(Finding(
            Risk.MEDIUM, "dependency/bump",
            f"`{DEPENDENCIES_GRADLE_PATH}` changes a dependency version.",
        ))
    return findings


def assess_clients_api(fc: FileChange) -> list[Finding]:
    """Heuristic stability check for changed public client APIs."""
    changed = fc.added + fc.removed
    text = "\n".join(changed)
    if re.search(r"@(InterfaceStability\.)?Stable\b", text):
        return [Finding(
            Risk.HIGH, "api/stable",
            f"`{fc.path}` touches code near an `@Stable` annotation — breaking a "
            "Stable public API is HIGH risk.",
        )]
    if re.search(r"@(InterfaceStability\.)?Evolving\b", text):
        return [Finding(
            Risk.MEDIUM, "api/evolving",
            f"`{fc.path}` touches code near an `@Evolving` annotation — may break at "
            "a minor release (MEDIUM).",
        )]
    if re.search(r"@(InterfaceStability\.)?Unstable\b", text):
        return [Finding(
            Risk.LOW, "api/unstable",
            f"`{fc.path}` touches an `@Unstable` API (no stability guarantee).",
        )]
    # Public client code with no nearby annotation: unannotated public APIs default
    # to Stable, so flag for manual stability review at MEDIUM.
    return [Finding(
        Risk.MEDIUM, "api/clients-unannotated",
        f"`{fc.path}` changes client code; confirm whether a public (`@Stable` by "
        "default) API signature changed.",
    )]


def assess(changes: dict[str, FileChange]) -> tuple[Risk, list[Finding]]:
    findings: list[Finding] = []
    paths = list(changes.keys())

    for path, fc in changes.items():
        # --- HIGH: wire protocol definitions ---
        if MESSAGE_JSON_RE.match(path):
            findings.extend(assess_message_json(fc))
            continue
        # --- HIGH: MetadataVersion ---
        if path == METADATA_VERSION_PATH:
            findings.extend(assess_metadata_version(fc))
            continue
        # --- dependency version bumps ---
        if path == DEPENDENCIES_GRADLE_PATH:
            findings.extend(assess_dependencies(fc))
            continue

        if is_test_path(path):
            # test-only files contribute nothing above LOW
            continue

        # --- HIGH: critical broker/format/consensus modules (production code) ---
        if in_module(path, HIGH_MODULE_PREFIXES):
            findings.append(Finding(
                Risk.HIGH, "module/critical",
                f"`{path}` is in a CRITICAL module ({path.split('/')[0]}/) — broker "
                "critical path / log format / KRaft consensus / metadata.",
            ))
            continue

        # --- HIGH: security code anywhere in main sources ---
        if "/src/main/" in path and SECURITY_PATH_RE.search(path):
            findings.append(Finding(
                Risk.HIGH, "security",
                f"`{path}` is security-related code (SASL/SSL/ACL/OAuth).",
            ))
            continue

        # --- HIGH: RocksDB state store implementation in streams ---
        if path.startswith("streams/") and "/src/main/" in path \
                and re.search(r"(?i)rocksdb", path):
            findings.append(Finding(
                Risk.HIGH, "streams/rocksdb-state-store",
                f"`{path}` touches the RocksDB state-store format in Streams.",
            ))
            continue

        # --- HIGH heuristic: @Stable client API change ---
        if path.startswith("clients/") and is_main_java(path):
            findings.extend(assess_clients_api(fc))
            continue

        # --- MEDIUM: config defaults ---
        if path.startswith("config/"):
            findings.append(Finding(
                Risk.MEDIUM, "config/default",
                f"`{path}` changes shipped configuration defaults.",
            ))
            continue

        # --- MEDIUM: medium-criticality modules (production) ---
        if in_module(path, MEDIUM_MODULE_PREFIXES):
            findings.append(Finding(
                Risk.MEDIUM, "module/medium",
                f"`{path}` is in a MEDIUM module ({path.split('/')[0]}/).",
            ))
            continue

        # --- MEDIUM: docker image definitions ---
        if path.startswith("docker/") and (
            "Dockerfile" in path or path.endswith(".py") or "jvm" in path or "native" in path
        ):
            findings.append(Finding(
                Risk.MEDIUM, "docker",
                f"`{path}` changes Docker image build.",
            ))
            continue

        # --- LOW: explicitly low directories ---
        if in_module(path, LOW_ONLY_PREFIXES):
            findings.append(Finding(
                Risk.LOW, "tooling/docs",
                f"`{path}` is tooling/docs/build-time only.",
            ))
            continue

        # Fallback: server-common (non MetadataVersion) and other main code.
        if path.startswith("server-common/") and "/src/main/" in path:
            findings.append(Finding(
                Risk.MEDIUM, "module/server-common",
                f"`{path}` is shared broker utility code (server-common).",
            ))
            continue

        # Default for anything else not matched.
        findings.append(Finding(
            Risk.LOW, "uncategorized",
            f"`{path}` did not match a higher-risk rule.",
        ))

    overall = max((f.risk for f in findings), default=Risk.LOW)
    return overall, findings


# Deployment choreography, ordered from least to most disruptive.
DEPLOY_ORDER = ["config-only", "rolling restart", "two-phase rolling", "offline upgrade"]

# Rules that force an offline / one-way upgrade.
_OFFLINE_RULES = {
    "metadata-version/downgrade-blocked",
    "dependency/critical-bump",  # RocksDB / codec / Jetty
    "streams/rocksdb-state-store",
}
# Rules that require at least a rolling restart.
_ROLLING_RULES = {
    "module/critical", "module/medium", "module/server-common",
    "metadata-version/change", "config/default", "docker",
    "protocol/validVersions", "protocol/modify-existing", "security",
    "api/stable", "api/evolving",
}


def deployment_path(findings: list[Finding]) -> str:
    """Return the most disruptive deployment path implied by the findings."""
    rules = {f.rule for f in findings}
    if rules & _OFFLINE_RULES:
        return "offline upgrade"
    if rules & _ROLLING_RULES:
        return "rolling restart"
    return "config-only"


# Rules that represent a rollback blocker / hard constraint.
_CONSTRAINT_RULES = {
    "metadata-version/downgrade-blocked": "Metadata downgrade blocked "
        "(`didMetadataChange=true`)",
    "dependency/critical-bump": "Format/codec dependency bump (e.g. RocksDB ⇒ "
        "state-store wipe on downgrade)",
    "streams/rocksdb-state-store": "Streams RocksDB state-store format change",
    "protocol/validVersions": "Protocol version range changed (client/broker "
        "upgrade ordering)",
    "protocol/modify-existing": "Existing protocol schema modified",
}


def constraints_for(findings: list[Finding]) -> list[str]:
    out = []
    for rule, text in _CONSTRAINT_RULES.items():
        if any(f.rule == rule for f in findings):
            out.append(text)
    return out


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def render_comment(overall: Risk, findings: list[Finding], changes: dict[str, FileChange]) -> str:
    by_risk: dict[Risk, list[Finding]] = {Risk.HIGH: [], Risk.MEDIUM: [], Risk.LOW: []}
    for f in findings:
        by_risk[f.risk].append(f)

    lines = [COMMENT_MARKER, ""]
    lines.append(f"## {overall.emoji} CAB Risk Assessment: **{overall.name}**")
    lines.append("")
    lines.append(
        f"Automated assessment based on the "
        f"[CAB documentation]({CAB_DOCS_URL}). "
        "The highest-matching rule determines the overall level. "
        "This is advisory — a human CAB reviewer makes the final call."
    )
    lines.append("")
    lines.append(f"**Files changed:** {len(changes)}")
    lines.append(f"**Deployment path:** {deployment_path(findings)}")
    constraints = constraints_for(findings)
    if constraints:
        lines.append("**Rollback constraints:** " + "; ".join(constraints))
    lines.append("")

    for risk in (Risk.HIGH, Risk.MEDIUM, Risk.LOW):
        fs = by_risk[risk]
        if not fs:
            continue
        lines.append(f"### {risk.emoji} {risk.name} findings ({len(fs)})")
        lines.append("")
        lines.append("| Rule | Detail |")
        lines.append("| --- | --- |")
        seen = set()
        for f in fs:
            key = (f.rule, f.detail)
            if key in seen:
                continue
            seen.add(key)
            detail = f.detail.replace("\n", " ")
            lines.append(f"| `{f.rule}` | {detail} |")
        lines.append("")

    if overall == Risk.HIGH:
        lines.append(
            "> **Reviewer action:** verify rollback feasibility "
            "(`rollback-constraints.md`) and deployment choreography "
            "(`deployment-impact.md`) before approving."
        )
        lines.append("")

    lines.append("<details><summary>How this was computed</summary>")
    lines.append("")
    lines.append(
        "This rule engine inspects only the PR diff (it does not execute PR code). "
        "See `.github/scripts/cab-risk-assessment.py` and the rule reference in "
        f"[`cab/`]({CAB_DOCS_URL})."
    )
    lines.append("</details>")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# gh helpers
# ---------------------------------------------------------------------------

def run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    logger.debug("run: %s", " ".join(cmd))
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def gh_pr_diff(repo: str, pr: str) -> str:
    cp = run(["gh", "pr", "diff", pr, "--repo", repo])
    if cp.returncode != 0:
        raise RuntimeError(f"gh pr diff failed: {cp.stderr}")
    return cp.stdout


def git_diff(base: str, head: str) -> str:
    cp = run(["git", "diff", f"{base}...{head}"])
    if cp.returncode != 0:
        # fall back to two-dot if merge-base form fails
        cp = run(["git", "diff", base, head])
    if cp.returncode != 0:
        raise RuntimeError(f"git diff failed: {cp.stderr}")
    return cp.stdout


def upsert_comment(repo: str, pr: str, body: str) -> None:
    # find existing sticky comment
    cp = run([
        "gh", "api", f"repos/{repo}/issues/{pr}/comments",
        "--paginate", "--jq",
        f'.[] | select(.body | contains("{COMMENT_MARKER}")) | .id',
    ])
    comment_id = cp.stdout.strip().splitlines()[0] if cp.stdout.strip() else ""
    if comment_id:
        run([
            "gh", "api", "--method", "PATCH",
            f"repos/{repo}/issues/comments/{comment_id}",
            "-f", f"body={body}",
        ])
        logger.info("Updated sticky comment %s", comment_id)
    else:
        run([
            "gh", "api", "--method", "POST",
            f"repos/{repo}/issues/{pr}/comments",
            "-f", f"body={body}",
        ])
        logger.info("Created sticky comment")


def apply_label(repo: str, pr: str, overall: Risk) -> None:
    colors = {Risk.LOW: "0e8a16", Risk.MEDIUM: "fbca04", Risk.HIGH: "b60205"}
    # ensure the label exists (ignore failure if it already does)
    run([
        "gh", "label", "create", overall.label, "--repo", repo,
        "--color", colors[overall], "--description", "CAB risk assessment",
        "--force",
    ])
    # remove the other risk:* labels, then add the computed one
    for r in Risk:
        if r != overall:
            run(["gh", "pr", "edit", pr, "--repo", repo, "--remove-label", r.label])
    run(["gh", "pr", "edit", pr, "--repo", repo, "--add-label", overall.label])


# ---------------------------------------------------------------------------
# Batch (end-of-sprint / monthly) mode: aggregate many merged PRs by date range
# ---------------------------------------------------------------------------

BATCH_MARKER = "<!-- cab-batch-report -->"


@dataclass
class PrResult:
    number: int
    title: str
    url: str
    merged_at: str
    risk: Risk
    findings: list[Finding]
    files: int

    @property
    def top_rules(self) -> str:
        seen = []
        for f in sorted(self.findings, key=lambda x: -x.risk):
            if f.rule not in seen:
                seen.append(f.rule)
        return ", ".join(f"`{r}`" for r in seen[:3]) or "—"


def list_merged_prs(repo: str, since: str, until: str, limit: int) -> list[dict]:
    """List PRs merged in [since, until] (inclusive dates, YYYY-MM-DD)."""
    search = f"merged:{since}..{until}"
    cp = run([
        "gh", "pr", "list", "--repo", repo, "--state", "merged",
        "--search", search, "--limit", str(limit),
        "--json", "number,title,url,mergedAt",
    ])
    if cp.returncode != 0:
        raise RuntimeError(f"gh pr list failed: {cp.stderr}")
    import json as _json
    return _json.loads(cp.stdout or "[]")


def assess_pr(repo: str, number: int) -> tuple[Risk, list[Finding], int]:
    diff_text = gh_pr_diff(repo, str(number))
    changes = parse_diff(diff_text)
    overall, findings = assess(changes)
    return overall, findings, len(changes)


def aggregate(results: list[PrResult]) -> dict:
    overall = max((r.risk for r in results), default=Risk.LOW)
    # union of rollback constraints across all PRs
    constraints: list[str] = []
    for r in results:
        for c in constraints_for(r.findings):
            if c not in constraints:
                constraints.append(c)
    # most disruptive deployment path across the batch
    deploy = "config-only"
    for r in results:
        d = deployment_path(r.findings)
        if DEPLOY_ORDER.index(d) > DEPLOY_ORDER.index(deploy):
            deploy = d
    # compounding: many MEDIUM+ changes concentrated in one module
    module_counts: dict[str, int] = {}
    for r in results:
        for f in r.findings:
            if f.risk >= Risk.MEDIUM and f.rule.startswith("module/"):
                mod = f.detail.split("`")[1].split("/")[0] if "`" in f.detail else f.rule
                module_counts[mod] = module_counts.get(mod, 0) + 1
    compounding = sorted(
        [(m, c) for m, c in module_counts.items() if c >= 3],
        key=lambda x: -x[1],
    )
    return {
        "overall": overall,
        "constraints": constraints,
        "deploy": deploy,
        "compounding": compounding,
    }


def render_batch(repo: str, since: str, until: str, results: list[PrResult],
                 agg: dict) -> str:
    overall: Risk = agg["overall"]
    counts = {Risk.HIGH: 0, Risk.MEDIUM: 0, Risk.LOW: 0}
    for r in results:
        counts[r.risk] += 1

    lines = [BATCH_MARKER, ""]
    lines.append(f"# {overall.emoji} CAB Release Risk Report — **{overall.name}**")
    lines.append("")
    lines.append(f"**Window:** {since} → {until}  ")
    lines.append(f"**PRs assessed:** {len(results)} "
                 f"({counts[Risk.HIGH]} HIGH, {counts[Risk.MEDIUM]} MEDIUM, "
                 f"{counts[Risk.LOW]} LOW)  ")
    lines.append(f"**Aggregate risk:** {overall.emoji} **{overall.name}** "
                 "(max across all PRs)  ")
    lines.append(f"**Deployment path (most disruptive in batch):** {agg['deploy']}")
    lines.append("")

    if agg["constraints"]:
        lines.append("## Rollback constraints (union across batch)")
        for c in agg["constraints"]:
            lines.append(f"- {c}")
        lines.append("")

    if agg["compounding"]:
        lines.append("## Compounding changes")
        lines.append("Modules with many MEDIUM+ changes this window — extra "
                     "scrutiny even though no single PR is HIGH:")
        for mod, c in agg["compounding"]:
            lines.append(f"- `{mod}/`: {c} changes")
        lines.append("")

    lines.append("## Per-PR breakdown")
    lines.append("")
    lines.append("| PR | Risk | Top rules | Files | Merged | Title |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for r in sorted(results, key=lambda x: (-x.risk, -x.number)):
        title = r.title.replace("|", "\\|")
        if len(title) > 60:
            title = title[:57] + "…"
        merged = (r.merged_at or "")[:10]
        lines.append(
            f"| [#{r.number}]({r.url}) | {r.risk.emoji} {r.risk.name} | "
            f"{r.top_rules} | {r.files} | {merged} | {title} |"
        )
    lines.append("")
    lines.append(f"_Generated by `.github/scripts/cab-risk-assessment.py` "
                 f"(rules: [`cab/`]({CAB_DOCS_URL})). Advisory — final call is the "
                 "CAB's._")
    return "\n".join(lines)


def publish_batch_issue(repo: str, title: str, body: str) -> None:
    run([
        "gh", "label", "create", "cab-report", "--repo", repo,
        "--color", "5319e7", "--description", "CAB release risk report", "--force",
    ])
    cp = run([
        "gh", "issue", "create", "--repo", repo, "--title", title,
        "--body", body, "--label", "cab-report",
    ])
    if cp.returncode == 0:
        logger.info("Created CAB report issue: %s", cp.stdout.strip())
    else:
        logger.error("Failed to create issue: %s", cp.stderr)


def run_batch(args) -> int:
    repo = os.getenv("GITHUB_REPOSITORY")
    if not repo:
        logger.error("GITHUB_REPOSITORY is required in batch mode")
        return 2

    until = args.until or date.today().isoformat()
    if args.since:
        since = args.since
    else:
        days = args.since_days or 30
        since_d = datetime.fromisoformat(until).date() - timedelta(days=days)
        since = since_d.isoformat()

    logger.info("Batch window: %s .. %s", since, until)
    prs = list_merged_prs(repo, since, until, args.limit)
    logger.info("Found %d merged PRs", len(prs))

    results: list[PrResult] = []
    for pr in prs:
        num = pr["number"]
        try:
            risk, findings, nfiles = assess_pr(repo, num)
        except Exception as exc:  # noqa: BLE001
            logger.error("Skipping PR #%s: %s", num, exc)
            continue
        results.append(PrResult(
            number=num, title=pr.get("title", ""), url=pr.get("url", ""),
            merged_at=pr.get("mergedAt", ""), risk=risk, findings=findings,
            files=nfiles,
        ))

    agg = aggregate(results)
    report = render_batch(repo, since, until, results, agg)
    print(report)

    summary_path = os.getenv("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(report + "\n")

    out_path = os.getenv("GITHUB_OUTPUT")
    if out_path:
        with open(out_path, "a", encoding="utf-8") as fh:
            fh.write(f"risk={agg['overall'].name}\n")
            fh.write(f"pr_count={len(results)}\n")

    if not os.getenv("CAB_NO_PUBLISH"):
        title = f"CAB Release Risk Report: {since} → {until} [{agg['overall'].name}]"
        publish_batch_issue(repo, title, report)
    return 0


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", help="local base ref for git diff testing")
    parser.add_argument("--head", default="HEAD", help="local head ref")
    parser.add_argument("--diff-file", help="assess a saved unified diff file")
    parser.add_argument("--selftest", action="store_true", help="run built-in tests")
    parser.add_argument("--batch", action="store_true",
                        help="end-of-sprint mode: aggregate PRs merged in a date range")
    parser.add_argument("--since", help="batch window start date (YYYY-MM-DD)")
    parser.add_argument("--until", help="batch window end date (YYYY-MM-DD)")
    parser.add_argument("--since-days", type=int,
                        help="batch window length in days back from --until (default 30)")
    parser.add_argument("--limit", type=int, default=500,
                        help="max PRs to fetch in batch mode")
    args = parser.parse_args()

    if args.selftest:
        return selftest()

    if args.batch:
        return run_batch(args)

    if args.diff_file:
        with open(args.diff_file, encoding="utf-8") as fh:
            diff_text = fh.read()
        repo = pr = None
    elif args.base:
        diff_text = git_diff(args.base, args.head)
        repo = pr = None
    else:
        repo = os.getenv("GITHUB_REPOSITORY")
        pr = os.getenv("PR_NUMBER")
        if not repo or not pr:
            logger.error("GITHUB_REPOSITORY and PR_NUMBER are required in CI mode")
            return 2
        diff_text = gh_pr_diff(repo, pr)

    changes = parse_diff(diff_text)
    overall, findings = assess(changes)
    comment = render_comment(overall, findings, changes)

    print(comment)

    summary_path = os.getenv("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(comment + "\n")

    out_path = os.getenv("GITHUB_OUTPUT")
    if out_path:
        with open(out_path, "a", encoding="utf-8") as fh:
            fh.write(f"risk={overall.name}\n")

    if repo and pr and not os.getenv("CAB_NO_PUBLISH"):
        try:
            upsert_comment(repo, pr, comment)
            apply_label(repo, pr, overall)
        except Exception as exc:  # noqa: BLE001 - log and continue, advisory only
            logger.error("Failed to publish results: %s", exc)

    # Advisory by default. Set CAB_FAIL_ON_HIGH=1 to fail the check on HIGH.
    if overall == Risk.HIGH and os.getenv("CAB_FAIL_ON_HIGH"):
        return 1
    return 0


def selftest() -> int:
    cases = [
        ("test only", {
            "core/src/test/java/Foo.java": FileChange("core/src/test/java/Foo.java",
                                                       added=["x"]),
        }, Risk.LOW),
        ("docs only", {
            "docs/foo.md": FileChange("docs/foo.md", added=["x"]),
        }, Risk.LOW),
        ("core prod", {
            "core/src/main/scala/Foo.scala": FileChange(
                "core/src/main/scala/Foo.scala", added=["x"]),
        }, Risk.HIGH),
        ("config default", {
            "config/server.properties": FileChange("config/server.properties",
                                                   added=["a=1"]),
        }, Risk.MEDIUM),
        ("rocksdb bump", {
            DEPENDENCIES_GRADLE_PATH: FileChange(
                DEPENDENCIES_GRADLE_PATH,
                added=["  rocksDB: \"10.2.0\","],
                removed=["  rocksDB: \"10.1.3\","]),
        }, Risk.HIGH),
        ("generic dep bump", {
            DEPENDENCIES_GRADLE_PATH: FileChange(
                DEPENDENCIES_GRADLE_PATH,
                added=["  foo: \"2.0\","], removed=["  foo: \"1.0\","]),
        }, Risk.MEDIUM),
        ("metadata version true", {
            METADATA_VERSION_PATH: FileChange(
                METADATA_VERSION_PATH,
                added=["    IBP_4_5_IV0(32, \"4.5\", \"IV0\", true);"]),
        }, Risk.HIGH),
        ("protocol validVersions", {
            "clients/src/main/resources/common/message/FetchRequest.json": FileChange(
                "clients/src/main/resources/common/message/FetchRequest.json",
                added=["  \"validVersions\": \"0-18\","],
                removed=["  \"validVersions\": \"0-17\","]),
        }, Risk.HIGH),
        ("security code", {
            "clients/src/main/java/org/apache/kafka/common/security/ssl/SslFactory.java":
                FileChange("clients/src/main/java/org/apache/kafka/common/security/ssl/SslFactory.java",
                           added=["x"]),
        }, Risk.HIGH),
        ("tools only", {
            "tools/src/main/java/Foo.java": FileChange("tools/src/main/java/Foo.java",
                                                       added=["x"]),
        }, Risk.LOW),
    ]
    failures = 0
    for name, changes, expected in cases:
        overall, findings = assess(changes)
        status = "ok" if overall == expected else "FAIL"
        if overall != expected:
            failures += 1
        print(f"[{status}] {name}: got {overall.name}, expected {expected.name}")
        for f in findings:
            print(f"        - ({f.risk.name}) {f.rule}: {f.detail}")
    print(f"\n{len(cases) - failures}/{len(cases)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
