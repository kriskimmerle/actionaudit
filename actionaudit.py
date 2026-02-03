#!/usr/bin/env python3
"""actionaudit - GitHub Actions Workflow Security Auditor.

Zero-dependency Python CLI that scans .github/workflows/*.yml files for
security vulnerabilities. Catches unpinned actions, script injection,
excessive permissions, dangerous triggers, and more.

Based on the taxonomy from "Unpacking Security Scanners for GitHub Actions
Workflows" (2026) covering 10 weakness categories.

Usage:
    actionaudit                         # Scan current directory
    actionaudit /path/to/repo           # Scan specific repo
    actionaudit workflow.yml            # Scan single file
    actionaudit --check                 # CI mode (exit 1 if issues)
    actionaudit --json                  # JSON output
    actionaudit --severity high         # Filter by severity
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


__version__ = "0.1.0"

# ── Minimal YAML parser ─────────────────────────────────────────────────────
# Handles the subset of YAML needed for GitHub Actions workflow files.
# Supports: mappings, sequences (block & flow), strings (plain/quoted),
# booleans, integers, multi-line strings (| and >), comments, anchors/aliases
# (ignored), and flow mappings.


def _yaml_parse(text: str) -> Any:
    """Parse a YAML document into Python objects."""
    lines = text.split("\n")
    result, _ = _yaml_parse_value(lines, 0, -1)
    return result


def _yaml_parse_value(lines: List[str], idx: int, parent_indent: int) -> Tuple[Any, int]:
    """Parse a YAML value starting at line idx."""
    # Skip blank lines and comments
    while idx < len(lines):
        stripped = lines[idx].strip()
        if stripped == "" or stripped.startswith("#"):
            idx += 1
            continue
        break
    if idx >= len(lines):
        return None, idx

    line = lines[idx]
    indent = len(line) - len(line.lstrip())
    stripped = line.strip()

    # Block scalar (| or >)
    if stripped in ("|", ">", "|-", ">-", "|+", ">+"):
        return _yaml_parse_block_scalar(lines, idx)

    # Sequence item
    if stripped.startswith("- ") or stripped == "-":
        return _yaml_parse_sequence(lines, idx, indent)

    # Flow sequence
    if stripped.startswith("["):
        return _yaml_parse_flow_sequence(stripped)

    # Flow mapping
    if stripped.startswith("{"):
        return _yaml_parse_flow_mapping(stripped)

    # Mapping
    if ":" in stripped and not stripped.startswith("- "):
        # Check it's actually a key: value, not just a string with colon
        m = re.match(r'^([^:]+?):\s*(.*?)$', stripped)
        if m:
            return _yaml_parse_mapping(lines, idx, indent)

    # Scalar
    return _yaml_scalar(stripped), idx + 1


def _yaml_parse_block_scalar(lines: List[str], idx: int) -> Tuple[str, int]:
    """Parse | or > block scalar."""
    header = lines[idx].strip()
    chomp = "clip"
    if header.endswith("-"):
        chomp = "strip"
    elif header.endswith("+"):
        chomp = "keep"
    fold = header.startswith(">")

    idx += 1
    if idx >= len(lines):
        return "", idx

    # Determine block indent from first non-empty line
    block_indent = None
    content_lines: List[str] = []
    while idx < len(lines):
        line = lines[idx]
        if line.strip() == "":
            content_lines.append("")
            idx += 1
            continue
        line_indent = len(line) - len(line.lstrip())
        if block_indent is None:
            block_indent = line_indent
        if line_indent < block_indent:
            break
        content_lines.append(line[block_indent:])
        idx += 1

    if fold:
        # Folded: join consecutive non-empty lines with space
        result_parts: List[str] = []
        for cl in content_lines:
            if cl == "":
                result_parts.append("\n")
            else:
                if result_parts and result_parts[-1] != "\n":
                    result_parts.append(" " + cl)
                else:
                    result_parts.append(cl)
        text = "".join(result_parts)
    else:
        text = "\n".join(content_lines)

    if chomp == "strip":
        text = text.rstrip("\n")
    elif chomp == "clip":
        text = text.rstrip("\n") + "\n"
    # keep: leave as-is

    return text, idx


def _yaml_parse_sequence(lines: List[str], idx: int, seq_indent: int) -> Tuple[List[Any], int]:
    """Parse a YAML block sequence."""
    items: List[Any] = []
    while idx < len(lines):
        # Skip blank/comment
        while idx < len(lines):
            s = lines[idx].strip()
            if s == "" or s.startswith("#"):
                idx += 1
                continue
            break
        if idx >= len(lines):
            break

        line = lines[idx]
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()

        if indent < seq_indent:
            break
        if indent > seq_indent and not stripped.startswith("- ") and stripped != "-":
            # Could be continuation of previous item (mapping under sequence)
            break
        if not stripped.startswith("- ") and stripped != "-":
            break

        # Strip the "- " prefix
        after_dash = stripped[2:] if stripped.startswith("- ") else ""

        if after_dash == "" or after_dash.startswith("#"):
            # Block value follows on next lines
            val, idx = _yaml_parse_value(lines, idx + 1, indent)
            items.append(val)
        elif ":" in after_dash and not after_dash.startswith('"') and not after_dash.startswith("'"):
            # Inline mapping in sequence item: - key: value
            m = re.match(r'^([^:]+?):\s*(.*?)$', after_dash)
            if m:
                # Parse as mapping starting from this line but with adjusted content
                mapping, idx = _yaml_parse_seq_inline_mapping(lines, idx, indent + 2, after_dash)
                items.append(mapping)
            else:
                items.append(_yaml_scalar(after_dash))
                idx += 1
        else:
            items.append(_yaml_scalar(after_dash))
            idx += 1

    return items, idx


def _yaml_parse_kv_value(
    lines: List[str], idx: int, indent: int, val_str: str
) -> Tuple[Any, int]:
    """Parse a key's value, handling block scalars, flow sequences/mappings, etc."""
    if val_str == "" or val_str.startswith("#"):
        return _yaml_parse_value(lines, idx + 1, indent)
    elif val_str in ("|", ">", "|-", ">-", "|+", ">+"):
        # Block scalar: rewrite the line temporarily
        old_line = lines[idx]
        lines[idx] = " " * indent + val_str
        val, new_idx = _yaml_parse_block_scalar(lines, idx)
        lines[idx] = old_line  # restore
        return val, new_idx
    elif val_str.startswith("["):
        return _yaml_parse_flow_sequence(val_str), idx + 1
    elif val_str.startswith("{"):
        return _yaml_parse_flow_mapping(val_str), idx + 1
    else:
        return _yaml_scalar(val_str), idx + 1


def _yaml_parse_seq_inline_mapping(
    lines: List[str], idx: int, value_indent: int, first_kv: str
) -> Tuple[Dict[str, Any], int]:
    """Parse a mapping that starts inline in a sequence item."""
    mapping: Dict[str, Any] = {}

    # Parse first key: value
    m = re.match(r'^([^:]+?):\s*(.*?)$', first_kv)
    if m:
        key = _yaml_scalar(m.group(1))
        val_str = m.group(2).strip()
        indent = len(lines[idx]) - len(lines[idx].lstrip())
        val, idx = _yaml_parse_kv_value(lines, idx, indent, val_str)
        mapping[key] = val
    else:
        return mapping, idx + 1

    # Continue parsing more keys at value_indent
    while idx < len(lines):
        while idx < len(lines):
            s = lines[idx].strip()
            if s == "" or s.startswith("#"):
                idx += 1
                continue
            break
        if idx >= len(lines):
            break

        line = lines[idx]
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()

        if indent < value_indent:
            break
        if indent > value_indent:
            # Nested value (skip for simplicity)
            idx += 1
            continue
        if stripped.startswith("- "):
            break

        m = re.match(r'^([^:]+?):\s*(.*?)$', stripped)
        if m:
            key = _yaml_scalar(m.group(1))
            val_str = m.group(2).strip()
            val, idx = _yaml_parse_kv_value(lines, idx, indent, val_str)
            mapping[key] = val
        else:
            break

    return mapping, idx


def _yaml_parse_mapping(lines: List[str], idx: int, map_indent: int) -> Tuple[Dict[str, Any], int]:
    """Parse a YAML block mapping."""
    mapping: Dict[str, Any] = {}
    while idx < len(lines):
        # Skip blank/comment
        while idx < len(lines):
            s = lines[idx].strip()
            if s == "" or s.startswith("#"):
                idx += 1
                continue
            break
        if idx >= len(lines):
            break

        line = lines[idx]
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()

        if indent < map_indent:
            break
        if indent > map_indent:
            # Possibly a continuation; skip
            idx += 1
            continue

        if stripped.startswith("- "):
            break

        m = re.match(r'^([^:]+?):\s*(.*?)$', stripped)
        if not m:
            idx += 1
            continue

        key = _yaml_scalar(m.group(1))
        val_str = m.group(2).strip()

        # Remove inline comments
        if val_str.startswith("#"):
            val_str = ""

        val, idx = _yaml_parse_kv_value(lines, idx, indent, val_str)
        mapping[key] = val

    return mapping, idx


def _yaml_parse_flow_sequence(text: str) -> List[Any]:
    """Parse a YAML flow sequence like [a, b, c]."""
    text = text.strip()
    if text.startswith("["):
        text = text[1:]
    if text.endswith("]"):
        text = text[:-1]
    items: List[Any] = []
    for part in _flow_split(text):
        part = part.strip()
        if part:
            if part.startswith("{"):
                items.append(_yaml_parse_flow_mapping(part))
            else:
                items.append(_yaml_scalar(part))
    return items


def _yaml_parse_flow_mapping(text: str) -> Dict[str, Any]:
    """Parse a YAML flow mapping like {key: value, key2: value2}."""
    text = text.strip()
    if text.startswith("{"):
        text = text[1:]
    if text.endswith("}"):
        text = text[:-1]
    mapping: Dict[str, Any] = {}
    for part in _flow_split(text):
        part = part.strip()
        if ":" in part:
            k, _, v = part.partition(":")
            mapping[_yaml_scalar(k.strip())] = _yaml_scalar(v.strip())
    return mapping


def _flow_split(text: str) -> List[str]:
    """Split flow content by commas, respecting brackets and quotes."""
    parts: List[str] = []
    depth = 0
    current: List[str] = []
    in_quote: Optional[str] = None
    for ch in text:
        if in_quote:
            current.append(ch)
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
            current.append(ch)
        elif ch in ("[", "{"):
            depth += 1
            current.append(ch)
        elif ch in ("]", "}"):
            depth -= 1
            current.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
    if current:
        parts.append("".join(current))
    return parts


def _yaml_scalar(text: str) -> Any:
    """Convert a YAML scalar string to a Python value."""
    text = text.strip()

    # Remove inline comments (but not inside quotes)
    if not text.startswith('"') and not text.startswith("'"):
        # Simple comment stripping
        comment_idx = text.find(" #")
        if comment_idx > 0:
            text = text[:comment_idx].strip()

    # Quoted strings
    if (text.startswith('"') and text.endswith('"')) or (
        text.startswith("'") and text.endswith("'")
    ):
        return text[1:-1]

    # Booleans
    if text.lower() in ("true", "yes", "on"):
        return True
    if text.lower() in ("false", "no", "off"):
        return False

    # None
    if text.lower() in ("null", "~", ""):
        return None

    # Numbers
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        pass

    return text


# ── Rule definitions ─────────────────────────────────────────────────────────


@dataclass
class Finding:
    rule: str
    severity: str  # critical, high, medium, low, info
    message: str
    file: str
    line: int = 0
    fix: str = ""


# Dangerous expression contexts that allow script injection
INJECTION_CONTEXTS = [
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.pages.*.page_name",
    "github.event.commits.*.message",
    "github.event.commits.*.author.email",
    "github.event.commits.*.author.name",
    "github.event.head_commit.message",
    "github.event.head_commit.author.email",
    "github.event.head_commit.author.name",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.message",
    "github.event.workflow_run.head_commit.author.email",
    "github.head_ref",
    "github.event.discussion.title",
    "github.event.discussion.body",
]

# GitHub-owned actions that are considered trusted
GITHUB_TRUSTED_OWNERS = {"actions", "github"}

# Well-known action owners that are generally trusted
KNOWN_ACTION_OWNERS = {
    "actions", "github", "docker", "azure", "google-github-actions",
    "aws-actions", "hashicorp", "codecov", "pypa", "softprops",
}

# Dangerous permissions
DANGEROUS_PERMISSIONS = {
    "contents": "write",
    "packages": "write",
    "id-token": "write",
    "actions": "write",
    "security-events": "write",
    "deployments": "write",
    "pages": "write",
}


def audit_workflow(filepath: str, data: dict, rules_ignore: set) -> List[Finding]:
    """Run all audit rules against a parsed workflow."""
    findings: List[Finding] = []
    fname = os.path.basename(filepath)

    if not isinstance(data, dict):
        return findings

    # ── R01: Unpinned Actions ────────────────────────────────────────
    if "R01" not in rules_ignore:
        findings.extend(_check_unpinned_actions(data, fname))

    # ── R02: Script Injection ────────────────────────────────────────
    if "R02" not in rules_ignore:
        findings.extend(_check_script_injection(data, fname))

    # ── R03: Excessive Permissions ───────────────────────────────────
    if "R03" not in rules_ignore:
        findings.extend(_check_permissions(data, fname))

    # ── R04: Dangerous Triggers ──────────────────────────────────────
    if "R04" not in rules_ignore:
        findings.extend(_check_triggers(data, fname))

    # ── R05: Secrets in Environment ──────────────────────────────────
    if "R05" not in rules_ignore:
        findings.extend(_check_secrets_env(data, fname))

    # ── R06: Self-Hosted Runner Risks ────────────────────────────────
    if "R06" not in rules_ignore:
        findings.extend(_check_self_hosted(data, fname))

    # ── R07: Untrusted Checkout ──────────────────────────────────────
    if "R07" not in rules_ignore:
        findings.extend(_check_untrusted_checkout(data, fname))

    # ── R08: Artifact Poisoning ──────────────────────────────────────
    if "R08" not in rules_ignore:
        findings.extend(_check_artifact_poisoning(data, fname))

    # ── R09: Dangerous Defaults ──────────────────────────────────────
    if "R09" not in rules_ignore:
        findings.extend(_check_dangerous_defaults(data, fname))

    # ── R10: Cache Poisoning ─────────────────────────────────────────
    if "R10" not in rules_ignore:
        findings.extend(_check_cache_poisoning(data, fname))

    # ── R11: Third-Party Action Risks ────────────────────────────────
    if "R11" not in rules_ignore:
        findings.extend(_check_third_party_actions(data, fname))

    # ── R12: Secret Exfiltration via Outputs ─────────────────────────
    if "R12" not in rules_ignore:
        findings.extend(_check_output_exfil(data, fname))

    # ── R13: Mutable Tags ───────────────────────────────────────────
    if "R13" not in rules_ignore:
        findings.extend(_check_mutable_tags(data, fname))

    # ── R14: Missing Timeout ─────────────────────────────────────────
    if "R14" not in rules_ignore:
        findings.extend(_check_missing_timeout(data, fname))

    # ── R15: GITHUB_TOKEN Misuse ─────────────────────────────────────
    if "R15" not in rules_ignore:
        findings.extend(_check_token_misuse(data, fname))

    return findings


def _iter_jobs(data: dict):
    """Iterate over jobs in a workflow."""
    jobs = data.get("jobs", {})
    if isinstance(jobs, dict):
        for job_id, job in jobs.items():
            if isinstance(job, dict):
                yield job_id, job


def _iter_steps(job: dict):
    """Iterate over steps in a job."""
    steps = job.get("steps", [])
    if isinstance(steps, list):
        for i, step in enumerate(steps):
            if isinstance(step, dict):
                yield i, step


def _get_action_ref(step: dict) -> Optional[str]:
    """Get the uses reference from a step."""
    uses = step.get("uses")
    if isinstance(uses, str):
        return uses.strip()
    return None


def _is_sha_pinned(ref: str) -> bool:
    """Check if an action reference is pinned to a full SHA."""
    # Format: owner/repo@sha or owner/repo/path@sha
    if "@" not in ref:
        return False
    _, _, version = ref.partition("@")
    # Full SHA-1 is 40 hex chars, SHA-256 is 64
    return bool(re.match(r'^[0-9a-f]{40,64}$', version))


def _check_unpinned_actions(data: dict, fname: str) -> List[Finding]:
    """R01: Check for actions not pinned to a commit SHA."""
    findings: List[Finding] = []
    for job_id, job in _iter_jobs(data):
        for i, step in _iter_steps(job):
            ref = _get_action_ref(step)
            if ref is None:
                continue
            # Skip Docker and local actions
            if ref.startswith("docker://") or ref.startswith("./") or ref.startswith("../"):
                continue
            if not _is_sha_pinned(ref):
                # Determine severity based on whether it's from a known owner
                owner = ref.split("/")[0] if "/" in ref else ""
                sev = "medium" if owner in KNOWN_ACTION_OWNERS else "high"
                findings.append(Finding(
                    rule="R01",
                    severity=sev,
                    message=f"Unpinned action '{ref}' in job '{job_id}' step {i}. "
                            f"Pin to a full commit SHA to prevent supply chain attacks.",
                    file=fname,
                    fix=f"Pin '{ref}' to a specific commit SHA: {ref.split('@')[0]}@<commit-sha>"
                ))
    return findings


def _check_script_injection(data: dict, fname: str) -> List[Finding]:
    """R02: Check for script injection via expression contexts in run: blocks."""
    findings: List[Finding] = []
    # Build regex for dangerous contexts
    dangerous_patterns = []
    for ctx in INJECTION_CONTEXTS:
        # Escape dots and handle wildcards
        pattern = ctx.replace(".", r"\.").replace("*", r"[^}]+")
        dangerous_patterns.append(pattern)

    combined = "|".join(dangerous_patterns)
    injection_re = re.compile(r'\$\{\{\s*(' + combined + r')\s*\}\}')

    for job_id, job in _iter_jobs(data):
        for i, step in _iter_steps(job):
            run_cmd = step.get("run")
            if not isinstance(run_cmd, str):
                continue
            matches = injection_re.findall(run_cmd)
            for match in matches:
                findings.append(Finding(
                    rule="R02",
                    severity="critical",
                    message=f"Script injection via '${{{{ {match} }}}}' in job '{job_id}' step {i}. "
                            f"User-controlled input is interpolated directly into a shell command.",
                    file=fname,
                    fix=f"Use an intermediate environment variable: "
                        f"env: MY_VAR: ${{{{ {match} }}}}, then reference $MY_VAR in the script."
                ))

    # Also check 'name' fields for injection (less dangerous but still bad)
    for job_id, job in _iter_jobs(data):
        for i, step in _iter_steps(job):
            name = step.get("name")
            if isinstance(name, str):
                matches = injection_re.findall(name)
                for match in matches:
                    findings.append(Finding(
                        rule="R02",
                        severity="medium",
                        message=f"Expression '${{{{ {match} }}}}' in step name in job '{job_id}' step {i}. "
                                f"While less dangerous than in run:, this can still cause issues.",
                        file=fname,
                        fix=f"Avoid user-controlled expressions in step names."
                    ))

    return findings


def _check_permissions(data: dict, fname: str) -> List[Finding]:
    """R03: Check for excessive or missing permissions."""
    findings: List[Finding] = []

    # Check workflow-level permissions
    perms = data.get("permissions")
    if perms is None:
        # No permissions specified = uses default (which may be too broad)
        findings.append(Finding(
            rule="R03",
            severity="medium",
            message="No workflow-level permissions defined. "
                    "The GITHUB_TOKEN will use the repository's default permissions, "
                    "which may be overly broad.",
            file=fname,
            fix="Add 'permissions: {}' at the workflow level to start with no permissions, "
                "then grant only what's needed per job."
        ))
    elif isinstance(perms, str):
        if perms.lower() in ("write-all", "read-all"):
            sev = "high" if perms.lower() == "write-all" else "medium"
            findings.append(Finding(
                rule="R03",
                severity=sev,
                message=f"Workflow uses '{perms}' permissions. "
                        f"This grants broad access to the GITHUB_TOKEN.",
                file=fname,
                fix="Specify granular permissions per-job instead of using write-all/read-all."
            ))

    # Check job-level permissions
    for job_id, job in _iter_jobs(data):
        job_perms = job.get("permissions")
        if isinstance(job_perms, str) and job_perms.lower() == "write-all":
            findings.append(Finding(
                rule="R03",
                severity="high",
                message=f"Job '{job_id}' uses 'write-all' permissions.",
                file=fname,
                fix=f"Specify only the permissions job '{job_id}' actually needs."
            ))
        elif isinstance(job_perms, dict):
            for perm, level in job_perms.items():
                if isinstance(level, str) and level.lower() == "write":
                    if perm in DANGEROUS_PERMISSIONS:
                        findings.append(Finding(
                            rule="R03",
                            severity="low",
                            message=f"Job '{job_id}' has '{perm}: write' permission. "
                                    f"Verify this is actually needed.",
                            file=fname,
                            fix=f"Consider if '{perm}: read' would suffice for job '{job_id}'."
                        ))

    return findings


def _check_triggers(data: dict, fname: str) -> List[Finding]:
    """R04: Check for dangerous event triggers."""
    findings: List[Finding] = []
    triggers = data.get("on", data.get(True, {}))  # YAML 'on' → True in some parsers

    if isinstance(triggers, str):
        triggers = {triggers: None}
    elif isinstance(triggers, list):
        triggers = {t: None for t in triggers}
    elif not isinstance(triggers, dict):
        triggers = {}

    # pull_request_target is dangerous — runs with write permissions in PR context
    if "pull_request_target" in triggers:
        findings.append(Finding(
            rule="R04",
            severity="high",
            message="Workflow uses 'pull_request_target' trigger. "
                    "This runs with write permissions and access to secrets, "
                    "even for PRs from forks. Combined with untrusted checkout, "
                    "this enables code execution attacks.",
            file=fname,
            fix="If you must use pull_request_target, never checkout the PR head. "
                "Use 'pull_request' trigger instead when possible."
        ))

    # workflow_run can be triggered by anyone
    if "workflow_run" in triggers:
        findings.append(Finding(
            rule="R04",
            severity="medium",
            message="Workflow uses 'workflow_run' trigger. "
                    "This can be triggered by workflows from forks and runs "
                    "with the target repo's permissions.",
            file=fname,
            fix="Validate the triggering workflow's origin before processing. "
                "Check github.event.workflow_run.head_repository.full_name."
        ))

    # issue_comment trigger — anyone can trigger
    if "issue_comment" in triggers:
        findings.append(Finding(
            rule="R04",
            severity="medium",
            message="Workflow uses 'issue_comment' trigger. "
                    "Any user can create comments to trigger this workflow. "
                    "Ensure proper authorization checks.",
            file=fname,
            fix="Add permission checks: verify the commenter is a maintainer "
                "before performing privileged actions."
        ))

    # workflow_dispatch with inputs — check for injection
    if "workflow_dispatch" in triggers:
        dispatch = triggers.get("workflow_dispatch")
        if isinstance(dispatch, dict) and "inputs" in dispatch:
            findings.append(Finding(
                rule="R04",
                severity="low",
                message="Workflow has 'workflow_dispatch' with inputs. "
                        "Ensure input values are not used directly in shell commands.",
                file=fname,
                fix="Validate and sanitize workflow_dispatch inputs before use in scripts."
            ))

    return findings


def _check_secrets_env(data: dict, fname: str) -> List[Finding]:
    """R05: Check for secrets exposed in environment variables at workflow level."""
    findings: List[Finding] = []

    # Workflow-level env
    env = data.get("env", {})
    if isinstance(env, dict):
        for key, val in env.items():
            if isinstance(val, str) and "secrets." in val.lower():
                findings.append(Finding(
                    rule="R05",
                    severity="high",
                    message=f"Secret exposed in workflow-level environment variable '{key}'. "
                            f"This makes the secret available to ALL jobs and steps.",
                    file=fname,
                    fix=f"Move the secret to the specific job/step that needs it."
                ))

    # Check for secrets passed to third-party actions
    for job_id, job in _iter_jobs(data):
        for i, step in _iter_steps(job):
            ref = _get_action_ref(step)
            if ref is None:
                continue
            owner = ref.split("/")[0] if "/" in ref else ""
            if owner in GITHUB_TRUSTED_OWNERS:
                continue
            with_params = step.get("with", {})
            if isinstance(with_params, dict):
                for param, val in with_params.items():
                    if isinstance(val, str) and "secrets." in val.lower():
                        findings.append(Finding(
                            rule="R05",
                            severity="medium",
                            message=f"Secret passed to third-party action '{ref}' "
                                    f"via parameter '{param}' in job '{job_id}' step {i}.",
                            file=fname,
                            fix=f"Verify that action '{ref}' is trusted and "
                                f"actually needs the secret."
                        ))

    return findings


def _check_self_hosted(data: dict, fname: str) -> List[Finding]:
    """R06: Check for self-hosted runner risks."""
    findings: List[Finding] = []
    for job_id, job in _iter_jobs(data):
        runs_on = job.get("runs-on")
        if isinstance(runs_on, str) and "self-hosted" in runs_on.lower():
            findings.append(Finding(
                rule="R06",
                severity="medium",
                message=f"Job '{job_id}' runs on self-hosted runner. "
                        f"Self-hosted runners persist state between runs and may "
                        f"be vulnerable to code execution from untrusted PRs.",
                file=fname,
                fix="Use ephemeral self-hosted runners or ensure the repo doesn't "
                    "accept PRs from forks. Consider using GitHub-hosted runners."
            ))
        elif isinstance(runs_on, list):
            for label in runs_on:
                if isinstance(label, str) and "self-hosted" in label.lower():
                    findings.append(Finding(
                        rule="R06",
                        severity="medium",
                        message=f"Job '{job_id}' runs on self-hosted runner. "
                                f"Self-hosted runners persist state between runs.",
                        file=fname,
                        fix="Use ephemeral runners or restrict fork PRs."
                    ))
                    break
    return findings


def _check_untrusted_checkout(data: dict, fname: str) -> List[Finding]:
    """R07: Check for dangerous checkout of untrusted code."""
    findings: List[Finding] = []

    triggers = data.get("on", data.get(True, {}))
    if isinstance(triggers, str):
        triggers = {triggers: None}
    elif isinstance(triggers, list):
        triggers = {t: None for t in triggers}
    elif not isinstance(triggers, dict):
        triggers = {}

    is_prt = "pull_request_target" in triggers
    is_workflow_run = "workflow_run" in triggers

    if not (is_prt or is_workflow_run):
        return findings

    for job_id, job in _iter_jobs(data):
        for i, step in _iter_steps(job):
            ref = _get_action_ref(step)
            if ref is None:
                continue
            # Check for checkout action
            if "actions/checkout" not in ref:
                continue
            with_params = step.get("with", {})
            if isinstance(with_params, dict):
                checkout_ref = with_params.get("ref", "")
                if isinstance(checkout_ref, str):
                    # Checking out PR head in pull_request_target context
                    dangerous_refs = [
                        "github.event.pull_request.head.sha",
                        "github.event.pull_request.head.ref",
                        "github.event.workflow_run.head_sha",
                        "github.event.workflow_run.head_branch",
                    ]
                    for dref in dangerous_refs:
                        if dref in checkout_ref:
                            trigger = "pull_request_target" if is_prt else "workflow_run"
                            findings.append(Finding(
                                rule="R07",
                                severity="critical",
                                message=f"Untrusted code checkout in '{trigger}' workflow. "
                                        f"Job '{job_id}' step {i} checks out untrusted ref "
                                        f"'{checkout_ref}'. This allows arbitrary code execution "
                                        f"with write permissions.",
                                file=fname,
                                fix="Never checkout untrusted PR code in pull_request_target. "
                                    "Use a two-workflow pattern: collect data in pull_request, "
                                    "process in workflow_run with explicit validation."
                            ))
                            break
    return findings


def _check_artifact_poisoning(data: dict, fname: str) -> List[Finding]:
    """R08: Check for artifact download without verification."""
    findings: List[Finding] = []
    for job_id, job in _iter_jobs(data):
        for i, step in _iter_steps(job):
            ref = _get_action_ref(step)
            if ref is None:
                continue
            if "actions/download-artifact" in ref:
                # Check if there's any verification step after download
                findings.append(Finding(
                    rule="R08",
                    severity="medium",
                    message=f"Artifact download in job '{job_id}' step {i}. "
                            f"Downloaded artifacts may be poisoned if uploaded "
                            f"by a workflow triggered by untrusted code.",
                    file=fname,
                    fix="Verify artifact integrity (checksums, signatures) after download. "
                        "Be especially careful with artifacts from workflow_run triggers."
                ))
    return findings


def _check_dangerous_defaults(data: dict, fname: str) -> List[Finding]:
    """R09: Check for dangerous default settings."""
    findings: List[Finding] = []

    # Check for persist-credentials: true on checkout
    for job_id, job in _iter_jobs(data):
        for i, step in _iter_steps(job):
            ref = _get_action_ref(step)
            if ref is None:
                continue
            if "actions/checkout" in ref:
                with_params = step.get("with", {})
                if isinstance(with_params, dict):
                    persist = with_params.get("persist-credentials")
                    # Default is true, which leaves creds in git config
                    if persist is None or persist is True:
                        findings.append(Finding(
                            rule="R09",
                            severity="low",
                            message=f"Checkout in job '{job_id}' step {i} persists credentials "
                                    f"(default behavior). The GITHUB_TOKEN remains in .git/config.",
                            file=fname,
                            fix="Add 'persist-credentials: false' to the checkout step "
                                "unless subsequent steps need git push access."
                        ))

    return findings


def _check_cache_poisoning(data: dict, fname: str) -> List[Finding]:
    """R10: Check for cache usage in fork-accessible workflows."""
    findings: List[Finding] = []

    triggers = data.get("on", data.get(True, {}))
    if isinstance(triggers, str):
        triggers = {triggers: None}
    elif isinstance(triggers, list):
        triggers = {t: None for t in triggers}
    elif not isinstance(triggers, dict):
        triggers = {}

    # Cache is shared across branches — PRs from forks can poison it
    fork_triggers = {"pull_request_target", "pull_request"}
    if not any(t in triggers for t in fork_triggers):
        return findings

    for job_id, job in _iter_jobs(data):
        for i, step in _iter_steps(job):
            ref = _get_action_ref(step)
            if ref is None:
                continue
            if "actions/cache" in ref or "actions/setup-" in ref:
                # setup-* actions often use caching
                if "actions/cache" in ref:
                    findings.append(Finding(
                        rule="R10",
                        severity="medium",
                        message=f"Cache action used in fork-accessible workflow. "
                                f"Job '{job_id}' step {i} uses '{ref}'. "
                                f"Cached content from fork PRs could poison the cache.",
                        file=fname,
                        fix="Use separate cache keys for fork PRs, or disable caching "
                            "for untrusted sources."
                    ))
    return findings


def _check_third_party_actions(data: dict, fname: str) -> List[Finding]:
    """R11: Check for use of third-party actions from unknown owners."""
    findings: List[Finding] = []
    for job_id, job in _iter_jobs(data):
        for i, step in _iter_steps(job):
            ref = _get_action_ref(step)
            if ref is None:
                continue
            if ref.startswith("docker://") or ref.startswith("./") or ref.startswith("../"):
                continue
            # Extract owner
            parts = ref.split("/")
            if len(parts) < 2:
                continue
            owner = parts[0]
            if owner not in KNOWN_ACTION_OWNERS:
                findings.append(Finding(
                    rule="R11",
                    severity="low",
                    message=f"Third-party action '{ref}' from '{owner}' in job '{job_id}' step {i}. "
                            f"Review the action's source code for security.",
                    file=fname,
                    fix=f"Audit the source of '{ref}', pin to a SHA, and consider forking "
                        f"critical actions into your organization."
                ))
    return findings


def _check_output_exfil(data: dict, fname: str) -> List[Finding]:
    """R12: Check for potential secret exfiltration via step outputs and run commands."""
    findings: List[Finding] = []
    for job_id, job in _iter_jobs(data):
        for i, step in _iter_steps(job):
            run_cmd = step.get("run")
            if not isinstance(run_cmd, str):
                continue
            # Check for curl/wget with secrets
            if re.search(r'(curl|wget|nc|ncat)\s.*\$\{\{.*secrets\.', run_cmd, re.IGNORECASE):
                findings.append(Finding(
                    rule="R12",
                    severity="critical",
                    message=f"Potential secret exfiltration in job '{job_id}' step {i}. "
                            f"Network command used with secrets context.",
                    file=fname,
                    fix="Never pass secrets directly to network commands. "
                        "Use OIDC or environment-specific authentication."
                ))
            # Check for writing secrets to GITHUB_OUTPUT or GITHUB_ENV
            if "GITHUB_OUTPUT" in run_cmd and "secrets." in run_cmd:
                findings.append(Finding(
                    rule="R12",
                    severity="high",
                    message=f"Secret written to GITHUB_OUTPUT in job '{job_id}' step {i}. "
                            f"This exposes the secret value to subsequent steps and jobs.",
                    file=fname,
                    fix="Avoid passing secrets through outputs. Use environment variables "
                        "or the secrets context directly."
                ))
            if "GITHUB_ENV" in run_cmd and "secrets." in run_cmd:
                findings.append(Finding(
                    rule="R12",
                    severity="high",
                    message=f"Secret written to GITHUB_ENV in job '{job_id}' step {i}. "
                            f"This exposes the secret to all subsequent steps.",
                    file=fname,
                    fix="Pass secrets via step-level env instead of GITHUB_ENV."
                ))
    return findings


def _check_mutable_tags(data: dict, fname: str) -> List[Finding]:
    """R13: Check for actions pinned to mutable tags."""
    findings: List[Finding] = []
    for job_id, job in _iter_jobs(data):
        for i, step in _iter_steps(job):
            ref = _get_action_ref(step)
            if ref is None:
                continue
            if ref.startswith("docker://") or ref.startswith("./") or ref.startswith("../"):
                continue
            if "@" not in ref:
                # No version at all
                findings.append(Finding(
                    rule="R13",
                    severity="high",
                    message=f"Action '{ref}' has no version pin in job '{job_id}' step {i}. "
                            f"This uses the default branch (usually main/master).",
                    file=fname,
                    fix=f"Pin '{ref}' to a specific version tag or commit SHA."
                ))
                continue
            _, _, version = ref.partition("@")
            if _is_sha_pinned(ref):
                continue
            # Check for branch references
            if version.lower() in ("main", "master", "develop", "dev"):
                findings.append(Finding(
                    rule="R13",
                    severity="high",
                    message=f"Action '{ref}' pinned to branch '{version}' in job '{job_id}' step {i}. "
                            f"Branch references can be updated at any time.",
                    file=fname,
                    fix=f"Pin to a specific tag or commit SHA instead of branch '{version}'."
                ))
            elif re.match(r'^v?\d+$', version):
                # Major-only tag like @v4 — mutable
                findings.append(Finding(
                    rule="R13",
                    severity="low",
                    message=f"Action '{ref}' pinned to major tag '{version}' in job '{job_id}' step {i}. "
                            f"Major tags are mutable and can be force-pushed.",
                    file=fname,
                    fix=f"Pin to a commit SHA for maximum security: "
                        f"{ref.split('@')[0]}@<commit-sha> # {version}"
                ))
    return findings


def _check_missing_timeout(data: dict, fname: str) -> List[Finding]:
    """R14: Check for jobs without timeout-minutes."""
    findings: List[Finding] = []
    for job_id, job in _iter_jobs(data):
        if "timeout-minutes" not in job:
            findings.append(Finding(
                rule="R14",
                severity="low",
                message=f"Job '{job_id}' has no timeout-minutes. "
                        f"Default is 360 minutes (6 hours), which can waste runner time "
                        f"if a job hangs.",
                file=fname,
                fix=f"Add 'timeout-minutes: 30' (or appropriate value) to job '{job_id}'."
            ))
    return findings


def _check_token_misuse(data: dict, fname: str) -> List[Finding]:
    """R15: Check for GITHUB_TOKEN used in potentially dangerous ways."""
    findings: List[Finding] = []
    for job_id, job in _iter_jobs(data):
        for i, step in _iter_steps(job):
            run_cmd = step.get("run")
            if not isinstance(run_cmd, str):
                continue
            # Token in curl/wget headers
            if re.search(
                r'(curl|wget)\s.*(-H|--header)\s.*(\$GITHUB_TOKEN|\$\{\{.*github\.token)',
                run_cmd, re.IGNORECASE
            ):
                findings.append(Finding(
                    rule="R15",
                    severity="medium",
                    message=f"GITHUB_TOKEN used in HTTP request header in job '{job_id}' step {i}. "
                            f"Ensure the token isn't sent to untrusted endpoints.",
                    file=fname,
                    fix="Use the gh CLI or GitHub API actions instead of raw curl with tokens."
                ))
            # Token logged or echoed
            if re.search(
                r'echo\s.*(\$GITHUB_TOKEN|\$\{\{.*github\.token|\$\{\{.*secrets\.)',
                run_cmd, re.IGNORECASE
            ):
                findings.append(Finding(
                    rule="R15",
                    severity="high",
                    message=f"Token or secret may be echoed to logs in job '{job_id}' step {i}. "
                            f"GitHub masks known secrets but this is not foolproof.",
                    file=fname,
                    fix="Never echo tokens or secrets. Use 'add-mask' if you must handle them."
                ))
    return findings


# ── Scoring ──────────────────────────────────────────────────────────────────

SEVERITY_SCORES = {
    "critical": 20,
    "high": 10,
    "medium": 5,
    "low": 2,
    "info": 0,
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def compute_grade(findings: List[Finding]) -> Tuple[str, int]:
    """Compute a letter grade and score from findings."""
    total_penalty = sum(SEVERITY_SCORES.get(f.severity, 0) for f in findings)
    score = max(0, 100 - total_penalty)
    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return grade, score


RULE_DESCRIPTIONS = {
    "R01": "Unpinned Actions",
    "R02": "Script Injection",
    "R03": "Excessive Permissions",
    "R04": "Dangerous Triggers",
    "R05": "Secrets in Environment",
    "R06": "Self-Hosted Runner Risks",
    "R07": "Untrusted Checkout",
    "R08": "Artifact Poisoning",
    "R09": "Dangerous Defaults",
    "R10": "Cache Poisoning",
    "R11": "Third-Party Actions",
    "R12": "Secret Exfiltration",
    "R13": "Mutable Tags",
    "R14": "Missing Timeout",
    "R15": "GITHUB_TOKEN Misuse",
}


# ── File Discovery ───────────────────────────────────────────────────────────


def find_workflows(path: str) -> List[str]:
    """Find GitHub Actions workflow files."""
    p = Path(path)
    if p.is_file():
        return [str(p)]

    # Look for .github/workflows/
    workflows_dir = p / ".github" / "workflows"
    if workflows_dir.is_dir():
        return sorted(
            str(f) for f in workflows_dir.iterdir()
            if f.suffix in (".yml", ".yaml")
        )

    # Maybe path is directly the workflows directory
    if p.is_dir():
        yml_files = sorted(
            str(f) for f in p.iterdir()
            if f.suffix in (".yml", ".yaml")
        )
        if yml_files:
            return yml_files

    return []


# ── Output Formatting ────────────────────────────────────────────────────────

SEVERITY_COLORS = {
    "critical": "\033[91m",  # red
    "high": "\033[93m",      # yellow
    "medium": "\033[33m",    # dark yellow
    "low": "\033[36m",       # cyan
    "info": "\033[90m",      # gray
}
RESET = "\033[0m"
BOLD = "\033[1m"


def format_findings(
    all_findings: Dict[str, List[Finding]],
    grade: str,
    score: int,
    verbose: bool = False,
    no_color: bool = False,
) -> str:
    """Format findings for terminal output."""
    lines: List[str] = []

    total_findings = sum(len(f) for f in all_findings.values())
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for findings in all_findings.values():
        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    # Header
    b = BOLD if not no_color else ""
    r = RESET if not no_color else ""

    lines.append(f"\n{b}actionaudit{r} — GitHub Actions Workflow Security Auditor\n")

    # Summary
    files_scanned = len(all_findings)
    lines.append(f"  Files scanned: {files_scanned}")
    lines.append(f"  Findings:      {total_findings}")

    sev_parts = []
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = severity_counts[sev]
        if count > 0:
            c = SEVERITY_COLORS[sev] if not no_color else ""
            sev_parts.append(f"{c}{count} {sev}{r}")
    if sev_parts:
        lines.append(f"  Severity:      {', '.join(sev_parts)}")

    # Grade
    grade_color = ""
    if not no_color:
        if score >= 85:
            grade_color = "\033[92m"  # green
        elif score >= 65:
            grade_color = "\033[93m"  # yellow
        else:
            grade_color = "\033[91m"  # red

    lines.append(f"\n  {b}Grade: {grade_color}{grade} ({score}/100){r}\n")

    if total_findings == 0:
        lines.append(f"  {SEVERITY_COLORS.get('info', '') if not no_color else ''}✓ No security issues found{r}\n")
        return "\n".join(lines)

    # Per-file findings
    for filepath, findings in sorted(all_findings.items()):
        if not findings:
            continue
        fname = os.path.basename(filepath)
        lines.append(f"  {b}── {fname} ──{r}")
        sorted_findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 5))
        for f in sorted_findings:
            sev_c = SEVERITY_COLORS.get(f.severity, "") if not no_color else ""
            sev_tag = f"[{f.severity.upper()}]"
            rule_desc = RULE_DESCRIPTIONS.get(f.rule, f.rule)
            lines.append(f"    {sev_c}{sev_tag:12}{r} {b}{f.rule}{r}: {rule_desc}")
            lines.append(f"               {f.message}")
            if verbose and f.fix:
                lines.append(f"               {b}Fix:{r} {f.fix}")
            lines.append("")

    return "\n".join(lines)


def format_json(
    all_findings: Dict[str, List[Finding]],
    grade: str,
    score: int,
) -> str:
    """Format findings as JSON."""
    total = sum(len(f) for f in all_findings.values())
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    findings_list = []
    for filepath, findings in all_findings.items():
        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
            findings_list.append({
                "rule": f.rule,
                "rule_name": RULE_DESCRIPTIONS.get(f.rule, f.rule),
                "severity": f.severity,
                "message": f.message,
                "file": f.file,
                "fix": f.fix,
            })

    output = {
        "version": __version__,
        "grade": grade,
        "score": score,
        "total_findings": total,
        "severity_counts": severity_counts,
        "files_scanned": len(all_findings),
        "findings": findings_list,
    }
    return json.dumps(output, indent=2)


# ── Main ─────────────────────────────────────────────────────────────────────


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="actionaudit",
        description="GitHub Actions Workflow Security Auditor. "
                    "Scans .github/workflows/*.yml for security vulnerabilities.",
    )
    parser.add_argument(
        "path", nargs="?", default=".",
        help="Path to repo, workflow directory, or single .yml file (default: .)",
    )
    parser.add_argument(
        "--json", dest="json_output", action="store_true",
        help="Output results as JSON",
    )
    parser.add_argument(
        "--check", action="store_true",
        help="CI mode: exit with code 1 if any findings",
    )
    parser.add_argument(
        "--severity", default="low",
        choices=["critical", "high", "medium", "low", "info"],
        help="Minimum severity to report (default: low)",
    )
    parser.add_argument(
        "--ignore", default="",
        help="Comma-separated list of rules to ignore (e.g., R01,R14)",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="Show fix suggestions",
    )
    parser.add_argument(
        "--no-color", action="store_true",
        help="Disable colored output",
    )
    parser.add_argument(
        "--list-rules", action="store_true",
        help="List all rules and exit",
    )
    parser.add_argument(
        "--version", action="version",
        version=f"actionaudit {__version__}",
    )
    args = parser.parse_args()

    if args.list_rules:
        print("\nactionaudit rules:\n")
        for rule_id, desc in sorted(RULE_DESCRIPTIONS.items()):
            print(f"  {rule_id}: {desc}")
        print()
        return 0

    # Find workflows
    workflows = find_workflows(args.path)
    if not workflows:
        if not args.json_output:
            print(f"No workflow files found in '{args.path}'")
            print("Expected: .github/workflows/*.yml")
        else:
            print(json.dumps({"error": f"No workflow files found in '{args.path}'"}))
        return 1

    # Parse ignore rules
    rules_ignore = set()
    if args.ignore:
        rules_ignore = {r.strip().upper() for r in args.ignore.split(",")}

    # Severity filter
    min_sev_order = SEVERITY_ORDER.get(args.severity, 3)

    # Scan workflows
    all_findings: Dict[str, List[Finding]] = {}
    for wf_path in workflows:
        try:
            with open(wf_path, "r", encoding="utf-8") as f:
                content = f.read()
            data = _yaml_parse(content)
            findings = audit_workflow(wf_path, data, rules_ignore)
            # Apply severity filter
            findings = [
                f for f in findings
                if SEVERITY_ORDER.get(f.severity, 5) <= min_sev_order
            ]
            all_findings[wf_path] = findings
        except Exception as e:
            all_findings[wf_path] = [Finding(
                rule="ERR",
                severity="info",
                message=f"Failed to parse: {e}",
                file=os.path.basename(wf_path),
            )]

    # Compute combined grade
    combined = []
    for findings in all_findings.values():
        combined.extend(findings)
    grade, score = compute_grade(combined)

    # Output
    if args.json_output:
        print(format_json(all_findings, grade, score))
    else:
        no_color = args.no_color or not sys.stdout.isatty()
        print(format_findings(all_findings, grade, score, args.verbose, no_color))

    # Exit code
    if args.check and combined:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
