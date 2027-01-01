#!/usr/bin/env python3
"""Audit GitHub Actions workflows for mistakes that let outsiders run code or steal secrets."""
import argparse
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

import yaml

__version__ = "0.1.0"
RANK = {"high": 3, "medium": 2, "low": 1}
# Text an outsider controls. Pasted into a script, it runs as shell code.
UNTRUSTED = re.compile(
    r"\$\{\{\s*(github\.head_ref|github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label))"
    r"|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|head_commit\.message"
    r"|head_commit\.author\.(?:name|email)|commits[^}]*\.message|pages[^}]*\.page_name"
    r"|workflow_run\.(?:head_branch|display_title|head_commit\.message)))\s*\}\}")
INPUT = re.compile(r"\$\{\{\s*inputs\.([\w-]+)\s*\}\}")
PR_HEAD = re.compile(r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs/pull/"
                     r"|github\.event\.workflow_run\.head_(sha|branch)")


def as_dict(value):
    return value if isinstance(value, dict) else {}


def triggers(workflow):
    # YAML 1.1 reads a bare "on" key as the boolean True.
    on = workflow.get("on", workflow.get(True))
    if isinstance(on, str):
        return {on}
    # Anything else is not a list of events.
    return {str(event) for event in on} if isinstance(on, (list, dict)) else set()


def audit(workflow):
    """Return (severity, place, problem) for one parsed workflow."""
    found = []
    events = triggers(workflow)
    top = workflow.get("permissions")
    if top == "write-all":
        found.append(("high", "permissions", "the token can write to everything"))
    runs = as_dict(workflow.get("runs"))
    if runs.get("using") == "composite" and isinstance(runs.get("steps"), list):
        for number, step in enumerate(runs["steps"], 1):
            step, place = as_dict(step), f"runs.steps[{number}]"
            found.extend(audit_step(step, place, events))
            for name in sorted(set(INPUT.findall(str(step.get("run", ""))))):
                found.append(("medium", place, f"inputs.{name} is pasted into a script; pass it through env instead"))
    for name, job in as_dict(workflow.get("jobs")).items():
        job = as_dict(job)
        place = f"jobs.{name}"
        perms = job.get("permissions", top)
        if job.get("permissions") == "write-all":
            found.append(("high", place, "the token can write to everything"))
        elif perms is None:
            found.append(("low", place, "no permissions block, so the token gets the repository default"))
        if job.get("secrets") == "inherit":
            found.append(("medium", place, "every secret is handed to the called workflow"))
        runs_on = job.get("runs-on")
        labels = runs_on if isinstance(runs_on, list) else [runs_on]
        if "self-hosted" in labels and events & {"pull_request", "pull_request_target"}:
            found.append(("high", place, "pull requests run on your own machine (self-hosted runner)"))
        steps = job.get("steps") if isinstance(job.get("steps"), list) else []
        for number, step in enumerate(steps, 1):
            found.extend(audit_step(as_dict(step), f"{place}.steps[{number}]", events))
        if "uses" in job:
            found.extend(audit_uses(str(job["uses"]), place))
    return found


def audit_uses(uses, place):
    if uses.startswith(("./", "docker://")) or "@" not in uses:
        return []
    action, ref = uses.rsplit("@", 1)
    if re.fullmatch(r"[0-9a-f]{40}", ref):
        return []
    official = action.split("/")[0] in {"actions", "github"}
    return [("low" if official else "medium", place,
             f"{action} is pinned to '{ref}', which can be moved; pin the full commit hash")]


def audit_step(step, place, events):
    found = []
    uses = str(step.get("uses", ""))
    found.extend(audit_uses(uses, place))
    inputs = as_dict(step.get("with"))
    privileged = sorted(events & {"pull_request_target", "workflow_run"})
    if uses.startswith("actions/checkout@") and privileged:
        if PR_HEAD.search(str(inputs.get("ref", ""))):
            found.append(("high", place, f"{privileged[0]} checks out the pull request's code with your secrets"))
    script = str(step.get("run", ""))
    if uses.startswith("actions/github-script@"):
        script = str(inputs.get("script", ""))
    for field in sorted(set(UNTRUSTED.findall(script))):
        found.append(("high", place, f"{field} is pasted into a script; pass it through env instead"))
    if re.search(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b", script):
        found.append(("medium", place, "a downloaded script is run without being checked"))
    if str(as_dict(step.get("env")).get("ACTIONS_ALLOW_UNSECURE_COMMANDS", "")).lower() == "true":
        found.append(("high", place, "ACTIONS_ALLOW_UNSECURE_COMMANDS lets log output set variables"))
    return found


def annotation(r):
    def escape(text, extra=""):
        for old, new in [("%", "%25"), ("\r", "%0D"), ("\n", "%0A")] + [(c, f"%{ord(c):02X}") for c in extra]:
            text = text.replace(old, new)
        return text
    level = {"high": "error", "medium": "warning", "low": "notice"}[r["severity"]]
    return f"::{level} file={escape(r['file'], ':,')}::{escape(r['place'] + ': ' + r['problem'])}"


def known_key(r):
    # Adding a step moves the numbers of the ones after it.
    return r["file"], re.sub(r"steps\[\d+\]", "steps", r["place"]), r["problem"]


def without_known(results, baseline):
    """Leave out the findings an earlier --json run already listed."""
    data = json.loads(Path(baseline).read_text(encoding="utf-8-sig"))
    if not isinstance(data, list) or not all(
            isinstance(r, dict) and all(isinstance(r.get(k), str) for k in ("file", "place", "problem")) for r in data):
        raise ValueError("not a baseline: save one with --json")
    known = Counter(known_key(r) for r in data)
    fresh = []
    for r in results:
        if known[known_key(r)] > 0:
            known[known_key(r)] -= 1
        else:
            fresh.append(r)
    return fresh


def files_in(names):
    for name in names:
        path = Path(name)
        if path.is_dir():
            folder = path / ".github" / "workflows"
            folder = folder if folder.is_dir() else path
            found = {p for p in folder.iterdir() if p.suffix in {".yml", ".yaml"}}
            # Actions kept in the same repository run with the same secrets.
            for pattern in ("action.yml", "action.yaml", ".github/actions/**/action.yml",
                            ".github/actions/**/action.yaml"):
                found.update(path.glob(pattern))
            yield from sorted(found)
        else:
            yield path


def main(argv=None):
    parser = argparse.ArgumentParser(prog="actions-audit", description=__doc__)
    parser.add_argument("paths", nargs="*", default=["."], help="workflow files or a repository folder")
    parser.add_argument("--github", action="store_true", help="annotate findings in GitHub Actions")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--baseline", help="--json output of an earlier run; only report what is new")
    parser.add_argument("--fail-on", choices=list(RANK) + ["never"], default="high")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    results, broken, count = [], False, 0
    for path in files_in(args.paths):
        try:
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, RecursionError, yaml.YAMLError) as error:
            print(f"actions-audit: {path}: {str(error).splitlines()[0]}", file=sys.stderr)
            broken = True
            continue
        count += 1
        results += [{"file": str(path), "severity": s, "place": p, "problem": m}
                    for s, p, m in audit(as_dict(workflow))]
    if not count and not broken:
        print("actions-audit: no workflow files found", file=sys.stderr)
        return 2
    if args.baseline:
        try:
            results = without_known(results, args.baseline)
        except (OSError, ValueError) as error:
            print(f"actions-audit: {args.baseline}: {error}", file=sys.stderr)
            return 2
    results.sort(key=lambda r: -RANK[r["severity"]])
    if args.json:
        print(json.dumps(results, indent=2))
    elif args.github:
        for r in results:
            print(annotation(r))
    else:
        for r in results:
            print(f"[{r['severity']}] {r['file']} {r['place']}: {r['problem']}")
        print(f"{len(results)} finding(s) in {count} file(s)")
    if broken:
        return 2
    limit = RANK.get(args.fail_on, 99)
    return 1 if any(RANK[r["severity"]] >= limit for r in results) else 0


def run():
    """main(), but quiet when the reader of a pipe stops early, as `head` does."""
    # Redirected output on Windows cannot hold every letter that a name can.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        code = main()
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # Send what is still buffered nowhere, so that exiting stays quiet too.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


if __name__ == "__main__":
    raise SystemExit(run())
