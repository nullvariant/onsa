#!/usr/bin/env python3
"""audit-dependencies.py REPOSITORY

Audits every dependency a repository declares for known vulnerabilities, from its lockfiles
alone: nothing is installed and no setting of the repository is read, so neither the code of a
dependency nor a file a commit changes can weaken the audit. Run by dependency-audit.yml.

Fails on a vulnerability of any severity, on a manifest that declares dependencies without the
lockfile of its language (pnpm-lock.yaml, pylock.toml), and on a lockfile or a requirements file
of another tool, which the audit would otherwise pass over in silence. Refuses when an audit
could not be completed: that is not the same as finding nothing. A repository that declares no
dependency passes.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path, PurePosixPath

EXIT_FINDINGS = 1
EXIT_REFUSED = 2

PNPM_LOCKFILE = "pnpm-lock.yaml"
PYTHON_LOCKFILE = "pylock.toml"
# The names PEP 751 gives a lockfile: pylock.toml and pylock.<name>.toml.
PYTHON_LOCKFILE_NAME = re.compile(r"^pylock(\.[^.]+)?\.toml$")
OTHER_DEPENDENCY_FILE_NAME = re.compile(
    r"^(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|bun\.lockb?"
    r"|uv\.lock|poetry\.lock|pdm\.lock|Pipfile\.lock|requirements[^/]*\.txt)$"
)
PACKAGE_JSON_FIELDS = ("dependencies", "devDependencies", "optionalDependencies")
PIP_AUDIT_COMMAND = (
    "uv", "tool", "run", "--no-config", "--no-build", "--from", "pip-audit>=2.10,<2.11",
    "pip-audit", "--locked", ".", "--format", "json", "--progress-spinner", "off",
)  # fmt: skip


class AuditRefusedError(Exception):
    """The audit could not be completed."""


def list_tracked_files(repository: Path) -> list[PurePosixPath]:
    result = subprocess.run(
        ["git", "-C", str(repository), "ls-files", "-z"], capture_output=True, check=False
    )
    if result.returncode != 0:
        raise AuditRefusedError(f"git ls-files failed: {result.stderr.decode(errors='replace')}")
    return [PurePosixPath(name) for name in result.stdout.decode().split("\0") if name]


def declares_dependencies(repository: Path, manifest: PurePosixPath) -> bool:
    path = repository / manifest
    try:
        if manifest.name == "package.json":
            package = json.loads(path.read_text(encoding="utf-8"))
            return any(package.get(field) for field in PACKAGE_JSON_FIELDS)
        document = tomllib.loads(path.read_text(encoding="utf-8"))
        project = document.get("project", {})
        return bool(
            project.get("dependencies")
            or project.get("optional-dependencies")
            or document.get("dependency-groups")
        )
    except (OSError, ValueError, AttributeError) as error:
        raise AuditRefusedError(f"{manifest} cannot be read: {error}") from error


def find_declaration_problems(repository: Path, files: list[PurePosixPath]) -> list[str]:
    tracked = set(files)
    problems = [
        f"{file} is not the lockfile format of this ecosystem (pnpm-lock.yaml, pylock.toml), "
        "so what it pins is not audited"
        for file in files
        if OTHER_DEPENDENCY_FILE_NAME.match(file.name)
    ]
    lockfile_of = {"package.json": PNPM_LOCKFILE, "pyproject.toml": PYTHON_LOCKFILE}
    for file in files:
        lockfile = lockfile_of.get(file.name)
        if lockfile is None or not declares_dependencies(repository, file):
            continue
        # A package of a workspace is locked by the lockfile of a directory above it.
        if not any(directory / lockfile in tracked for directory in file.parents):
            problems.append(f"{file} declares dependencies but no {lockfile} locks them")
    return problems


def run_json_audit(command: tuple[str, ...], directory: Path, source: str) -> dict:
    try:
        result = subprocess.run(
            command, cwd=directory, capture_output=True, text=True, check=False
        )
    except OSError as error:
        raise AuditRefusedError(f"{source}: {command[0]} cannot be run: {error}") from error
    try:
        report = json.loads(result.stdout)
    except ValueError as error:
        output = (result.stderr or result.stdout).strip()
        raise AuditRefusedError(f"{source}: the audit gave no report: {output}") from error
    if not isinstance(report, dict) or "error" in report:
        raise AuditRefusedError(f"{source}: the audit failed: {report}")
    return report


def audit_pnpm_lockfile(content: Path, directory: Path, source: str) -> list[str]:
    shutil.copyfile(content, directory / PNPM_LOCKFILE)
    # An empty manifest, not the repository's: its packageManager would choose the pnpm that audits.
    (directory / "package.json").write_text("{}\n", encoding="utf-8")
    report = run_json_audit(("pnpm", "audit", "--json"), directory, source)
    try:
        advisories = report["advisories"].values()
        counted = sum(report["metadata"]["vulnerabilities"].values())
        problems = [
            f"{source}: {advisory['severity']}: {advisory['module_name']} "
            f"{', '.join(sorted({finding['version'] for finding in advisory['findings']}))}: "
            f"{advisory['title']} (fixed in {advisory['patched_versions']}; {advisory['url']})"
            for advisory in advisories
        ]
    except (KeyError, TypeError, AttributeError) as error:
        raise AuditRefusedError(f"{source}: the report has an unknown form: {error!r}") from error
    if counted and not problems:
        raise AuditRefusedError(f"{source}: {counted} vulnerabilities counted, none listed")
    return problems


def audit_python_lockfile(content: Path, directory: Path, source: str) -> list[str]:
    shutil.copyfile(content, directory / PYTHON_LOCKFILE)
    report = run_json_audit(PIP_AUDIT_COMMAND, directory, source)
    problems = []
    try:
        for dependency in report["dependencies"]:
            if "skip_reason" in dependency:
                raise AuditRefusedError(
                    f"{source}: {dependency['name']} was not audited: {dependency['skip_reason']}"
                )
            problems.extend(
                f"{source}: {dependency['name']} {dependency['version']}: {vulnerability['id']} "
                f"(fixed in {', '.join(vulnerability['fix_versions']) or 'no version yet'})"
                for vulnerability in dependency["vulns"]
            )
    except (KeyError, TypeError) as error:
        raise AuditRefusedError(f"{source}: the report has an unknown form: {error!r}") from error
    return problems


def audit_lockfiles(repository: Path, files: list[PurePosixPath]) -> tuple[int, list[str]]:
    audited, problems = 0, []
    for file in files:
        if file.name == PNPM_LOCKFILE:
            audit = audit_pnpm_lockfile
        elif PYTHON_LOCKFILE_NAME.match(file.name):
            audit = audit_python_lockfile
        else:
            continue
        with tempfile.TemporaryDirectory(prefix="onsa-audit-") as directory:
            problems.extend(audit(repository / file, Path(directory), str(file)))
        audited += 1
    return audited, problems


def main(arguments: list[str]) -> int:
    if len(arguments) != 1:
        print("usage: audit-dependencies.py REPOSITORY", file=sys.stderr)
        return EXIT_REFUSED
    repository = Path(arguments[0])
    try:
        files = list_tracked_files(repository)
        problems = find_declaration_problems(repository, files)
        audited, vulnerabilities = audit_lockfiles(repository, files)
    except AuditRefusedError as error:
        print(f"::error::{error}")
        return EXIT_REFUSED
    problems.extend(vulnerabilities)
    for problem in problems:
        print(f"::error::{problem}")
    if problems:
        print(f"{len(problems)} problems in the dependencies ({audited} lockfiles audited)")
        return EXIT_FINDINGS
    print(f"No known vulnerabilities ({audited} lockfiles audited)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
