"""Fail unless every key of EXPECTED, a TOML file, is in TARGET with the same value (tables are
compared key by key, so TARGET may hold more keys and more tables than EXPECTED).

usage: check-toml-conformance.py EXPECTED TARGET LABEL

EXPECTED holds the sections and keys a repository's pyproject.toml must carry. Run by
ci.yml's python-config-conformance job, once for ruff and once for mypy, against the expected
files of the pinned onsa commit.
"""

import sys
import tomllib

# The exit statuses of every conformance script: 1 a difference was found, 2 the check could not run.
EXIT_FINDINGS = 1
EXIT_REFUSED = 2


def load(path: str) -> dict:
    with open(path, "rb") as handle:
        return tomllib.load(handle)


def find_errors(expected: dict, actual: dict, path: tuple[str, ...] = ()) -> list[str]:
    """The differences of ACTUAL from EXPECTED: a table of EXPECTED is searched key by key (ACTUAL
    may hold more keys and more tables), and any other value must be equal."""
    errors = []
    for key, expected_value in expected.items():
        name = ".".join((*path, key))
        if key not in actual:
            errors.append(f"{name}: missing (expected {expected_value!r})")
            continue
        actual_value = actual[key]
        if isinstance(expected_value, dict):
            if isinstance(actual_value, dict):
                errors.extend(find_errors(expected_value, actual_value, (*path, key)))
            else:
                errors.append(f"{name}: {actual_value!r} is not a table")
        elif actual_value != expected_value:
            errors.append(f"{name}: {actual_value!r} != {expected_value!r}")
    return errors


def main(arguments: list[str]) -> int:
    if len(arguments) != 3:
        sys.stderr.write("usage: check-toml-conformance.py EXPECTED TARGET LABEL\n")
        return EXIT_REFUSED
    expected_path, target_path, label = arguments
    try:
        expected = load(expected_path)
    except (OSError, tomllib.TOMLDecodeError) as error:
        # onsa's own file: nothing the checked repository did can explain it.
        sys.stderr.write(f"::error::cannot read the expected {label} config {expected_path}: {error}\n")
        return EXIT_REFUSED
    if not all(isinstance(values, dict) for values in expected.values()):
        sys.stderr.write(f"::error::the expected {label} config {expected_path} holds a value that is not a table\n")
        return EXIT_REFUSED
    try:
        actual = load(target_path)
    except (OSError, tomllib.TOMLDecodeError) as error:
        sys.stderr.write(f"::error::cannot read {target_path}: {error}\n")
        return EXIT_FINDINGS
    errors = find_errors(expected, actual)
    if errors:
        for error in errors:
            sys.stderr.write(f"::error::{error}\n")
        return EXIT_FINDINGS
    sys.stdout.write(f"{label} config: all mandatory flags present\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
