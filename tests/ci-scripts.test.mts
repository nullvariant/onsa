import {
	chmodSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { writeFiles } from "./support/files.mjs";
import { repositoryRoot } from "./support/paths.mjs";
import { createCleanEnvironment, runCommand } from "./support/process.mjs";

// The statuses every conformance script uses: 1 a difference, 2 the check could not run.
const EXIT_FINDINGS = 1;
const EXIT_REFUSED = 2;

function runCiScript(script: string, args: string[]) {
	const result = runCommand(
		"bash",
		[join(repositoryRoot, "scripts/ci", script), ...args],
		{ env: createCleanEnvironment() },
	);
	return { status: result.status, output: result.stdout + result.stderr };
}

function checkGitignore(baselinePath: string, gitignorePath: string) {
	return runCiScript("check-gitignore-conformance.sh", [
		baselinePath,
		gitignorePath,
	]);
}

function checkPython(pyprojectPath: string, expectedDirectory: string) {
	return runCiScript("check-python-config-conformance.sh", [
		pyprojectPath,
		expectedDirectory,
	]);
}

describe("scripts/ci conformance checks", () => {
	let directory = "";

	beforeEach(() => {
		directory = mkdtempSync(join(tmpdir(), "onsa-ci-"));
	});

	afterEach(() => {
		rmSync(directory, { recursive: true, force: true });
	});

	describe("check-callers-conformance.sh", () => {
		const templates = join(repositoryRoot, "configs/workflows");
		const pin = `@${"a".repeat(40)} # v1.2.3`;

		/** What a repository has after it copied and pinned every template. */
		function copyCallers(): Record<string, string> {
			const names = readdirSync(templates);
			expect(names.length).toBeGreaterThanOrEqual(3);
			return Object.fromEntries(
				names.map((name) => [
					name.replace("-caller.yml", ".yml"),
					readFileSync(join(templates, name), "utf8").replace(
						/@0{40} # vX\.Y\.Z/,
						pin,
					),
				]),
			);
		}

		function checkCallers(callers: Record<string, string>) {
			writeFiles(directory, callers);
			return runCiScript("check-callers-conformance.sh", [
				templates,
				directory,
			]);
		}

		it("passes copies that differ from the templates in the pin only", () => {
			const result = checkCallers({ ...copyCallers(), "ci.yml": "name: CI\n" });
			expect(result.status, result.output).toBe(0);
		});

		it("names every caller that is missing", () => {
			const callers = copyCallers();
			delete callers["dependency-audit.yml"];
			delete callers["secret-scan-audit.yml"];
			const result = checkCallers(callers);
			expect(result.status).toBe(EXIT_FINDINGS);
			expect(result.output).toContain("dependency-audit.yml is missing");
			expect(result.output).toContain("secret-scan-audit.yml is missing");
		});

		it("fails a copy with an edit beside the pin", () => {
			const callers = copyCallers();
			callers["dependency-audit.yml"] = callers["dependency-audit.yml"].replace(
				"  pull_request:\n",
				"",
			);
			const result = checkCallers(callers);
			expect(result.status).toBe(EXIT_FINDINGS);
			expect(result.output).toContain("dependency-audit.yml differs");
		});

		it("refuses when onsa's templates are not there", () => {
			const result = runCiScript("check-callers-conformance.sh", [
				join(directory, "none"),
				directory,
			]);
			expect(result.status).toBe(EXIT_REFUSED);
		});
	});

	describe("check-gitignore-conformance.sh", () => {
		const baseline = "# comment\n\n.env\n*.pem\n";

		it("passes a .gitignore that holds every line of the baseline", () => {
			writeFiles(directory, {
				baseline,
				".gitignore": "node_modules\n.env\n*.pem\n",
			});
			const result = checkGitignore(
				join(directory, "baseline"),
				join(directory, ".gitignore"),
			);
			expect(result.status, result.output).toBe(0);
		});

		it("fails, naming the line, when one is missing", () => {
			writeFiles(directory, { baseline, ".gitignore": ".env\n" });
			const result = checkGitignore(
				join(directory, "baseline"),
				join(directory, ".gitignore"),
			);
			expect(result.status).toBe(EXIT_FINDINGS);
			expect(result.output).toContain("Missing baseline entry: *.pem");
		});

		it("fails when the .gitignore does not exist", () => {
			writeFiles(directory, { baseline });
			const result = checkGitignore(
				join(directory, "baseline"),
				join(directory, "missing"),
			);
			expect(result.status).toBe(EXIT_FINDINGS);
			expect(result.output).toContain(".gitignore not found");
		});

		it("refuses when onsa's baseline does not exist, which nothing in the checked repository explains", () => {
			writeFiles(directory, { ".gitignore": ".env\n" });
			const result = checkGitignore(
				join(directory, "no-baseline"),
				join(directory, ".gitignore"),
			);
			expect(result.status).toBe(EXIT_REFUSED);
			expect(result.output).toContain("Baseline template not found");
		});

		it("refuses when onsa's baseline is not readable", () => {
			writeFiles(directory, { baseline, ".gitignore": ".env\n*.pem\n" });
			chmodSync(join(directory, "baseline"), 0o000);
			const result = checkGitignore(
				join(directory, "baseline"),
				join(directory, ".gitignore"),
			);
			chmodSync(join(directory, "baseline"), 0o644);
			// Root reads any file; there the case cannot arise and nothing is asserted.
			if (process.getuid?.() !== 0) {
				expect(result.status).toBe(EXIT_REFUSED);
				expect(result.output).toContain("not readable");
			}
		});

		it("refuses, not fails, when both the baseline and the .gitignore are missing: onsa's input is looked at first", () => {
			const result = checkGitignore(
				join(directory, "no-baseline"),
				join(directory, "no-gitignore"),
			);
			expect(result.status).toBe(EXIT_REFUSED);
			expect(result.output).toContain("Baseline template not found");
		});

		it("refuses a wrong call", () => {
			const result = runCiScript("check-gitignore-conformance.sh", []);
			expect(result.status).toBe(EXIT_REFUSED);
			expect(result.output).toContain("usage: check-gitignore-conformance.sh");
		});
	});

	describe("check-python-config-conformance.sh", () => {
		const expected = {
			"expected/ruff.expected.toml": "[tool.ruff]\nline-length = 88\n",
			"expected/mypy.expected.toml": "[tool.mypy]\nstrict = true\n",
		};

		it("passes a pyproject that carries the expected keys of both tools", () => {
			writeFiles(directory, {
				...expected,
				"pyproject.toml":
					"[tool.ruff]\nline-length = 88\n\n[tool.mypy]\nstrict = true\n",
			});
			const result = checkPython(
				join(directory, "pyproject.toml"),
				join(directory, "expected"),
			);
			expect(result.status, result.output).toBe(0);
		});

		it("reports both tools when both differ", () => {
			writeFiles(directory, {
				...expected,
				"pyproject.toml": "[tool.ruff]\nline-length = 100\n",
			});
			const result = checkPython(
				join(directory, "pyproject.toml"),
				join(directory, "expected"),
			);
			expect(result.status).toBe(EXIT_FINDINGS);
			expect(result.output).toContain("--- Checking ruff config ---");
			expect(result.output).toContain("--- Checking mypy config ---");
			expect(result.output).toContain("tool.ruff.line-length: 100 != 88");
			expect(result.output).toContain("tool.mypy: missing");
		});

		it.each([
			[
				"ruff",
				"[tool.ruff]\nline-length = 88\n",
				'[tool.ruff]\nline-length = 88\nexclude = ["build"]\n\n[tool.ruff.lint]\nselect = ["E"]\n\n[tool.mypy]\nstrict = true\n',
			],
			[
				"mypy",
				"[tool.mypy]\nstrict = true\n",
				'[tool.ruff]\nline-length = 88\n\n[tool.mypy]\nstrict = true\nwarn_unused_ignores = true\n\n[tool.mypy.overrides]\nmodule = "x"\n',
			],
		])("passes a pyproject that adds keys and tables to the %s ones the expected file asks for", (tool, expectedText, pyproject) => {
			writeFiles(directory, {
				...expected,
				[`expected/${tool}.expected.toml`]: expectedText,
				"pyproject.toml": pyproject,
			});
			const result = checkPython(
				join(directory, "pyproject.toml"),
				join(directory, "expected"),
			);
			expect(result.status, result.output).toBe(0);
		});

		it.each([
			[
				"ruff",
				'[tool.ruff.lint]\nselect = ["E", "F"]\n',
				'[tool.ruff.lint]\nselect = ["E"]\n\n[tool.mypy]\nstrict = true\n',
				"tool.ruff.lint.select:",
			],
			[
				"mypy",
				"[tool.mypy]\nstrict = true\n\n[tool.mypy.overrides]\nignore_errors = false\n",
				"[tool.ruff]\nline-length = 88\n\n[tool.mypy]\nstrict = true\n",
				"tool.mypy.overrides: missing",
			],
			[
				"mypy",
				"[tool.mypy]\nstrict = true\n",
				"[tool.ruff]\nline-length = 88\n\n[tool]\nmypy = 3\n",
				"tool.mypy: 3 is not a table",
			],
		])("reports a difference of one nested value of the %s config by its path", (tool, expectedText, pyproject, reported) => {
			writeFiles(directory, {
				...expected,
				[`expected/${tool}.expected.toml`]: expectedText,
				"pyproject.toml": pyproject,
			});
			const result = checkPython(
				join(directory, "pyproject.toml"),
				join(directory, "expected"),
			);
			expect(result.status).toBe(EXIT_FINDINGS);
			expect(result.output).toContain(reported);
		});

		it("fails a pyproject that is not valid TOML, which is the checked repository's fault", () => {
			writeFiles(directory, {
				...expected,
				"pyproject.toml": "this is [not toml\n",
			});
			const result = checkPython(
				join(directory, "pyproject.toml"),
				join(directory, "expected"),
			);
			expect(result.status).toBe(EXIT_FINDINGS);
			expect(result.output).toContain("cannot read");
		});

		it("fails without a pyproject", () => {
			writeFiles(directory, expected);
			const result = checkPython(
				join(directory, "none"),
				join(directory, "expected"),
			);
			expect(result.status).toBe(EXIT_FINDINGS);
			expect(result.output).toContain("pyproject.toml not found");
		});

		it.each([
			["the ruff expected file", "ruff"],
			["the mypy expected file", "mypy"],
		])("refuses when %s is missing, before it looks at the pyproject", (_label, tool) => {
			writeFiles(directory, {
				...expected,
				"pyproject.toml": "[tool.ruff]\nline-length = 100\n",
			});
			rmSync(join(directory, `expected/${tool}.expected.toml`));
			const result = checkPython(
				join(directory, "pyproject.toml"),
				join(directory, "expected"),
			);
			expect(result.status).toBe(EXIT_REFUSED);
			expect(result.output).toContain(
				`cannot read the expected ${tool} config`,
			);
			expect(result.output).not.toContain("--- Checking");
		});

		it("refuses, not fails, when onsa's expected files are missing and the pyproject is too", () => {
			const result = checkPython(
				join(directory, "none"),
				join(directory, "no-expected"),
			);
			expect(result.status).toBe(EXIT_REFUSED);
			expect(result.output).toContain("cannot read the expected");
		});

		it("refuses when an expected file is not valid TOML, and that outranks a difference found in the other tool", () => {
			writeFiles(directory, {
				"expected/ruff.expected.toml": "[tool.ruff]\nline-length = 88\n",
				"expected/mypy.expected.toml": "this is [not toml\n",
				"pyproject.toml": "[tool.ruff]\nline-length = 100\n",
			});
			const result = checkPython(
				join(directory, "pyproject.toml"),
				join(directory, "expected"),
			);
			expect(result.status).toBe(EXIT_REFUSED);
			expect(result.output).toContain("tool.ruff.line-length: 100 != 88");
			expect(result.output).toContain("cannot read the expected mypy config");
		});

		it("refuses when an expected value is not a table", () => {
			writeFiles(directory, {
				"expected/ruff.expected.toml": "answer = 42\n",
				"expected/mypy.expected.toml": "[tool.mypy]\nstrict = true\n",
				"pyproject.toml": "[tool.ruff]\nline-length = 88\n",
			});
			const result = checkPython(
				join(directory, "pyproject.toml"),
				join(directory, "expected"),
			);
			expect(result.status).toBe(EXIT_REFUSED);
			expect(result.output).toContain("holds a value that is not a table");
		});

		it("refuses a wrong call", () => {
			const result = runCiScript("check-python-config-conformance.sh", []);
			expect(result.status).toBe(EXIT_REFUSED);
			expect(result.output).toContain(
				"usage: check-python-config-conformance.sh",
			);
		});
	});
});
