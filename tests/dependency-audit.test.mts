import { chmodSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { writeFiles } from "./support/files.mjs";
import { repositoryRoot } from "./support/paths.mjs";
import { createCleanEnvironment, runCommand } from "./support/process.mjs";

const EXIT_FINDINGS = 1;
const EXIT_REFUSED = 2;

const advisory = {
	module_name: "left-pad",
	severity: "low",
	title: "Pads too far",
	patched_versions: ">=2.0.0",
	url: "https://example.test/advisory",
	findings: [{ version: "1.0.0" }],
};
const cleanPnpmReport = {
	advisories: {},
	metadata: { vulnerabilities: { low: 0 } },
};
const vulnerablePnpmReport = {
	advisories: { 1: advisory },
	metadata: { vulnerabilities: { low: 1 } },
};
const cleanPythonReport = {
	dependencies: [{ name: "pyyaml", version: "6.0.3", vulns: [] }],
};

// The registries' answers change from day to day, so pnpm and uv are stand-ins that print a
// report and record where they ran and what they were given.
describe("scripts/ci/audit-dependencies.py", () => {
	let root = "";
	let repository = "";

	beforeEach(() => {
		root = mkdtempSync(join(tmpdir(), "onsa-dependency-audit-"));
		repository = join(root, "repository");
		mkdirSync(repository);
	});

	afterEach(() => {
		rmSync(root, { recursive: true, force: true });
	});

	function audit(
		files: Record<string, string>,
		reports: { pnpm?: string; uv?: string } = {},
	) {
		writeFiles(repository, files);
		const bin = join(root, "bin");
		const { pnpm = JSON.stringify(cleanPnpmReport) } = reports;
		const { uv = JSON.stringify(cleanPythonReport) } = reports;
		writeFiles(bin, {
			"pnpm-report": pnpm,
			"uv-report": uv,
			pnpm: `#!/bin/sh\n{ echo "pnpm $*"; ls -A; cat package.json; } >> "${root}/calls"\ncat "${bin}/pnpm-report"\nexit 1\n`,
			uv: `#!/bin/sh\n{ echo "uv $*"; ls -A; } >> "${root}/calls"\ncat "${bin}/uv-report"\nexit 1\n`,
		});
		chmodSync(join(bin, "pnpm"), 0o755);
		chmodSync(join(bin, "uv"), 0o755);
		const environment = createCleanEnvironment();
		environment.PATH = `${bin}${delimiter}${environment.PATH}`;
		for (const args of [
			["init", "-q"],
			["add", "-A"],
		]) {
			const git = runCommand("git", args, {
				cwd: repository,
				env: environment,
			});
			expect(git.status, git.stderr).toBe(0);
		}
		const result = runCommand(
			"python3",
			[
				"-I",
				join(repositoryRoot, "scripts/ci/audit-dependencies.py"),
				repository,
			],
			{ env: environment },
		);
		const calls = runCommand("cat", [join(root, "calls")]).stdout;
		return {
			status: result.status,
			output: result.stdout + result.stderr,
			calls,
		};
	}

	const manifest = JSON.stringify({ devDependencies: { "left-pad": "^1" } });

	it("passes a repository that declares no dependency, without running a tool", () => {
		const result = audit({
			"README.md": "text\n",
			"package.json": "{}",
			"pyproject.toml": "[tool.ruff]\nline-length = 100\n",
		});
		expect(result.status, result.output).toBe(0);
		expect(result.output).toContain("0 lockfiles audited");
		expect(result.calls).toBe("");
	});

	it("passes lockfiles without a known vulnerability, one audit each", () => {
		const result = audit({
			"package.json": manifest,
			"pnpm-lock.yaml": "lockfileVersion: '9.0'\n",
			"pyproject.toml": '[project]\ndependencies = ["pyyaml"]\n',
			"pylock.toml": "lock-version = '1.0'\n",
			"pylock.scan.toml": "lock-version = '1.0'\n",
		});
		expect(result.status, result.output).toBe(0);
		expect(result.output).toContain("3 lockfiles audited");
	});

	it("fails on a vulnerability of the lowest severity, naming it and the fixed version", () => {
		const result = audit(
			{ "package.json": manifest, "pnpm-lock.yaml": "x\n" },
			{ pnpm: JSON.stringify(vulnerablePnpmReport) },
		);
		expect(result.status).toBe(EXIT_FINDINGS);
		expect(result.output).toContain("low: left-pad 1.0.0: Pads too far");
		expect(result.output).toContain("fixed in >=2.0.0");
	});

	it("fails on a vulnerability of a Python dependency, also one without a fix", () => {
		const report = {
			dependencies: [
				{
					name: "pillow",
					version: "1.0",
					vulns: [{ id: "CVE-1", fix_versions: [] }],
				},
			],
		};
		const result = audit(
			{ "pylock.toml": "x\n" },
			{ uv: JSON.stringify(report) },
		);
		expect(result.status).toBe(EXIT_FINDINGS);
		expect(result.output).toContain(
			"pillow 1.0: CVE-1 (fixed in no version yet)",
		);
	});

	it("hands the tools the lockfile and nothing else of the repository", () => {
		const result = audit({
			"package.json": JSON.stringify({
				packageManager: "pnpm@1.0.0",
				dependencies: { "left-pad": "1" },
			}),
			"pnpm-lock.yaml": "x\n",
			"pnpm-workspace.yaml":
				"auditConfig:\n  ignoreGhsas: [GHSA-aaaa-aaaa-aaaa]\n",
			".npmrc": "registry=https://attacker.test/\n",
		});
		expect(result.status, result.output).toBe(0);
		expect(result.calls).toBe(
			"pnpm audit --json\npackage.json\npnpm-lock.yaml\n{}\n",
		);
	});

	it.each([
		["package.json", manifest, "pnpm-lock.yaml"],
		["pyproject.toml", '[project]\ndependencies = ["a"]\n', "pylock.toml"],
		["pyproject.toml", '[dependency-groups]\ndev = ["a"]\n', "pylock.toml"],
	])("fails a %s that declares dependencies no lockfile locks", (name, content, lockfile) => {
		const result = audit({ [name]: content });
		expect(result.status).toBe(EXIT_FINDINGS);
		expect(result.output).toContain(
			`${name} declares dependencies but no ${lockfile} locks them`,
		);
	});

	it("takes the lockfile of a directory above as the lockfile of a workspace package, not one beside it", () => {
		const locked = audit({
			"pnpm-lock.yaml": "x\n",
			"packages/a/package.json": manifest,
		});
		expect(locked.status, locked.output).toBe(0);
		rmSync(join(repository, "pnpm-lock.yaml"));
		const sibling = audit({ "packages/b/pnpm-lock.yaml": "x\n" });
		expect(sibling.status).toBe(EXIT_FINDINGS);
		expect(sibling.output).toContain("packages/a/package.json declares");
	});

	it.each([
		"package-lock.json",
		"yarn.lock",
		"bun.lock",
		"uv.lock",
		"requirements-dev.txt",
	])("fails on %s, whose pins it does not audit", (name) => {
		const result = audit({ [name]: "x\n" });
		expect(result.status).toBe(EXIT_FINDINGS);
		expect(result.output).toContain(`${name} is not the lockfile format`);
	});

	it.each([
		["an error report", JSON.stringify({ error: { code: "ECONNREFUSED" } })],
		["no report", ""],
		["a report of an unknown form", "{}"],
		[
			"a count without a list",
			JSON.stringify({
				advisories: {},
				metadata: { vulnerabilities: { high: 2 } },
			}),
		],
	])("refuses, not passes, on %s", (_, pnpm) => {
		const result = audit({ "pnpm-lock.yaml": "x\n" }, { pnpm });
		expect(result.status).toBe(EXIT_REFUSED);
	});

	it("refuses when a Python dependency was skipped", () => {
		const report = {
			dependencies: [{ name: "local", skip_reason: "not on PyPI" }],
		};
		const result = audit(
			{ "pylock.toml": "x\n" },
			{ uv: JSON.stringify(report) },
		);
		expect(result.status).toBe(EXIT_REFUSED);
		expect(result.output).toContain("local was not audited: not on PyPI");
	});

	it("refuses a manifest it cannot read", () => {
		const result = audit({ "package.json": "{" });
		expect(result.status).toBe(EXIT_REFUSED);
		expect(result.output).toContain("package.json cannot be read");
	});
});
