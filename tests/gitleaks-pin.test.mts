import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import {
	canonicalGitleaksConfig,
	readGitleaksPin,
} from "./support/gitleaks.mjs";
import {
	repositoryRoot,
	secretScanScriptsDirectory,
	workflowsDirectory,
} from "./support/paths.mjs";
import { createCleanEnvironment, runCommand } from "./support/process.mjs";

const pin = readGitleaksPin();
const gitleaksRepositoryUrl = "https://github.com/gitleaks/gitleaks";
const preCommitConfigPaths = [
	".pre-commit-config.yaml",
	"configs/pre-commit/.pre-commit-config-js-ts.yaml",
	"configs/pre-commit/.pre-commit-config-python.yaml",
	"configs/pre-commit/.pre-commit-config-generic.yaml",
];

function readLines(path: string): string[] {
	return readFileSync(path, "utf8").split("\n");
}

/** The gitleaks version has one source, scripts/secret-scan/gitleaks-pin.env. */
describe("the gitleaks version", () => {
	it("is a release version with a SHA-256 for its linux x64 archive", () => {
		expect(pin.version).toMatch(/^\d+\.\d+\.\d+$/);
		expect(pin.linuxX64Sha256).toMatch(/^[0-9a-f]{64}$/);
	});

	it("is the only version the pin file's comments mention", () => {
		const comments = readLines(
			resolve(secretScanScriptsDirectory, "gitleaks-pin.env"),
		).filter((line) => line.startsWith("#"));
		const versions = comments.flatMap((line) =>
			[...line.matchAll(/[v_](\d+\.\d+\.\d+)/g)].map((match) => match[1]),
		);
		expect(versions.length).toBeGreaterThan(0);
		for (const version of versions) {
			expect(version).toBe(pin.version);
		}
	});

	it.each(
		preCommitConfigPaths,
	)("is the frozen version of the gitleaks hook in %s", (path) => {
		const lines = readLines(resolve(repositoryRoot, path));
		const repositoryIndex = lines.findIndex((line) =>
			line.includes(`repo: ${gitleaksRepositoryUrl}`),
		);
		expect(repositoryIndex, `${path} has the gitleaks repo`).toBeGreaterThan(
			-1,
		);
		const revLine = lines[repositoryIndex + 1];
		const escapedVersion = pin.version.replaceAll(".", String.raw`\.`);
		expect(revLine).toMatch(
			new RegExp(`^ {4}rev: [0-9a-f]{40} # frozen: v${escapedVersion}$`),
		);
	});

	it("is the upstream version the config header says the config derives from", () => {
		expect(canonicalGitleaksConfig).toContain(
			`Derivation from upstream config/gitleaks.toml at v${pin.version}`,
		);
	});

	it("is read from the pin file by the scripts that need it, and written in none of them", () => {
		const scripts = readdirSync(secretScanScriptsDirectory).filter((name) =>
			name.endsWith(".sh"),
		);
		expect(scripts.length).toBeGreaterThan(0);
		for (const script of scripts) {
			const text = readFileSync(
				resolve(secretScanScriptsDirectory, script),
				"utf8",
			);
			expect(text.includes(pin.version), script).toBe(false);
		}
		const common = readFileSync(
			resolve(secretScanScriptsDirectory, "scan-support.sh"),
			"utf8",
		);
		expect(common).toContain("gitleaks-pin.env");
		for (const script of ["scan.sh", "install-gitleaks.sh"]) {
			const text = readFileSync(
				resolve(secretScanScriptsDirectory, script),
				"utf8",
			);
			expect(text, script).toContain("read_pin");
		}
	});

	// The warnings that gitleaks logs and scan.sh lets through were read from the source of one
	// version; a bump of the pin that leaves them behind would trust messages nobody has checked.
	it("is the version the benign-warnings file was derived from, and the README names", () => {
		const benignWarningLines = readLines(
			resolve(secretScanScriptsDirectory, "benign-gitleaks-warnings.txt"),
		);
		expect(benignWarningLines[0]).toBe(
			`# derived from gitleaks v${pin.version} cmd/root.go, sources/git.go`,
		);
		const readme = readFileSync(resolve(repositoryRoot, "README.md"), "utf8");
		const readmeDerivedFromVersions = [
			...readme.matchAll(/derived from gitleaks v(\d+\.\d+\.\d+)/g),
		].map((match) => match[1]);
		expect(readmeDerivedFromVersions).toEqual([pin.version]);
	});

	// The pin file names the places that repeat the version because they cannot read the file.
	// Every tracked file that carries the version is one of them, and each one is tied to the pin
	// by a test: the pre-commit revs and the config header here, the benign-warnings list and the
	// README above, the fixture of the rule hashes in gitleaks-config.test.mts.
	it("is written in the places the pin file lists, and in no other tracked file", () => {
		const [major, minor] = pin.version.split(".");
		const found = runCommand(
			"git",
			["grep", "-l", "-E", `(^|[^0-9.])${major}[.]${minor}([^0-9]|$)`],
			{ cwd: repositoryRoot, env: createCleanEnvironment() },
		);
		expect(found.status, found.stderr).toBe(0);
		expect(new Set(found.stdout.trim().split("\n"))).toEqual(
			new Set([
				".gitleaks.toml",
				".pre-commit-config.yaml",
				"README.md",
				"configs/gitleaks/.gitleaks.toml",
				"configs/pre-commit/.pre-commit-config-generic.yaml",
				"configs/pre-commit/.pre-commit-config-js-ts.yaml",
				"configs/pre-commit/.pre-commit-config-python.yaml",
				"scripts/secret-scan/benign-gitleaks-warnings.txt",
				"scripts/secret-scan/gitleaks-pin.env",
				"tests/fixtures/gitleaks-upstream-rules.tsv",
			]),
		);
		const pinFile = readFileSync(
			resolve(secretScanScriptsDirectory, "gitleaks-pin.env"),
			"utf8",
		).replaceAll(/\n# ?/g, " ");
		for (const place of [
			"the pre-commit `rev:`",
			"the config header",
			"the fixture of the rule hashes",
			"benign-gitleaks-warnings.txt",
			"the README",
			"tests/gitleaks-pin.test.mts",
			"tests/gitleaks-config.test.mts",
		]) {
			expect(pinFile, place).toContain(place);
		}
	});

	it("is not repeated in any workflow", () => {
		for (const workflow of readdirSync(workflowsDirectory)) {
			const text = readFileSync(resolve(workflowsDirectory, workflow), "utf8");
			expect(text.includes(pin.version), workflow).toBe(false);
			expect(text, workflow).not.toContain("GITLEAKS_LINUX_X64_SHA256");
		}
	});
});
