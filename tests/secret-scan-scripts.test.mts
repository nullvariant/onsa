import {
	chmodSync,
	copyFileSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { writeFiles } from "./support/files.mjs";
import { createFullSha } from "./support/git-repository.mjs";
import { isGitleaksRequired } from "./support/gitleaks.mjs";
import {
	repositoryRoot,
	secretScanScriptsDirectory,
} from "./support/paths.mjs";
import { createCleanEnvironment, runCommand } from "./support/process.mjs";

const hasSha256sum = runCommand("sha256sum", ["--version"]).status === 0;

let directory = "";

beforeEach(() => {
	directory = mkdtempSync(join(tmpdir(), "onsa-script-"));
});

afterEach(() => {
	rmSync(directory, { recursive: true, force: true });
});

function createCaller(uses: string): string {
	return `name: x\non: push\njobs:\n  scan:\n    ${uses}\n`;
}

function createPinnedUses(commit: string): string {
	return `uses: nullvariant/onsa/.github/workflows/secret-scan.yml@${commit} # v1.2.3`;
}

function createPreCommitConfig(rev: string): string {
	return `repos:\n  - repo: https://github.com/nullvariant/onsa\n    ${rev}\n    hooks:\n      - id: secret-scan-pre-push\n`;
}

/** Runs a copy of the scripts whose pin names the stand-in archive's checksum. */
function runInstall(options: { isChecksumMatching: boolean }) {
	const scriptDirectory = join(directory, "scripts/secret-scan");
	mkdirSync(scriptDirectory, { recursive: true });
	for (const name of ["install-gitleaks.sh", "scan-support.sh"]) {
		copyFileSync(
			join(secretScanScriptsDirectory, name),
			join(scriptDirectory, name),
		);
	}
	// scan-support.sh sources the exit statuses from scripts/ci.
	mkdirSync(join(directory, "scripts/ci"), { recursive: true });
	copyFileSync(
		join(repositoryRoot, "scripts/ci/exit-statuses.sh"),
		join(directory, "scripts/ci/exit-statuses.sh"),
	);
	const payload = join(directory, "payload");
	mkdirSync(payload);
	writeFileSync(join(payload, "gitleaks"), "#!/bin/sh\necho 1.2.3\n");
	const archive = join(directory, "archive.tar.gz");
	const packed = runCommand("tar", [
		"-czf",
		archive,
		"-C",
		payload,
		"gitleaks",
	]);
	expect(packed.status, packed.stderr).toBe(0);
	const real = runCommand("sha256sum", [archive]).stdout.split(" ")[0];
	writeFileSync(
		join(scriptDirectory, "gitleaks-pin.env"),
		`GITLEAKS_VERSION=1.2.3\nGITLEAKS_LINUX_X64_SHA256=${options.isChecksumMatching ? real : "f".repeat(64)}\n`,
	);
	const binDirectory = join(directory, "bin");
	mkdirSync(binDirectory);
	const urlLog = join(directory, "url.log");
	const curlShim = join(binDirectory, "curl");
	writeFileSync(
		curlShim,
		`#!/bin/sh\nwhile [ "$#" -gt 0 ]; do case "$1" in -o) out="$2"; shift;; http*) echo "$1" >> '${urlLog}';; esac; shift; done\ncp '${archive}' "$out"\n`,
	);
	chmodSync(curlShim, 0o755);
	const runnerTemp = join(directory, "runner-temp");
	mkdirSync(runnerTemp);
	const githubPath = join(directory, "github-path");
	writeFileSync(githubPath, "");
	const result = runCommand(
		"bash",
		[join(scriptDirectory, "install-gitleaks.sh")],
		{
			env: createCleanEnvironment({
				PATH: `${binDirectory}:${process.env.PATH ?? ""}`,
				RUNNER_TEMP: runnerTemp,
				GITHUB_PATH: githubPath,
			}),
		},
	);
	return { result, runnerTemp, githubPath, urlLog };
}

describe("install-gitleaks.sh", () => {
	const installScript = readFileSync(
		join(secretScanScriptsDirectory, "install-gitleaks.sh"),
		"utf8",
	);

	it("stops on any error, builds the URL from the pinned version and verifies the checksum", () => {
		expect(installScript).toContain("set -euo pipefail");
		expect(installScript).toContain("sha256sum -c -");
		expect(installScript).toContain("releases/download/v${version}/${archive}");
		expect(installScript).not.toContain("|| true");
	});

	// Linux has sha256sum, and so does a runner; a machine without it cannot run the script,
	// which CI (REQUIRE_GITLEAKS=1) must not take for a pass.
	it.runIf(isGitleaksRequired)(
		"can be exercised here (REQUIRE_GITLEAKS=1)",
		() => {
			expect(hasSha256sum, "sha256sum is not on PATH").toBe(true);
		},
	);

	describe.skipIf(!hasSha256sum)("run against a stand-in download", () => {
		it("installs the binary and extends PATH when the checksum matches", () => {
			const { result, runnerTemp, githubPath, urlLog } = runInstall({
				isChecksumMatching: true,
			});
			expect(result.status, result.stderr).toBe(0);
			expect(existsSync(join(runnerTemp, "gitleaks-bin/gitleaks"))).toBe(true);
			expect(readFileSync(githubPath, "utf8")).toContain("gitleaks-bin");
			expect(readFileSync(urlLog, "utf8")).toContain(
				"https://github.com/gitleaks/gitleaks/releases/download/v1.2.3/gitleaks_1.2.3_linux_x64.tar.gz",
			);
		});

		it("installs nothing when the checksum does not match", () => {
			const { result, runnerTemp, githubPath } = runInstall({
				isChecksumMatching: false,
			});
			expect(result.status).toBe(2);
			expect(result.stdout + result.stderr).toContain(
				"differs from the one in gitleaks-pin.env: it is not installed",
			);
			expect(existsSync(join(runnerTemp, "gitleaks-bin/gitleaks"))).toBe(false);
			expect(readFileSync(githubPath, "utf8")).toBe("");
		});
	});
});

describe("check-gitleaks-config-conformance.sh", () => {
	const script = join(
		secretScanScriptsDirectory,
		"check-gitleaks-config-conformance.sh",
	);
	const marker = "CONFIG-CONTENT-MARKER";
	const canonical = `# ${marker}\nline one\n`;

	function runConformance(files: Record<string, string>, label = "abc") {
		writeFiles(directory, files);
		const result = runCommand(
			"bash",
			[
				script,
				join(directory, "copy.toml"),
				join(directory, "canonical.toml"),
				label,
			],
			{ env: createCleanEnvironment() },
		);
		return { status: result.status, output: result.stdout + result.stderr };
	}

	it("passes for a byte-identical copy", () => {
		const result = runConformance({
			"copy.toml": canonical,
			"canonical.toml": canonical,
		});
		expect(result.status, result.output).toBe(0);
	});

	it.each([
		["a changed byte", `# ${marker}\nline onE\n`],
		["CRLF line endings", canonical.replaceAll("\n", "\r\n")],
		["a missing trailing newline", canonical.slice(0, -1)],
		["an empty copy", ""],
	])("fails for %s, printing both hashes and no content", (_label, copy) => {
		const result = runConformance({
			"copy.toml": copy,
			"canonical.toml": canonical,
		});
		expect(result.status).toBe(1);
		expect(result.output).toMatch(
			/sha256 of the repository's file: [0-9a-f]{64}/,
		);
		expect(result.output).toMatch(/of onsa's: [0-9a-f]{64}/);
		expect(result.output).not.toContain(marker);
	});

	it("fails when the copy is missing, and refuses when onsa's canonical file is", () => {
		const noCopy = runConformance({ "canonical.toml": canonical });
		expect(noCopy.status).toBe(1);
		expect(noCopy.output).toContain("not found in the repository root");
		rmSync(join(directory, "canonical.toml"));
		const noCanonical = runConformance({ "copy.toml": canonical }, "deadbeef");
		expect(noCanonical.status).toBe(2);
		expect(noCanonical.output).toContain("is not available at 'deadbeef'");
	});

	it("does not let the label write a workflow command", () => {
		const result = runConformance(
			{ "copy.toml": "x", "canonical.toml": canonical },
			"a\n::error::forged",
		);
		expect(
			result.output
				.split("\n")
				.filter((line) => line.startsWith("::error::forged")),
		).toEqual([]);
	});

	it("refuses a wrong number of arguments", () => {
		const result = runCommand("bash", [script, "one"], {
			env: createCleanEnvironment(),
		});
		expect(result.status).toBe(2);
		expect(result.stdout + result.stderr).toContain("usage:");
	});
});

function runPrintWarning(environment: Record<string, string>) {
	const summary = join(directory, "summary.md");
	writeFiles(directory, { "summary.md": "" });
	const result = runCommand(
		"bash",
		[
			"-c",
			`source "${join(secretScanScriptsDirectory, "scan-support.sh")}"; print_warning "a thing to see"`,
		],
		{
			env: createCleanEnvironment({
				GITHUB_STEP_SUMMARY: summary,
				...environment,
			}),
		},
	);
	return {
		status: result.status,
		output: result.stdout + result.stderr,
		summary: readFileSync(summary, "utf8"),
	};
}

describe("scan-support.sh print_warning", () => {
	it("writes a warning annotation and a step summary line on a runner", () => {
		const result = runPrintWarning({ GITHUB_ACTIONS: "true" });
		expect(result.status).toBe(0);
		expect(result.output).toBe("::warning::a thing to see\n");
		expect(result.summary).toBe("a thing to see\n\n");
	});

	it("writes a plain line and no summary elsewhere", () => {
		const result = runPrintWarning({});
		expect(result.output).toBe("warning: a thing to see\n");
		expect(result.summary).toBe("");
	});
});

/** Runs a bash snippet that has sourced scan-support.sh, in the test's directory. */
function runSupport(snippet: string) {
	const result = runCommand(
		"bash",
		[
			"-c",
			`source "${join(secretScanScriptsDirectory, "scan-support.sh")}"; ${snippet}`,
		],
		{ cwd: directory, env: createCleanEnvironment() },
	);
	return { status: result.status, output: result.stdout + result.stderr };
}

describe("scan-support.sh grep_into_file", () => {
	beforeEach(() => {
		writeFiles(directory, { "input.txt": "one\ntwo\n" });
	});

	it("writes the matches and succeeds", () => {
		const result = runSupport(
			'grep_into_file out.txt -E "^t" input.txt; cat out.txt',
		);
		expect(result.status, result.output).toBe(0);
		expect(result.output).toBe("two\n");
	});

	it("succeeds with an empty file when nothing matches", () => {
		const result = runSupport(
			'grep_into_file out.txt -E "^z" input.txt; echo "status=$?"; wc -c < out.txt',
		);
		expect(result.output).toMatch(/status=0\s+0\s*$/);
	});

	it("fails when grep fails (an unreadable input)", () => {
		const result = runSupport(
			'grep_into_file out.txt -E "^t" missing.txt && echo ok || echo "failed=$?"',
		);
		expect(result.output).toContain("failed=");
	});

	it("fails, and is not taken for no match, when the output file cannot be written", () => {
		const result = runSupport(
			'grep_into_file no-such-directory/out.txt -E "^t" input.txt && echo ok || echo "failed=$?"',
		);
		expect(result.output).toContain("failed=2");
		expect(result.output).not.toContain("ok");
	});
});

describe("scan-support.sh read_list_file", () => {
	it("writes the entries of a list file without its comments and empty lines", () => {
		writeFiles(directory, {
			"list.txt":
				"# a comment\n\nfirst entry\n  # not a comment, it is indented\nsecond\n",
		});
		const result = runSupport("read_list_file list.txt out.txt; cat out.txt");
		expect(result.status, result.output).toBe(0);
		expect(result.output).toBe(
			"first entry\n  # not a comment, it is indented\nsecond\n",
		);
	});

	it("fails when the list file cannot be read", () => {
		const result = runSupport(
			"read_list_file missing.txt out.txt && echo ok || echo failed",
		);
		expect(result.output).toContain("failed");
	});
});

describe("check-onsa-references.sh", () => {
	const script = join(secretScanScriptsDirectory, "check-onsa-references.sh");
	const repository = "nullvariant/onsa";
	const workflowFile = ".github/workflows/scan.yml";

	function runReferences(
		files: Record<string, string>,
		expectedSha = createFullSha("c"),
		repositoryArgument = repository,
	) {
		writeFiles(directory, files);
		const result = runCommand(
			"bash",
			[script, repositoryArgument, expectedSha, directory],
			{
				env: createCleanEnvironment(),
			},
		);
		return { status: result.status, output: result.stdout + result.stderr };
	}

	it.each([
		["a SHA with a version comment", createPinnedUses(createFullSha("c"))],
		[
			"a pre-release version comment",
			`${createPinnedUses(createFullSha("c"))}-rc.1`,
		],
		[
			"a quoted reference",
			`uses: "nullvariant/onsa/.github/workflows/secret-scan.yml@${createFullSha("c")}" # v1.2.3`,
		],
		[
			"a step of a list",
			`- uses: nullvariant/onsa/x/y@${createFullSha("c")} # v1.2.3`,
		],
	])("passes %s", (_label, uses) => {
		const result = runReferences({ [workflowFile]: createCaller(uses) });
		expect(result.status, result.output).toBe(0);
	});

	it("passes files that do not mention onsa, and a comment that does", () => {
		const result = runReferences({
			[workflowFile]: createCaller("uses: actions/checkout@v4"),
			".github/workflows/other.yml":
				"# see nullvariant/onsa for the pins\non: push\n",
		});
		expect(result.status, result.output).toBe(0);
	});

	it.each([
		[
			"a tag only",
			"uses: nullvariant/onsa/.github/workflows/secret-scan.yml@v1.2.3",
		],
		[
			"a branch",
			"uses: nullvariant/onsa/.github/workflows/secret-scan.yml@main",
		],
		[
			"a SHA without a comment",
			`uses: nullvariant/onsa/.github/workflows/secret-scan.yml@${createFullSha("c")}`,
		],
		[
			"a SHA with a comment that is not a version",
			`uses: nullvariant/onsa/.github/workflows/secret-scan.yml@${createFullSha("c")} # latest`,
		],
		[
			"a short SHA",
			"uses: nullvariant/onsa/.github/workflows/secret-scan.yml@abc1234 # v1.2.3",
		],
		[
			"another spelling of the owner",
			`uses: NullVariant/Onsa/.github/workflows/secret-scan.yml@${createFullSha("c")} # v1.2.3`,
		],
		[
			"the repository root",
			`uses: nullvariant/onsa@${createFullSha("c")} # v1.2.3`,
		],
		[
			"a commit other than the one this run uses",
			createPinnedUses(createFullSha("d")),
		],
	])("fails %s", (label, uses) => {
		const result = runReferences({ [workflowFile]: createCaller(uses) });
		expect(result.status).toBe(1);
		expect(result.output).toMatch(/\/scan\.yml:\d+:/);
		expect(result.output).toContain(
			label.startsWith("a commit other")
				? "this run uses"
				: "@<40-hex-sha> # v<version>",
		);
	});

	it("fails a `uses` written over several lines", () => {
		const result = runReferences({
			[workflowFile]:
				"name: x\non: push\njobs:\n  scan:\n    uses:\n      nullvariant/onsa/.github/workflows/secret-scan.yml@v1\n",
		});
		expect(result.status).toBe(1);
		expect(result.output).toMatch(/\/scan\.yml:6:.*@<40-hex-sha> # v<version>/);
	});

	it("fails a `uses` written as a flow mapping", () => {
		const result = runReferences({
			[workflowFile]:
				"name: x\non: push\njobs:\n  scan: { uses: nullvariant/onsa/.github/workflows/secret-scan.yml@v1 }\n",
		});
		expect(result.status).toBe(1);
		expect(result.output).toMatch(/\/scan\.yml:4:.*@<40-hex-sha> # v<version>/);
	});

	it("checks composite actions and .yaml files too", () => {
		const result = runReferences({
			[".github/workflows/a.yaml"]: createCaller(
				createPinnedUses(createFullSha("c")),
			),
			[".github/actions/local/action.yml"]:
				"runs:\n  using: composite\n  steps:\n    - uses: nullvariant/onsa/x@main\n",
		});
		expect(result.status).toBe(1);
		expect(result.output).toContain("action.yml");
		expect(result.output).not.toContain("a.yaml");
	});

	it("finds a composite action anywhere in a git repository, not only under .github/actions", () => {
		writeFiles(directory, {
			"tools/helper/action.yml":
				"runs:\n  using: composite\n  steps:\n    - uses: nullvariant/onsa/x@main\n",
		});
		const init = runCommand("git", ["init", "-q"], {
			cwd: directory,
			env: createCleanEnvironment(),
		});
		expect(init.status, init.stderr).toBe(0);
		const add = runCommand("git", ["add", "tools/helper/action.yml"], {
			cwd: directory,
			env: createCleanEnvironment(),
		});
		expect(add.status, add.stderr).toBe(0);
		const result = runReferences({});
		expect(result.status).toBe(1);
		expect(result.output).toContain("tools/helper/action.yml");
	});

	it("leaves a file whose name only ends like an action file alone, in a git repository", () => {
		writeFiles(directory, {
			"tools/not-action.yml":
				"runs:\n  steps:\n    - uses: nullvariant/onsa/x@main\n",
			"tools/myaction.yaml":
				"runs:\n  steps:\n    - uses: nullvariant/onsa/x@main\n",
			"action.yml": "runs:\n  using: composite\n  steps: []\n",
		});
		for (const args of [
			["init", "-q"],
			["add", "."],
		]) {
			const result = runCommand("git", args, {
				cwd: directory,
				env: createCleanEnvironment(),
			});
			expect(result.status, result.stderr).toBe(0);
		}
		const result = runReferences({});
		expect(result.status, result.output).toBe(0);
	});

	it("refuses a reference spelled differently from the repository it is called with", () => {
		const result = runReferences(
			{ [workflowFile]: createCaller(createPinnedUses(createFullSha("c"))) },
			createFullSha("c"),
			"NullVariant/Onsa",
		);
		expect(result.status, result.output).toBe(1);
	});

	describe("the onsa rev of .pre-commit-config.yaml", () => {
		it("passes a frozen SHA that is the commit this run uses", () => {
			const result = runReferences({
				".pre-commit-config.yaml": createPreCommitConfig(
					`rev: ${createFullSha("c")} # frozen: v1.2.3`,
				),
			});
			expect(result.status, result.output).toBe(0);
		});

		it("passes a flow-style entry with the frozen comment after its closing brace", () => {
			const result = runReferences({
				".pre-commit-config.yaml": `repos:\n  - {repo: https://github.com/nullvariant/onsa, rev: ${createFullSha("c")}, hooks: [{id: secret-scan-pre-push}]} # frozen: v1.2.3\n`,
			});
			expect(result.status, result.output).toBe(0);
		});

		it.each([
			["a tag", "rev: v1.2.3, hooks: [{id: x}]} # frozen: v1.2.3"],
			[
				"a SHA without the frozen comment",
				`rev: ${createFullSha("c")}, hooks: [{id: x}]}`,
			],
			[
				"another commit",
				`rev: ${createFullSha("d")}, hooks: [{id: x}]} # frozen: v1.2.3`,
			],
		])("fails a flow-style entry with %s", (_label, tail) => {
			const result = runReferences({
				".pre-commit-config.yaml": `repos:\n  - {repo: https://github.com/nullvariant/onsa, ${tail}\n`,
			});
			expect(result.status).toBe(1);
			expect(result.output).toMatch(/\.pre-commit-config\.yaml:2:/);
		});

		it("passes a quoted SHA", () => {
			const result = runReferences({
				".pre-commit-config.yaml": createPreCommitConfig(
					`rev: "${createFullSha("c")}" # frozen: v1.2.3`,
				),
			});
			expect(result.status, result.output).toBe(0);
		});

		it.each([
			["a tag", "rev: v1.2.3"],
			["a SHA without the frozen comment", `rev: ${createFullSha("c")}`],
			["a SHA with another comment", `rev: ${createFullSha("c")} # v1.2.3`],
			[
				"another commit than the one this run uses",
				`rev: ${createFullSha("d")} # frozen: v1.2.3`,
			],
		])("fails %s", (_label, rev) => {
			const result = runReferences({
				".pre-commit-config.yaml": createPreCommitConfig(rev),
			});
			expect(result.status).toBe(1);
			expect(result.output).toContain(".pre-commit-config.yaml");
		});

		it("fails an onsa repository without a rev", () => {
			const result = runReferences({
				".pre-commit-config.yaml":
					"repos:\n  - repo: https://github.com/nullvariant/onsa\n    hooks:\n      - id: x\n",
			});
			expect(result.status).toBe(1);
			expect(result.output).toContain("no rev");
		});

		// The rev of an entry written before its repo: a pinned-looking rev of another entry could
		// stand in for it, so the check cannot say which rev belongs to the onsa name.
		it.each([
			[
				"a repo: that follows its rev:",
				`repos:\n  - rev: v1.0.0\n    repo: https://github.com/nullvariant/onsa\n    hooks:\n      - id: x\n`,
			],
			[
				"a repo: that is not the first key of an entry whose rev is frozen",
				`repos:\n  - hooks:\n      - id: x\n    repo: https://github.com/nullvariant/onsa\n    rev: ${createFullSha("c")} # frozen: v1.2.3\n`,
			],
		])("fails %s, because its rev cannot be told", (_label, config) => {
			const result = runReferences({ ".pre-commit-config.yaml": config });
			expect(result.status).toBe(1);
			expect(result.output).toMatch(
				/\.pre-commit-config\.yaml:\d+: a line that names nullvariant\/onsa must be a '- repo:' line or a one-line flow entry/,
			);
		});

		// The rev of the onsa entry is spelled so that the check must still find it, and the entry
		// that follows opens with something other than `- repo:`: its own, pinned rev must not be
		// taken for the onsa entry's.
		const pinnedRevOfAnotherEntry = `    rev: ${createFullSha("c")} # frozen: v1.2.3\n`;
		it.each([
			["`rev : main` (a space before the colon)", "    rev : main\n"],
			['`"rev": main` (the key quoted)', '    "rev": main\n'],
			["`'rev' : main`", "    'rev' : main\n"],
			["`rev:main` (no space after the colon)", "    rev:main\n"],
		])("fails an onsa entry with %s, though a later entry opened by `- hooks:` is pinned", (_label, revLine) => {
			const result = runReferences({
				".pre-commit-config.yaml": `repos:\n  - repo: https://github.com/nullvariant/onsa\n${revLine}    hooks:\n      - id: secret-scan-pre-push\n  - hooks:\n      - id: other\n    repo: https://example.test/other/tool\n${pinnedRevOfAnotherEntry}`,
			});
			expect(result.status, result.output).toBe(1);
			expect(result.output).toMatch(
				/\.pre-commit-config\.yaml:3: rev must be "<40-hex-sha> # frozen: v<version>"/,
			);
		});

		it("fails an onsa entry with no rev of its own, whatever list item follows it", () => {
			const result = runReferences({
				".pre-commit-config.yaml": `repos:\n  - repo: https://github.com/nullvariant/onsa\n    hooks:\n      - id: secret-scan-pre-push\n  - id: another\n${pinnedRevOfAnotherEntry}`,
			});
			expect(result.status, result.output).toBe(1);
			expect(result.output).toContain("the onsa repository has no rev");
		});

		it("fails a merge key in the onsa entry, which hides where its rev comes from", () => {
			const result = runReferences({
				".pre-commit-config.yaml": `repos:\n  - repo: https://github.com/nullvariant/onsa\n    <<: *shared\n    rev: ${createFullSha("c")} # frozen: v1.2.3\n`,
			});
			expect(result.status, result.output).toBe(1);
			expect(result.output).toContain("a merge key in the onsa entry");
		});

		it("passes a pinned onsa entry that a differently opened entry follows", () => {
			const result = runReferences({
				".pre-commit-config.yaml": `repos:\n  - repo: https://github.com/nullvariant/onsa\n    rev: ${createFullSha("c")} # frozen: v1.2.3\n    hooks:\n      - id: secret-scan-pre-push\n  - hooks:\n      - id: other\n    repo: https://example.test/other/tool\n    rev: v1\n`,
			});
			expect(result.status, result.output).toBe(0);
		});

		it("does not fail a comment that names onsa in .pre-commit-config.yaml", () => {
			const result = runReferences({
				".pre-commit-config.yaml": `# the rev of nullvariant/onsa is frozen below\nrepos:\n  - repo: https://github.com/nullvariant/onsa\n    rev: ${createFullSha("c")} # frozen: v1.2.3\n    hooks:\n      - id: x\n`,
			});
			expect(result.status, result.output).toBe(0);
		});

		it("does not take the rev of another repository for onsa's", () => {
			const result = runReferences({
				".pre-commit-config.yaml":
					"repos:\n  - repo: https://github.com/other/tool\n    rev: v1\n    hooks:\n      - id: x\n",
			});
			expect(result.status, result.output).toBe(0);
		});
	});

	it.each([
		["a repository without an owner", ["onsa", createFullSha("c")]],
		["a SHA that is not full", [repository, "abc"]],
		["no arguments", []],
	])("refuses %s", (_label, args) => {
		const result = runCommand("bash", [script, ...args], {
			env: createCleanEnvironment(),
		});
		expect(result.status).toBe(2);
	});
});
