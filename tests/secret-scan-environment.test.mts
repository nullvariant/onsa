import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
	createRepositoryWithRemote,
	type TestRepository,
	zeroSha,
} from "./support/git-repository.mjs";
import { describeWithGitleaks, fakeAwsKeyId } from "./support/gitleaks.mjs";
import {
	checkoutFeatureBranch,
	cleanRangeStderr,
	cleanStdinStderr,
	commitClean,
	commitLeak,
	createCiPushArguments,
	createFailingCommandShim,
	createFailingGitShim,
	createGitleaksShim,
	createRecordingGitShim,
	createToolDirectory,
	EXIT_CLEAN,
	EXIT_FINDINGS,
	EXIT_REFUSED,
	expectFindings,
	FINDINGS_MESSAGE,
	listFindingFilesFromOutput,
	readRequiredTools,
	runPrePush,
	runScan,
	scanPushedBranch,
	type ScanResult,
	type ShimOptions,
} from "./support/scan-runner.mjs";

// Every scan starts git and gitleaks several times, and the tests run them synchronously.
vi.setConfig({ testTimeout: 50_000 });

function scanPushedAnnotatedTag(
	repository: TestRepository,
	environment: Record<string, string>,
): ScanResult {
	checkoutFeatureBranch(repository);
	commitClean(repository);
	repository.git(["tag", "-a", "v1.0.0", "-m", "release"]);
	const after = repository.git(["rev-parse", "v1.0.0"]);
	return runScan(
		repository,
		createCiPushArguments(after, "refs/tags/v1.0.0", { before: zeroSha }),
		environment,
	);
}

describeWithGitleaks(
	"scan.sh in a hostile environment and with a tool that cannot be trusted",
	() => {
		let repository: TestRepository;

		// A fresh repository per case: no earlier case's branches or commits are in the range.
		beforeEach(() => {
			repository = createRepositoryWithRemote();
		});

		afterEach(() => {
			repository.cleanup();
		});

		it("still scans when git is configured to colour its output", () => {
			checkoutFeatureBranch(repository);
			repository.git(["config", "color.ui", "always"]);
			repository.git(["config", "color.diff", "always"]);
			commitLeak(repository);
			expectFindings(scanPushedBranch(repository));
		});

		it("still scans a root commit when git is configured not to show root commits", () => {
			repository.git(["checkout", "-q", "--orphan", "solo"]);
			repository.git(["rm", "-rf", "-q", "."]);
			repository.git(["config", "log.showRoot", "false"]);
			commitLeak(repository);
			const result = runScan(
				repository,
				createCiPushArguments(
					repository.git(["rev-parse", "HEAD"]),
					"refs/heads/solo",
				),
			);
			expectFindings(result);
		});

		it("still scans a file whose diff a textconv driver would rewrite", () => {
			checkoutFeatureBranch(repository);
			repository.git(["config", "diff.hide.textconv", "echo clean"]);
			repository.write(".gitattributes", "hidden.txt diff=hide\n");
			commitLeak(repository, "hidden.txt");
			expectFindings(scanPushedBranch(repository));
		});

		it("still scans when notes are configured to display every notes ref", () => {
			checkoutFeatureBranch(repository);
			repository.git(["config", "notes.displayRef", "refs/notes/*"]);
			repository.git(["notes", "add", "-m", "a note", "HEAD"]);
			commitLeak(repository);
			expectFindings(scanPushedBranch(repository));
		});

		// git's documentation (diff-options, `--ext-diff`, v2.50.1): an external diff driver set with
		// gitattributes needs --ext-diff for git log, which neither gitleaks nor the scan passes.
		// These two cases keep it so, by the two ways to set a driver.
		it("still scans a file whose diff an external diff command (diff.external) would replace", () => {
			checkoutFeatureBranch(repository);
			repository.git(["config", "diff.external", "echo clean"]);
			commitLeak(repository, "hidden.txt");
			expectFindings(scanPushedBranch(repository));
		});

		it("still scans a file whose diff an external diff driver of the attributes (diff=<driver>) would replace", () => {
			checkoutFeatureBranch(repository);
			repository.git(["config", "diff.hide.command", "echo clean"]);
			repository.write(".gitattributes", "hidden.txt diff=hide\n");
			commitLeak(repository, "hidden.txt");
			expectFindings(scanPushedBranch(repository));
		});

		// The commit that adds the file is on the remote already, so the range holds only the
		// rename: a rename that git shows as a rename has no content to scan.
		it("reads a renamed file as a deleted and an added one, whatever diff.renames says", () => {
			checkoutFeatureBranch(repository);
			repository.git(["config", "diff.renames", "copies"]);
			repository.write(
				"old-name.txt",
				`aws_access_key_id = ${fakeAwsKeyId}\nfiller\n`,
			);
			repository.commit("add");
			repository.git(["push", "-q", "origin", "feature"]);
			repository.git(["mv", "old-name.txt", "new-name.txt"]);
			repository.commit("rename");
			const result = runPrePush(repository);
			expectFindings(result);
			expect(listFindingFilesFromOutput(result.output)).toEqual([
				"new-name.txt",
			]);
		});

		it("still scans when the repository's own config shows signatures in the log", () => {
			checkoutFeatureBranch(repository);
			repository.git(["config", "log.showSignature", "true"]);
			commitLeak(repository);
			expectFindings(scanPushedBranch(repository));
		});

		it("still scans a commit that a replace ref hides", () => {
			checkoutFeatureBranch(repository);
			const leaking = commitLeak(repository);
			repository.git(["checkout", "-q", "main"]);
			repository.git([
				"replace",
				leaking,
				repository.git(["rev-parse", "HEAD"]),
			]);
			repository.git(["checkout", "-q", "feature"]);
			expectFindings(scanPushedBranch(repository));
		});

		it("ignores git settings handed over in the environment", () => {
			checkoutFeatureBranch(repository);
			commitLeak(repository);
			const result = scanPushedBranch(repository, "feature", {
				environment: {
					GIT_CONFIG_COUNT: "2",
					GIT_CONFIG_KEY_0: "color.ui",
					GIT_CONFIG_VALUE_0: "always",
					GIT_CONFIG_KEY_1: "log.showRoot",
					GIT_CONFIG_VALUE_1: "false",
					GIT_CONFIG_PARAMETERS: "'color.diff=always'",
				},
			});
			expectFindings(result);
		});

		it("ignores a global git config", () => {
			checkoutFeatureBranch(repository);
			commitLeak(repository);
			const home = mkdtempSync(join(tmpdir(), "onsa-home-"));
			const globalConfig = join(home, "gitconfig");
			writeFileSync(
				globalConfig,
				"[color]\n\tui = always\n[log]\n\tshowSignature = true\n",
			);
			const result = scanPushedBranch(repository, "feature", {
				environment: { GIT_CONFIG_GLOBAL: globalConfig, HOME: home },
			});
			rmSync(home, { recursive: true, force: true });
			expectFindings(result);
		});

		it("ignores the variables a git hook hands its children", () => {
			checkoutFeatureBranch(repository);
			commitLeak(repository);
			const result = scanPushedBranch(repository, "feature", {
				environment: {
					GIT_DIR: join(tmpdir(), "no-such-git-dir"),
					GIT_WORK_TREE: tmpdir(),
					GIT_INDEX_FILE: join(tmpdir(), "no-such-index"),
				},
			});
			expectFindings(result);
		});

		describe("every git it runs, and every git gitleaks runs, sees the pinned environment", () => {
			const hostile: Record<string, string> = {
				GIT_CONFIG_PARAMETERS: "'diff.noprefix=true'",
				GIT_EXTERNAL_DIFF: "/bin/false",
				GIT_DIFF_OPTS: "--unified=0",
				GIT_GRAFT_FILE: "/dev/null",
				GIT_NAMESPACE: "elsewhere",
				GIT_REPLACE_REF_BASE: "refs/other/",
				GIT_ALTERNATE_OBJECT_DIRECTORIES: "/nonexistent",
			};

			function recordScan(extra: Record<string, string> = {}) {
				checkoutFeatureBranch(repository);
				commitLeak(repository);
				const recorder = createRecordingGitShim();
				const result = scanPushedBranch(repository, "feature", {
					environment: { ...recorder.environment, ...hostile, ...extra },
				});
				const invocations = recorder.readInvocations();
				recorder.cleanup();
				expectFindings(result);
				return invocations;
			}

			it("shows git none of the GIT_* variables of the caller", () => {
				const invocations = recordScan();
				expect(invocations.length).toBeGreaterThan(10);
				for (const [name] of Object.entries(hostile)) {
					for (const invocation of invocations) {
						expect(
							invocation.filter((line) => line.startsWith(`${name}=`)),
							name,
						).toEqual([]);
					}
				}
			});

			it("shows git no user or system config file, and the same pinned settings every time", () => {
				const home = mkdtempSync(join(tmpdir(), "onsa-home-"));
				const globalConfig = join(home, "gitconfig");
				writeFileSync(globalConfig, "[diff]\n\tnoprefix = true\n");
				const invocations = recordScan({
					GIT_CONFIG_GLOBAL: globalConfig,
					HOME: home,
				});
				rmSync(home, { recursive: true, force: true });
				const pinned = invocations.map((invocation) =>
					invocation.filter(
						(line) =>
							line.startsWith("GIT_CONFIG") ||
							line.startsWith("GIT_NO_REPLACE"),
					),
				);
				for (const lines of pinned) {
					expect(lines).toContain("GIT_CONFIG_GLOBAL=/dev/null");
					expect(lines).toContain("GIT_CONFIG_NOSYSTEM=1");
					expect(lines).toContain("GIT_NO_REPLACE_OBJECTS=1");
					expect(lines).toContain("GIT_CONFIG_KEY_0=color.ui");
					expect(lines.join("\n")).not.toContain("noprefix=true");
				}
				expect(new Set(pinned.map((lines) => lines.join("\n"))).size).toBe(1);
			});
		});

		describe("a failing git command is a refusal wherever it is used", () => {
			it("passes the same push when no git fails (the control)", () => {
				const result = scanPushedAnnotatedTag(repository, {});
				expect(result.status, result.output).toBe(EXIT_CLEAN);
			});

			it.each([
				["cat-file -t", "git cat-file -t"],
				["cat-file --batch", "git cannot read the changed blobs"],
				["cat-file tag", "git cat-file tag"],
				["ls-tree", "git ls-tree"],
				["log", "git log"],
				["rev-list", "cannot resolve the range"],
			])("refuses when `git %s` fails, saying so", (failingWords, reason) => {
				const shim = createFailingGitShim(failingWords);
				const result = scanPushedAnnotatedTag(repository, shim.environment);
				shim.cleanup();
				expect(result.status, result.output).toBe(EXIT_REFUSED);
				expect(result.output).toContain(reason);
			});

			it("refuses when perl, which reads the blobs, fails", () => {
				const shim = createFailingCommandShim("perl", "-e", 1);
				const result = scanPushedAnnotatedTag(repository, shim.environment);
				shim.cleanup();
				expect(result.status, result.output).toBe(EXIT_REFUSED);
				expect(result.output).toContain("git cannot read the changed blobs");
			});
		});

		it("ignores GIT_GRAFT_FILE, which could hide the commits of a range", () => {
			checkoutFeatureBranch(repository);
			const leaking = commitLeak(repository);
			const clean = commitClean(repository);
			const mainTip = repository.git(["rev-parse", "main"]);
			const graftFile = join(repository.directory, "..", "grafts");
			writeFileSync(graftFile, `${clean} ${mainTip}\n`);
			expect(leaking).not.toBe(clean);
			const result = scanPushedBranch(repository, "feature", {
				environment: { GIT_GRAFT_FILE: graftFile },
			});
			expectFindings(result);
		});

		it("scans every content-adding commit even when the tool reads stdin", () => {
			checkoutFeatureBranch(repository);
			for (const name of ["one", "two", "three"]) {
				repository.write(`src/${name}.txt`, `${name}\n`);
				repository.commit(name);
			}
			const shim = createGitleaksShim({ readsStdin: true });
			const result = scanPushedBranch(repository, "feature", {
				environment: shim.environment,
			});
			const calls = shim.readCalls();
			shim.cleanup();
			expect(result.status, result.output).toBe(EXIT_CLEAN);
			expect(calls.filter((call) => call === "commit-pass")).toHaveLength(3);
		});

		it("writes untrusted gitleaks output between stop-commands markers on a runner, and plainly elsewhere", () => {
			checkoutFeatureBranch(repository);
			commitClean(repository, "first");
			repository.write("src/two.txt", "two\n");
			repository.commit("second");
			const forged = "::error::forged by the repository";
			const shim = createGitleaksShim({
				rangeStdout: `Finding: x\n${forged}\n`,
			});
			const onRunner = scanPushedBranch(repository, "feature", {
				environment: { ...shim.environment, GITHUB_ACTIONS: "true" },
			});
			const elsewhere = scanPushedBranch(repository, "feature", {
				environment: shim.environment,
			});
			shim.cleanup();
			const lines = onRunner.output.split("\n");
			const start = lines.findIndex((line) =>
				line.startsWith("::stop-commands::"),
			);
			expect(start, onRunner.output).toBeGreaterThan(-1);
			const token = lines[start].slice("::stop-commands::".length);
			const end = lines.indexOf(`::${token}::`, start);
			const forgedAt = lines.indexOf(forged);
			expect(forgedAt).toBeGreaterThan(start);
			expect(forgedAt).toBeLessThan(end);
			expect(elsewhere.output).not.toContain("::stop-commands::");
			expect(elsewhere.output.split("\n")).toContain(forged);
		});
	},
);

describeWithGitleaks("scan.sh when a program it needs is missing", () => {
	let repository: TestRepository;

	beforeEach(() => {
		repository = createRepositoryWithRemote();
		checkoutFeatureBranch(repository);
		commitClean(repository);
	});

	afterEach(() => {
		repository.cleanup();
	});

	function scanWithout(omitted: string[]): ScanResult {
		const tools = createToolDirectory(omitted);
		try {
			return scanPushedBranch(repository, "feature", {
				environment: tools.environment,
			});
		} finally {
			tools.cleanup();
		}
	}

	it("passes with every program present (the control)", () => {
		const result = scanWithout([]);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
	});

	it.each(
		readRequiredTools(),
	)("refuses, with status 2, when %s is not on PATH", (tool) => {
		const result = scanWithout([tool]);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain(`${tool} is not installed`);
	});

	it("refuses when neither sha256sum nor shasum is on PATH", () => {
		const result = scanWithout(["sha256sum", "shasum"]);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain(
			"neither sha256sum nor shasum is installed",
		);
	});

	it.each([
		"sha256sum",
		"shasum",
	])("passes with only %s of the two hash programs", (kept) => {
		const result = scanWithout(
			["sha256sum", "shasum"].filter((tool) => tool !== kept),
		);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
	});
});

describe("scan.sh with a gitleaks that cannot be trusted", () => {
	let repository: TestRepository;

	beforeEach(() => {
		repository = createRepositoryWithRemote();
		checkoutFeatureBranch(repository);
		// Two commits that each add a file: only content-adding commits get the per-commit pass.
		repository.write("src/first.txt", "nothing secret\n");
		repository.commit("first");
		repository.write("src/second.txt", "nothing secret either\n");
		repository.commit("second");
	});

	afterEach(() => {
		repository.cleanup();
	});

	function scanWithShim(options: ShimOptions): ScanResult {
		const shim = createGitleaksShim(options);
		try {
			return scanPushedBranch(repository, "feature", {
				environment: shim.environment,
			});
		} finally {
			shim.cleanup();
		}
	}

	it("passes when every scan reads what it should (the control)", () => {
		const result = scanWithShim({});
		expect(result.status, result.output).toBe(EXIT_CLEAN);
	});

	it("refuses when gitleaks logs an error while reading git's output", () => {
		const result = scanWithShim({
			rangeStderr: `12:00AM ERR [git] fatal: bad\n${cleanRangeStderr}`,
		});
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("logged an error");
	});

	it("refuses when the number of scanned commits cannot be read", () => {
		const result = scanWithShim({
			rangeStderr: "12:00AM INF no leaks found\n",
		});
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("cannot read how many commits");
	});

	it("refuses when gitleaks scanned 0 commits although the range adds content", () => {
		const result = scanWithShim({
			rangeStderr:
				"12:00AM INF 0 commits scanned.\n12:00AM INF no leaks found\n",
		});
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("scanned 0 commits");
	});

	it.each([
		["a partial scan", "12:00AM WRN partial scan completed in 1ms"],
		["a skipped file", "12:00AM WRN skipping file: permission denied"],
		[
			"a skipped rename detection",
			"12:00AM WRN exhaustive rename detection was skipped",
		],
	])("refuses when gitleaks warns of %s", (_label, warning) => {
		const result = scanWithShim({
			rangeStderr: `${warning}\n${cleanRangeStderr}`,
		});
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("not known to be benign");
	});

	it.each([
		[
			"git's auto packing line",
			"12:00AM WRN Auto packing the repository in background for optimum performance.",
		],
		[
			"git's housekeeping line",
			'12:00AM WRN See "git help gc" for manual housekeeping.',
		],
	])("lets %s through", (_label, warning) => {
		const result = scanWithShim({
			rangeStderr: `${warning}\n${cleanRangeStderr}`,
		});
		expect(result.status, result.output).toBe(EXIT_CLEAN);
	});

	it("refuses a benign message that carries more than it should", () => {
		const result = scanWithShim({
			rangeStderr: `12:00AM WRN leaks found: 1 (partial scan)\n${cleanRangeStderr}`,
		});
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("not known to be benign");
	});

	it("turns an internal gitleaks error (status 1) into a refusal, never into findings", () => {
		const result = scanWithShim({ rangeExit: 1 });
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("failed with status 1");
		expect(result.output).not.toContain(FINDINGS_MESSAGE);
	});

	it("still checks each content-adding commit alone when 201 empty commits pad the push", () => {
		repository.addCommits(201);
		const result = scanWithShim({
			commitStderr:
				"12:00AM INF 1 commits scanned.\n12:00AM WRN leaks found: 1\n",
			commitExit: 77,
		});
		expect(result.status, result.output).toBe(EXIT_FINDINGS);
		expect(result.output).toContain("missed by the range scan");
	});

	it("finds, with the per-commit pass, what the range scan missed", () => {
		const result = scanWithShim({
			commitStderr:
				"12:00AM INF 1 commits scanned.\n12:00AM WRN leaks found: 1\n",
			commitExit: 77,
		});
		expectFindings(result);
		expect(result.output).toContain("missed by the range scan");
	});

	it("refuses when a text scan on stdin logs an error", () => {
		const result = scanWithShim({
			stdinStderr: `12:00AM ERR something\n${cleanStdinStderr}`,
		});
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("logged an error");
	});

	it("refuses when a text scan on stdin scanned no bytes", () => {
		const result = scanWithShim({
			stdinStderr:
				"12:00AM INF scanned ~0 bytes (0 bytes) in 1ms\n12:00AM INF no leaks found\n",
		});
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("scanned no bytes");
	});

	it("refuses when a text scan on stdin does not say how many bytes it scanned", () => {
		const result = scanWithShim({
			stdinStderr: "12:00AM INF no leaks found\n",
		});
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("scanned no bytes");
	});

	it("reports findings of a text scan on stdin as findings", () => {
		const result = scanWithShim({
			stdinStderr:
				"12:00AM INF scanned ~10 bytes (10 bytes) in 1ms\n12:00AM WRN leaks found: 1\n",
			stdinExit: 77,
		});
		expectFindings(result);
	});
});
