import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
	createRepositoryWithRemote,
	type TestRepository,
} from "./support/git-repository.mjs";
import { describeWithGitleaks } from "./support/gitleaks.mjs";
import { repositoryRoot } from "./support/paths.mjs";
import {
	checkoutFeatureBranch,
	commitClean,
	commitLeak,
	createCiPushArguments,
	createGitleaksShim,
	createRecordingGitShim,
	createScanCopyWithLimits,
	EXIT_CLEAN,
	EXIT_FINDINGS,
	EXIT_REFUSED,
	expectFindings,
	listFindingFilesFromOutput,
	runPrePush,
	runScan,
	runScanWithLimits,
	scanPushedBranch,
	type ShimOptions,
} from "./support/scan-runner.mjs";

// Every scan starts git and gitleaks several times, and the tests run them synchronously.
vi.setConfig({ testTimeout: 50_000 });

/** The ways out the refusal names: fewer content-adding commits, never a bypass. */
function expectOverflowAdvice(output: string) {
	expect(output).toContain("Squash the content-adding commits");
	expect(output).toContain(
		"pull requests of at most 200 content-adding commits",
	);
	expect(output).not.toContain("scan.sh audit");
}

/** How many times git was asked for the raw object of a commit (`git -C DIR cat-file commit SHA`). */
function countObjectReads(sha: string, commands: string[]): number {
	return commands.filter((command) =>
		command.endsWith(` cat-file commit ${sha}`),
	).length;
}

// The boundary of the limit is the same at 5 as at 200; a copy of the scripts with this limit
// keeps the cases to a few commits (a scan reads each content-adding commit alone).
const smallLimit = 5;
const smallLimitText = `PER_COMMIT_PASS_MAX_CONTENT_COMMITS=${smallLimit}\n`;

describeWithGitleaks("scan.sh scans the commits it must", () => {
	let repository: TestRepository;

	// A fresh repository per case: no earlier case's branches or commits are in the range.
	beforeEach(() => {
		repository = createRepositoryWithRemote();
	});

	afterEach(() => {
		repository.cleanup();
	});

	it("does not rescan commits that are already on the default branch", () => {
		commitLeak(
			repository,
			"old.txt",
			"a leak that is already on the default branch",
		);
		repository.git(["push", "-q", "origin", "main"]);
		checkoutFeatureBranch(repository);
		commitClean(repository, "clean feature commit");
		const result = scanPushedBranch(repository);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
	});

	it("scans the commits of the feature branch that are not on the default branch", () => {
		checkoutFeatureBranch(repository);
		commitLeak(repository);
		commitClean(repository);
		const result = scanPushedBranch(repository);
		expectFindings(result);
		expect(result.output).toContain(
			"--not refs/remotes/origin/main (2 commits)",
		);
	});

	it("refuses when the default branch tracking ref is missing", () => {
		checkoutFeatureBranch(repository);
		commitClean(repository);
		const result = scanPushedBranch(repository, "feature", {
			defaultBranch: "trunk",
		});
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("refs/remotes/origin/trunk");
	});

	describe("a push to the default branch", () => {
		it("scans before..after", () => {
			const before = repository.git(["rev-parse", "HEAD"]);
			const after = commitLeak(repository, "leak.txt", "leak on main");
			const result = runScan(
				repository,
				createCiPushArguments(after, "refs/heads/main", { before }),
			);
			expectFindings(result);
			expect(result.output).toContain(`${after} --not ${before}`);
		});

		it("does not rescan the commits before 'before'", () => {
			commitLeak(repository, "old.txt", "an old leak");
			const before = repository.git(["rev-parse", "HEAD"]);
			const after = commitClean(repository);
			const result = runScan(
				repository,
				createCiPushArguments(after, "refs/heads/main", { before }),
			);
			expect(result.status, result.output).toBe(EXIT_CLEAN);
		});

		it("scans everything reachable from the pushed commit when 'before' is all zeros (a new repository)", () => {
			commitLeak(repository, "old.txt", "a leak deep in the history");
			commitClean(repository);
			const result = runScan(
				repository,
				createCiPushArguments(
					repository.git(["rev-parse", "HEAD"]),
					"refs/heads/main",
				),
			);
			expectFindings(result);
			expect(result.output).toContain("A new default branch");
			expect(result.output).toContain("(3 commits)");
		});

		it("passes a clean new repository", () => {
			const result = runScan(
				repository,
				createCiPushArguments(
					repository.git(["rev-parse", "HEAD"]),
					"refs/heads/main",
				),
			);
			expect(result.status, result.output).toBe(EXIT_CLEAN);
		});

		it("refuses a 'before' that is not in the repository (a force push)", () => {
			commitClean(repository);
			const result = runScan(
				repository,
				createCiPushArguments(
					repository.git(["rev-parse", "HEAD"]),
					"refs/heads/main",
					{
						before: "1".repeat(40),
					},
				),
			);
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain("force push");
		});

		it("refuses an empty 'before'", () => {
			commitClean(repository);
			const result = runScan(
				repository,
				createCiPushArguments(
					repository.git(["rev-parse", "HEAD"]),
					"refs/heads/main",
					{
						before: "",
					},
				),
			);
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain("no 'before' commit");
		});
	});

	it("scans the head commits that are not on the base", () => {
		const base = repository.git(["rev-parse", "HEAD"]);
		checkoutFeatureBranch(repository);
		const head = commitLeak(repository, "leak.txt", "leak in a pull request");
		const result = runScan(repository, [
			"ci-pull-request",
			"--base",
			base,
			"--head",
			head,
			"--head-ref",
			"feature",
		]);
		expectFindings(result);
		expect(result.output).toContain(`${head} --not ${base}`);
	});

	it("does not scan the commits that are on the base", () => {
		commitLeak(repository, "old.txt", "a leak that is on the base");
		const base = repository.git(["rev-parse", "HEAD"]);
		checkoutFeatureBranch(repository);
		const head = commitClean(repository);
		const result = runScan(repository, [
			"ci-pull-request",
			"--base",
			base,
			"--head",
			head,
			"--head-ref",
			"feature",
		]);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
	});

	it("refuses a base that is not in the repository", () => {
		checkoutFeatureBranch(repository);
		const head = commitClean(repository);
		const result = runScan(repository, [
			"ci-pull-request",
			"--base",
			"2".repeat(40),
			"--head",
			head,
			"--head-ref",
			"feature",
		]);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("base commit");
	});

	describe("a range of more content-adding commits than the limit", () => {
		const overflowMessage = "this cannot be verified";

		it("is refused for a push of a branch, naming the ways out", () => {
			checkoutFeatureBranch(repository);
			repository.addCommits(201, { addsContent: true });
			const result = scanPushedBranch(repository);
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain(overflowMessage);
			expectOverflowAdvice(result.output);
			expect(result.output).toContain("201 commits");
		});

		it("is refused for a new default branch, whose whole history is scanned", () => {
			repository.addCommits(201, { addsContent: true });
			const result = runScan(
				repository,
				createCiPushArguments(
					repository.git(["rev-parse", "HEAD"]),
					"refs/heads/main",
				),
			);
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain(overflowMessage);
		});

		it("is refused for a pull request", () => {
			const base = repository.git(["rev-parse", "HEAD"]);
			checkoutFeatureBranch(repository);
			repository.addCommits(201, { addsContent: true });
			const result = runScan(repository, [
				"ci-pull-request",
				"--base",
				base,
				"--head",
				repository.git(["rev-parse", "HEAD"]),
				"--head-ref",
				"feature",
			]);
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expectOverflowAdvice(result.output);
		});

		it("is not reached by 201 empty commits", () => {
			checkoutFeatureBranch(repository);
			repository.addCommits(201);
			const result = scanPushedBranch(repository);
			expect(result.status, result.output).toBe(EXIT_CLEAN);
			expect(result.output).not.toContain(overflowMessage);
		});
	});

	it("passes a clean repository", () => {
		commitClean(repository);
		const result = runScan(repository, ["audit"]);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
		expect(result.output).toContain("Scan range: --all (2 commits)");
	});

	it("catches a key deep in the history that a push scan does not reread", () => {
		commitLeak(repository, "old.txt", "an old leak");
		repository.git(["push", "-q", "origin", "main"]);
		checkoutFeatureBranch(repository);
		commitClean(repository);
		expect(scanPushedBranch(repository).status).toBe(EXIT_CLEAN);
		const result = runScan(repository, ["audit"]);
		expectFindings(result);
		expect(listFindingFilesFromOutput(result.output)).toEqual(["old.txt"]);
	});

	it("skips the per-commit pass beyond the limit and says so", () => {
		repository.addCommits(smallLimit + 1, { addsContent: true });
		const result = runScanWithLimits(repository, smallLimitText, ["audit"]);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
		expect(result.output).toContain(
			`per-commit pass is skipped for ${smallLimit + 2} content-adding commits (limit ${smallLimit}`,
		);
	});

	it("runs the per-commit pass up to the limit", () => {
		commitClean(repository);
		const result = runScan(repository, ["audit"]);
		expect(result.output).not.toContain("per-commit pass is skipped");
	});

	it("refuses more content-adding commits than the limit, naming the ways out", () => {
		checkoutFeatureBranch(repository);
		repository.addCommits(201, { addsContent: true });
		const result = runPrePush(repository);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("this cannot be verified");
		expectOverflowAdvice(result.output);
	});

	it("is not refused for 201 empty commits", () => {
		checkoutFeatureBranch(repository);
		repository.addCommits(201);
		const result = runPrePush(repository);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
	});

	it("uses the remote tip as the start of the range when pre-commit gives one", () => {
		checkoutFeatureBranch(repository);
		const leaking = commitLeak(repository);
		commitClean(repository);
		const fromRemoteTip = runPrePush(repository, {
			PRE_COMMIT_FROM_REF: leaking,
		});
		expect(fromRemoteTip.status, fromRemoteTip.output).toBe(EXIT_CLEAN);
		const whole = runPrePush(repository);
		expectFindings(whole);
	});

	describe("pre-push writes each commit object once", () => {
		it("for every commit of the range, the tip included", () => {
			checkoutFeatureBranch(repository);
			const shas = ["first", "second", "third"].map((name) => {
				repository.write(`src/${name}.txt`, `${name}\n`);
				return repository.commit(name);
			});
			const recorder = createRecordingGitShim();
			const result = runPrePush(repository, recorder.environment);
			const commands = recorder.readCommands();
			recorder.cleanup();
			expect(result.status, result.output).toBe(EXIT_CLEAN);
			expect(shas.map((sha) => countObjectReads(sha, commands))).toEqual([
				1, 1, 1,
			]);
		});

		it("for a tip that the range excludes, once for the directive check alone", () => {
			checkoutFeatureBranch(repository);
			const tip = commitClean(repository, "the tip");
			const recorder = createRecordingGitShim();
			const result = runPrePush(repository, {
				...recorder.environment,
				PRE_COMMIT_FROM_REF: tip,
			});
			const commands = recorder.readCommands();
			recorder.cleanup();
			expect(result.status, result.output).toBe(EXIT_CLEAN);
			expect(countObjectReads(tip, commands)).toBe(1);
		});
	});

	describe("the commits of the remote being pushed to are left out of the range, those of other remotes are not", () => {
		it("leaves out a key that the remote being pushed to already has", () => {
			checkoutFeatureBranch(repository);
			commitLeak(repository);
			repository.git(["push", "-q", "origin", "feature"]);
			commitClean(repository);
			const result = runPrePush(repository);
			expect(result.status, result.output).toBe(EXIT_CLEAN);
		});

		it("still scans a key that only another remote has", () => {
			checkoutFeatureBranch(repository);
			commitLeak(repository);
			const other = join(dirname(repository.remoteDirectory), "other.git");
			repository.git(["init", "-q", "--bare", other]);
			repository.git(["remote", "add", "other", other]);
			repository.git(["push", "-q", "other", "feature"]);
			commitClean(repository);
			const result = runPrePush(repository);
			expectFindings(result);
			expect(listFindingFilesFromOutput(result.output)).toEqual(["leak.txt"]);
		});
	});

	it("scans the pushed root commit through the local branch when pre-commit sets no refs", () => {
		repository.git(["checkout", "-q", "--orphan", "solo"]);
		repository.git(["rm", "-rf", "-q", "."]);
		repository.git(["checkout", "main", "--", ".gitleaks.toml"]);
		commitLeak(repository);
		const result = runPrePush(repository, {
			PRE_COMMIT_TO_REF: undefined,
			PRE_COMMIT_LOCAL_BRANCH: "refs/heads/solo",
		});
		expectFindings(result);
	});

	it("announces a skipped per-commit pass as a runner warning and in the step summary", () => {
		repository.addCommits(smallLimit + 1, { addsContent: true });
		const summary = join(repository.directory, "..", "summary.md");
		writeFileSync(summary, "");
		const result = runScanWithLimits(repository, smallLimitText, ["audit"], {
			GITHUB_ACTIONS: "true",
			GITHUB_STEP_SUMMARY: summary,
		});
		expect(result.status, result.output).toBe(EXIT_CLEAN);
		expect(result.output).toMatch(/^::warning::.*per-commit pass is skipped/m);
		expect(readFileSync(summary, "utf8")).toContain(
			"per-commit pass is skipped",
		);
	});
});

describe("the per-commit pass limit, with a gitleaks stand-in", () => {
	const limit = smallLimit;
	let repository: TestRepository;
	let copy: ReturnType<typeof createScanCopyWithLimits>;

	beforeEach(() => {
		repository = createRepositoryWithRemote();
		copy = createScanCopyWithLimits(smallLimitText);
	});

	afterEach(() => {
		copy.cleanup();
		repository.cleanup();
	});

	/** Runs a scan of the pushed feature branch and returns what the stand-in was asked for. */
	function scanWithStandIn(
		scriptArguments: string[] | undefined,
		scanned: number,
		extra: ShimOptions = {},
	) {
		const shim = createGitleaksShim({
			rangeStderr: `12:00AM INF ${scanned} commits scanned.\n12:00AM INF scanned ~100 bytes (100 bytes) in 1ms\n12:00AM INF no leaks found\n`,
			...extra,
		});
		try {
			const result =
				scriptArguments === undefined
					? scanPushedBranch(repository, "feature", {
							environment: shim.environment,
							scriptPath: copy.scriptPath,
						})
					: runScan(
							repository,
							scriptArguments,
							shim.environment,
							repository.directory,
							copy.scriptPath,
						);
			return { result, calls: shim.readCalls() };
		} finally {
			shim.cleanup();
		}
	}

	it("passes a push of exactly the limit and checks each of those commits alone", () => {
		checkoutFeatureBranch(repository);
		repository.addCommits(limit, { addsContent: true });
		const { result, calls } = scanWithStandIn(undefined, limit);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
		expect(calls.filter((call) => call === "commit-pass")).toHaveLength(limit);
	});

	it("refuses a push of one more than the limit", () => {
		checkoutFeatureBranch(repository);
		repository.addCommits(limit + 1, { addsContent: true });
		const { result, calls } = scanWithStandIn(undefined, limit + 1);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("this cannot be verified");
		expect(result.output).toContain(`more than the limit of ${limit}`);
		expect(calls).toEqual([]);
	});

	it.each([
		["deletions", "delete"],
		["mode changes", "chmod"],
	] as const)("does not count %s towards the limit", (_label, change) => {
		checkoutFeatureBranch(repository);
		repository.write("src/first.txt", "nothing secret\n");
		repository.commit("first");
		repository.addCommits(limit + 1, { change });
		const { result, calls } = scanWithStandIn(undefined, limit + 3);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
		// Of the commits, only the one that added src/first.txt and the one that added the files
		// that the rest delete or chmod add content.
		expect(calls.filter((call) => call === "commit-pass")).toHaveLength(2);
	});

	it("checks each commit alone in the audit of a history within the limit, and reports what it finds", () => {
		repository.addCommits(limit - 2, { addsContent: true });
		const { result, calls } = scanWithStandIn(["audit"], limit, {
			commitStderr:
				"12:00AM INF 1 commits scanned.\n12:00AM WRN leaks found: 1\n",
			commitExit: 77,
		});
		expect(result.status, result.output).toBe(EXIT_FINDINGS);
		expect(result.output).toContain("missed by the range scan");
		expect(result.output).not.toContain("per-commit pass is skipped");
		expect(calls).toContain("commit-pass");
	});

	it("is the limit of limits.env that these cases stand for: 200 in the shipped file", () => {
		const shipped = readFileSync(
			join(repositoryRoot, "scripts/secret-scan/limits.env"),
			"utf8",
		);
		expect(shipped).toMatch(/^PER_COMMIT_PASS_MAX_CONTENT_COMMITS=200$/m);
	});
});
