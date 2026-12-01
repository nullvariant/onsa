import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
	createRepositoryWithRemote,
	type TestRepository,
	zeroSha,
} from "./support/git-repository.mjs";
import {
	describeWithGitleaks,
	readGitleaksPin,
	runGitleaks,
} from "./support/gitleaks.mjs";
import {
	canonicalGitleaksConfigPath,
	repositoryRoot,
} from "./support/paths.mjs";
import { createCleanEnvironment, runCommand } from "./support/process.mjs";
import {
	checkoutFeatureBranch,
	commitClean,
	commitLeak,
	createCiPushArguments,
	createFailingCommandShim,
	createGitleaksShim,
	createGitShimAnsweringBatch,
	EXIT_CLEAN,
	EXIT_REFUSED,
	runPrePush,
	runScan,
	runScanWithLimits,
	scanPushedBranch,
} from "./support/scan-runner.mjs";

// Every scan starts git and gitleaks several times, and the tests run them synchronously.
vi.setConfig({ testTimeout: 50_000 });

// A Git LFS pointer file of the given version.
const createLfsPointer = (version: string, lineBreak = "\n") =>
	`version ${version}${lineBreak}oid sha256:${"a".repeat(64)}${lineBreak}size 123${lineBreak}`;

// The first 32 bytes of a squashfs superblock up to its version (bytes 28-31).
const squashfsSuperblock = (magic: string, version: string) =>
	`${magic}${"00".repeat(24)}${version}`;

// A text of the given length (line feed included), and a tar archive header with data after it.
const text = (length: number) => "a".repeat(length - 1) + "\n";
const tarHeader = (): Buffer => {
	const header = Buffer.alloc(3000);
	header.write("file.txt", 0);
	header.write("ustar", 257);
	return header;
};

// The blobs of many sizes that the pass-in-one tests put around the one they are about.
function writeNeighbours(repository: TestRepository) {
	repository.write("a-big.txt", text(200 * 1024));
	repository.write("b-1024.txt", text(1024));
	repository.write("d-1025.txt", text(1025));
	repository.write("e-empty.txt", "");
	repository.write("f-after.txt", text(100));
}

describeWithGitleaks("scan.sh refuses what it cannot verify", () => {
	let repository: TestRepository;

	// A fresh repository per case: no earlier case's branches or commits are in the range.
	beforeEach(() => {
		repository = createRepositoryWithRemote();
	});

	afterEach(() => {
		repository.cleanup();
	});

	it("refuses a changed file name that ends with a backslash", () => {
		checkoutFeatureBranch(repository);
		repository.write("trailing\\", "nothing secret\n");
		repository.commit("backslash name");
		const result = scanPushedBranch(repository);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("backslash");
	});

	it("refuses a ref that points at a blob", () => {
		const blob = repository.git(["rev-parse", "HEAD:README.md"]);
		const result = runScan(
			repository,
			createCiPushArguments(blob, "refs/tags/blob"),
		);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("not a commit");
	});

	describe("arguments", () => {
		it.each([
			["no mode", []],
			["an unknown mode", ["scan-everything"]],
			["an unknown option", ["ci-pull-request", "--unknown", "x"]],
			["an option without a value", ["ci-pull-request", "--base"]],
			["a positional argument", ["ci-push", "somewhere"]],
			["a missing required option", ["ci-push", "--before", zeroSha]],
		])("refuses %s with the usage", (_label, args) => {
			const result = runScan(repository, args);
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain("usage: scan.sh");
		});
	});

	it("refuses annotated tags nested 21 deep (the outermost is the 21st tag object)", () => {
		repository.git(["tag", "-a", "t0", "-m", "innermost"]);
		for (let depth = 1; depth <= 20; depth += 1) {
			repository.git([
				"tag",
				"-a",
				`t${depth}`,
				"-m",
				"nested",
				`t${depth - 1}`,
			]);
		}
		const outermost = repository.git(["rev-parse", "t20"]);
		const result = runScan(
			repository,
			createCiPushArguments(outermost, "refs/tags/t20"),
		);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("nested more than 20 deep");
	});

	it("scans a tag nested exactly 20 deep", () => {
		repository.git(["tag", "-a", "t0", "-m", "innermost"]);
		for (let depth = 1; depth <= 19; depth += 1) {
			repository.git([
				"tag",
				"-a",
				`t${depth}`,
				"-m",
				"nested",
				`t${depth - 1}`,
			]);
		}
		const outermost = repository.git(["rev-parse", "t19"]);
		const result = runScan(
			repository,
			createCiPushArguments(outermost, "refs/tags/t19"),
		);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
	});

	it("refuses a tracked .gitleaksignore, even if it would hide the finding", () => {
		checkoutFeatureBranch(repository);
		const leakCommit = commitLeak(repository);
		repository.write(
			".gitleaksignore",
			`${leakCommit}:leak.txt:aws-access-token:1\n`,
		);
		repository.commit("ignore the leak");

		// The control: gitleaks alone honours the ignore file and reports nothing.
		const plain = runGitleaks(
			[
				"git",
				"--config",
				canonicalGitleaksConfigPath,
				"--no-banner",
				"--redact",
				repository.directory,
			],
			tmpdir(),
		);
		expect(plain.status, plain.stderr).toBe(0);

		const result = scanPushedBranch(repository);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain(".gitleaksignore");
	});

	it("refuses a .gitleaksignore that exists untracked in the repository root", () => {
		checkoutFeatureBranch(repository);
		commitClean(repository);
		repository.write(".gitleaksignore", "\n");
		const result = scanPushedBranch(repository);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("repository root");
	});

	it("refuses a .gitleaksignore tracked in a subdirectory", () => {
		checkoutFeatureBranch(repository);
		repository.write("sub/.gitleaksignore", "\n");
		repository.commit("nested ignore file");
		const result = scanPushedBranch(repository);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("sub/.gitleaksignore");
		expect(result.output).toContain("tracked");
	});

	it("refuses a .gitleaksignore that only the tree of the scanned tip holds", () => {
		checkoutFeatureBranch(repository);
		repository.write(".gitleaksignore", "\n");
		const tip = repository.commit("ignore file");
		repository.git(["checkout", "-q", "main"]);
		const result = runScan(
			repository,
			createCiPushArguments(tip, "refs/heads/feature"),
		);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("tracked");
	});

	it("refuses a .GitLeaksIgnore spelled in another case", () => {
		checkoutFeatureBranch(repository);
		repository.write("sub/.GitLeaksIgnore", "\n");
		repository.commit("odd case");
		const result = scanPushedBranch(repository);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("sub/.GitLeaksIgnore");
		expect(result.output).toContain("tracked");
	});

	it("refuses a repository that routes files through Git LFS", () => {
		checkoutFeatureBranch(repository);
		repository.write(
			".gitattributes",
			"*.bin filter=lfs diff=lfs merge=lfs -text\n",
		);
		repository.commit("lfs");
		const result = scanPushedBranch(repository);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("Git LFS");
	});

	it.each([
		["a gzip file", () => gzipSync(Buffer.from("anything"))],
		["a zip file", () => Buffer.from("504b030414000000", "hex")],
		["an xz file", () => Buffer.from("fd377a585a000004", "hex")],
		["a 7z file", () => Buffer.from("377abcaf271c0004", "hex")],
		[
			"a tar file",
			() => {
				const header = Buffer.alloc(512);
				header.write("file.txt", 0);
				header.write("ustar", 257);
				return header;
			},
		],
	])("refuses %s, whose content is not scanned", (_label, createContent) => {
		checkoutFeatureBranch(repository);
		repository.write("data.bin", createContent());
		repository.commit("archive");
		const result = scanPushedBranch(repository);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("An archive's content is not scanned");
	});

	it("passes a file that starts like the value after the zstd skippable frames", () => {
		checkoutFeatureBranch(repository);
		repository.write(
			"data.bin",
			Buffer.from("602a4d18" + "00".repeat(8), "hex"),
		);
		repository.commit("not a skippable frame");
		expect(scanPushedBranch(repository).status).toBe(EXIT_CLEAN);
	});

	it("passes a binary file that is not an archive", () => {
		checkoutFeatureBranch(repository);
		repository.write("image.png", Buffer.from("89504e470d0a1a0a", "hex"));
		repository.commit("png");
		expect(scanPushedBranch(repository).status).toBe(EXIT_CLEAN);
	});

	it("refuses a .gitleaksignore tracked on a branch that is not checked out", () => {
		checkoutFeatureBranch(repository);
		repository.write(".gitleaksignore", "\n");
		repository.commit("ignore file on a branch");
		repository.git(["checkout", "-q", "main"]);
		const result = runScan(repository, ["audit"]);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("tracked");
	});

	it("refuses an LFS route on a branch that is not checked out", () => {
		checkoutFeatureBranch(repository);
		repository.write(
			".gitattributes",
			"*.bin filter=lfs diff=lfs merge=lfs -text\n",
		);
		repository.commit("lfs on a branch");
		repository.git(["checkout", "-q", "main"]);
		const result = runScan(repository, ["audit"]);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("Git LFS");
	});

	it("refuses a .gitleaksignore", () => {
		repository.write(".gitleaksignore", "\n");
		repository.commit("ignore file");
		const result = runScan(repository, ["audit"]);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain(".gitleaksignore");
	});

	it("refuses a gitleaks on PATH that is not the pinned version", () => {
		const shim = createGitleaksShim({ version: "8.0.0" });
		checkoutFeatureBranch(repository);
		commitClean(repository);
		const result = scanPushedBranch(repository, "feature", {
			environment: shim.environment,
		});
		shim.cleanup();
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain(`pinned to ${readGitleaksPin().version}`);
	});

	it("refuses when pre-commit sets neither PRE_COMMIT_TO_REF nor a local branch", () => {
		checkoutFeatureBranch(repository);
		commitClean(repository);
		const result = runPrePush(repository, {
			PRE_COMMIT_TO_REF: undefined,
			PRE_COMMIT_LOCAL_BRANCH: undefined,
		});
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("PRE_COMMIT_TO_REF is not set");
	});

	it("refuses when the remote name is not set, without guessing a remote", () => {
		checkoutFeatureBranch(repository);
		commitClean(repository);
		const result = runPrePush(repository, {
			PRE_COMMIT_REMOTE_NAME: undefined,
		});
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("PRE_COMMIT_REMOTE_NAME is not set");
	});

	it("refuses a FROM_REF that is not a commit", () => {
		checkoutFeatureBranch(repository);
		commitClean(repository);
		const result = runPrePush(repository, {
			PRE_COMMIT_FROM_REF: "3".repeat(40),
		});
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("PRE_COMMIT_FROM_REF");
	});

	it("refuses when the pushed commit has a .gitleaks.toml that is not a verbatim copy, printing no file", () => {
		checkoutFeatureBranch(repository);
		const marker = "CONFIG-MARKER-LINE";
		repository.write(
			".gitleaks.toml",
			`${repository.git(["show", "main:.gitleaks.toml"])}\n# ${marker}\n`,
		);
		repository.commit("edit the config copy");
		const result = runPrePush(repository);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("verbatim copy");
		expect(result.output).not.toContain(marker);
		expect(result.output).not.toContain("onsa canonical gitleaks config");
	});

	it("compares the .gitleaks.toml of the commit being pushed, not the work tree's", () => {
		checkoutFeatureBranch(repository);
		commitClean(repository);
		repository.write(".gitleaks.toml", "edited after the commit\n");
		const result = runPrePush(repository);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
	});

	it("refuses when the pushed commit has no .gitleaks.toml", () => {
		checkoutFeatureBranch(repository);
		repository.git(["rm", "-q", ".gitleaks.toml"]);
		repository.commit("remove the config copy");
		const result = runPrePush(repository);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("is not in the commit being pushed");
	});

	it.each([
		["[skip ci]"],
		["[ci skip]"],
		["[no ci]"],
		["[skip actions]"],
		["[actions skip]"],
		["skip-checks: true"],
		["[SKIP CI]"],
		["[skip   ci]"],
		["[skipci]"],
		["skip-checks:true"],
	])("refuses a commit message that carries %s", (directive) => {
		checkoutFeatureBranch(repository);
		commitClean(repository, `a change ${directive}`);
		const result = runPrePush(repository);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("would start no workflow run");
	});

	it("refuses an directive in an older commit of the range", () => {
		checkoutFeatureBranch(repository);
		commitClean(repository, "older [skip ci]");
		commitClean(repository, "newer");
		const result = runPrePush(repository);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("[skip ci]");
	});

	it("refuses an directive in the tip commit when the range excludes it", () => {
		checkoutFeatureBranch(repository);
		const tip = commitClean(repository, "the tip [skip ci]");
		const result = runPrePush(repository, { PRE_COMMIT_FROM_REF: tip });
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("[skip ci]");
	});

	it("refuses a skip directive before it runs gitleaks at all", () => {
		checkoutFeatureBranch(repository);
		commitClean(repository, "a change [skip ci]");
		const shim = createGitleaksShim();
		const result = runPrePush(repository, shim.environment);
		const calls = shim.readCalls();
		shim.cleanup();
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(calls).toEqual([]);
	});

	it("refuses an directive in the message of an annotated tag being pushed", () => {
		repository.git(["tag", "-a", "v9.9.9", "-m", "release [skip ci]"]);
		const result = runPrePush(repository, {
			PRE_COMMIT_TO_REF: repository.git(["rev-parse", "v9.9.9"]),
		});
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("would start no workflow run");
	});

	it("passes a message that only mentions skipping", () => {
		checkoutFeatureBranch(repository);
		commitClean(repository, "skip the cache when the ci runs");
		expect(runPrePush(repository).status).toBe(EXIT_CLEAN);
	});

	it("refuses a pushed tag ref that cannot be resolved", () => {
		const commit = repository.git(["rev-parse", "HEAD"]);
		const result = runScan(
			repository,
			createCiPushArguments(commit, "refs/tags/ghost"),
		);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("refs/tags/ghost");
	});

	describe("Git LFS pointers", () => {
		// git-lfs v3.8.1 lfs/pointer.go v1Aliases: the three versions its decoder accepts. It
		// decodes only a blob under 1024 bytes (lfs/scanner.go BlobSizeCutoff) and trims leading
		// white space as Go's bytes.TrimSpace does: Unicode white space, not only the ASCII kind.
		const lfsPointerVersions = [
			"https://git-lfs.github.com/spec/v1",
			"https://hawser.github.com/spec/v1",
			// Written in two pieces: the version is a historic http URL the scanner must still refuse.
			["http", "://git-media.io/v/2"].join(""),
		];

		it.each(
			lfsPointerVersions,
		)("refuses a pointer file of version %s", (version) => {
			checkoutFeatureBranch(repository);
			repository.write("big.bin", createLfsPointer(version));
			repository.commit("pointer");
			const result = scanPushedBranch(repository);
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain("LFS pointer");
		});

		it.each([
			["ASCII white space before the version line", "\n  \t"],
			["300 bytes of white space before it", " ".repeat(300)],
			["a no-break space (U+00A0) before it", "\u00A0"],
			[
				"a next line (U+0085) and an ideographic space (U+3000)",
				"\u0085\u3000",
			],
			[
				"a line separator (U+2028) and a narrow no-break space (U+202F)",
				"\u2028\u202F",
			],
			["nothing before it", ""],
		])("refuses a pointer with %s", (_label, before) => {
			checkoutFeatureBranch(repository);
			repository.write(
				"big.bin",
				`${before}${createLfsPointer(lfsPointerVersions[0])}`,
			);
			repository.commit("pointer");
			const result = scanPushedBranch(repository);
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain("LFS pointer");
		});

		it("refuses a pointer whose lines end in CRLF", () => {
			checkoutFeatureBranch(repository);
			repository.write(
				"big.bin",
				createLfsPointer(lfsPointerVersions[0], "\r\n"),
			);
			repository.commit("pointer");
			const result = scanPushedBranch(repository);
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain("LFS pointer");
		});

		it("does not take a file for a pointer when the version line goes on after the version", () => {
			checkoutFeatureBranch(repository);
			repository.write(
				"notes.txt",
				`version ${lfsPointerVersions[0]}x\noid sha256:${"a".repeat(64)}\nsize 123\n`,
			);
			repository.commit("not a pointer");
			expect(scanPushedBranch(repository).status).toBe(EXIT_CLEAN);
		});

		it("does not take a text file for a pointer because it mentions a version", () => {
			checkoutFeatureBranch(repository);
			repository.write(
				"notes.txt",
				`see version ${lfsPointerVersions[0]} of the spec\nversion ${lfsPointerVersions[0]}x is not a pointer\n`,
			);
			repository.commit("notes");
			expect(scanPushedBranch(repository).status).toBe(EXIT_CLEAN);
		});

		it("refuses a pointer file with no attribute at all", () => {
			checkoutFeatureBranch(repository);
			repository.write("big.bin", createLfsPointer(lfsPointerVersions[0]));
			repository.commit("pointer");
			const result = scanPushedBranch(repository);
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain("LFS pointer");
		});

		it("refuses a pointer routed by an attribute that a later commit removes", () => {
			checkoutFeatureBranch(repository);
			repository.write(
				".gitattributes",
				"*.bin filter=lfs diff=lfs merge=lfs -text\n",
			);
			repository.write("big.bin", createLfsPointer(lfsPointerVersions[0]));
			repository.commit("lfs");
			repository.git(["rm", "-q", ".gitattributes"]);
			repository.commit("remove the attribute");
			const result = scanPushedBranch(repository);
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain("LFS pointer");
		});
	});

	// A search that fails must not read as "nothing found": grep exits 2 on an error, and
	// `grep -q` in a condition took that for "no match".
	describe("a search that fails", () => {
		it.each([
			[
				"a CI skip directive in a message",
				"skip",
				"a change",
				"cannot search the messages for the directive",
			],
			[
				"the SHA-256 object format in the config",
				"objectformat",
				undefined,
				"cannot read the config of the repository",
			],
		])("refuses instead of passing when the search for %s fails", (_label, words, message, reason) => {
			checkoutFeatureBranch(repository);
			commitClean(repository, message ?? "a change");
			const shim = createFailingCommandShim("grep", words, 2);
			const result = runPrePush(repository, shim.environment);
			shim.cleanup();
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain(reason);
		});

		it("passes the same push when no grep fails (the control)", () => {
			checkoutFeatureBranch(repository);
			commitClean(repository, "a change");
			expect(runPrePush(repository).status).toBe(EXIT_CLEAN);
		});
	});

	it("refuses outside a git repository, with git's own reason", () => {
		const outside = mkdtempSync(join(tmpdir(), "onsa-outside-"));
		const result = runScan(repository, ["audit"], {}, outside);
		rmSync(outside, { recursive: true, force: true });
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain(
			"not inside a git repository, or git refuses it: fatal: not a git repository",
		);
	});

	it("refuses a repository that uses the SHA-256 object format", () => {
		const root = mkdtempSync(join(tmpdir(), "onsa-sha256-"));
		const environment = createCleanEnvironment({
			GIT_AUTHOR_NAME: "t",
			GIT_AUTHOR_EMAIL: "t@example.test",
			GIT_COMMITTER_NAME: "t",
			GIT_COMMITTER_EMAIL: "t@example.test",
		});
		const init = runCommand(
			"git",
			["init", "-q", "--object-format=sha256", "-b", "main"],
			{
				cwd: root,
				env: environment,
			},
		);
		if (init.status !== 0) {
			rmSync(root, { recursive: true, force: true });
			return; // this git cannot make SHA-256 repositories
		}
		writeFileSync(join(root, "a.txt"), "x\n");
		runCommand("git", ["add", "a.txt"], { cwd: root, env: environment });
		runCommand("git", ["commit", "-q", "-m", "m"], {
			cwd: root,
			env: environment,
		});
		const after = runCommand("git", ["rev-parse", "HEAD"], {
			cwd: root,
			env: environment,
		}).stdout.trim();
		const result = runCommand(
			"bash",
			[
				join(repositoryRoot, "scripts/secret-scan/scan.sh"),
				"ci-push",
				"--before",
				"0".repeat(64),
				"--after",
				after,
				"--ref",
				"refs/heads/main",
				"--default-branch",
				"main",
			],
			{ cwd: root, env: environment },
		);
		rmSync(root, { recursive: true, force: true });
		expect(result.status, result.stdout + result.stderr).toBe(EXIT_REFUSED);
		expect(result.stdout + result.stderr).toContain("object format");
	});

	it("refuses a limit that is not a number", () => {
		checkoutFeatureBranch(repository);
		repository.write("a.txt", "a\n");
		repository.commit("a");
		repository.write("b.txt", "b\n");
		repository.commit("b");
		const result = runScanWithLimits(
			repository,
			"PER_COMMIT_PASS_MAX_CONTENT_COMMITS=abc\n",
			createCiPushArguments(
				repository.git(["rev-parse", "HEAD"]),
				"refs/heads/feature",
			),
		);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("is not a number ('abc')");
	});

	// The headers follow each format's own definition, which has more than the first letters,
	// and are as wide as the programs that read the format: bzip2 1.0.8 decompress.c, libarchive's
	// lzip and cab and xar readers, libmspack cabd.c, mackyle/xar lib/archive.c, lzop 1.04 lzop.c,
	// squashfs-tools unsquash-1.c to unsquash-4.c and Linux v6.12 squashfs_fs.h.
	it.each([
		["ar", "213c617263683e0a"],
		["lzma", "5d00008000"],
		["lz4", "04224d18"],
		["compress", "1f9d90"],
		["cab", "4d53434600000000"],
		[
			"cab with the reserved bytes at 4-7 set and those at 12-15 zero",
			`4d534346ffffffff${"11".repeat(4)}00000000`,
		],
		["rpm", "edabeedb"],
		["bzip2 with a block", "425a6839314159265359"],
		["bzip2 of an empty file", "425a6831177245385090"],
		["rar", "526172211a0700"],
		["zstd", "28b52ffd"],
		["the first zstd skippable frame", "502a4d18"],
		["the last zstd skippable frame", "5f2a4d18"],
		["lzip of version 1", "4c5a495001d300"],
		["lzip of version 0", "4c5a495000d300"],
		["lzip with the smallest dictionary size (2^12)", "4c5a4950010c00"],
		["lzip with the largest dictionary size (2^29)", "4c5a4950011d00"],
		["lzop", "894c5a4f000d0a1a0a"],
		["xar of the usual header size (28) and version 1", "78617221001c0001"],
		["xar of the extended header size (64)", "7861722100400001"],
		["xar of a version that mackyle/xar does not check", "78617221001c0000"],
		[
			"cab with the cabinet version at bytes 24-25 and nothing zero before",
			`4d534346ffffffff${"11".repeat(4)}${"22".repeat(4)}${"33".repeat(8)}0301`,
		],
		[
			"squashfs 1.0 (little endian)",
			squashfsSuperblock("68737173", "01000000"),
		],
		[
			"squashfs 2.1 (little endian)",
			squashfsSuperblock("68737173", "02000100"),
		],
		[
			"squashfs 3.0 (little endian)",
			squashfsSuperblock("68737173", "03000000"),
		],
		[
			"squashfs 3.1 (little endian)",
			squashfsSuperblock("68737173", "03000100"),
		],
		[
			"squashfs 4.0 (little endian)",
			squashfsSuperblock("68737173", "04000000"),
		],
		["squashfs 3.1 (big endian)", squashfsSuperblock("73717368", "00030001")],
		["squashfs 4.0 (big endian)", squashfsSuperblock("73717368", "00040000")],
	])("refuses a file that starts like %s", (_label, header) => {
		checkoutFeatureBranch(repository);
		repository.write("data.bin", Buffer.from(header + "00".repeat(8), "hex"));
		repository.commit("archive");
		const result = scanPushedBranch(repository);
		expect(result.status, result.output).toBe(EXIT_REFUSED);
		expect(result.output).toContain("An archive's content is not scanned");
	});

	// Bytes that are not a header of the format, though they start like one.
	it.each([
		["lzip with a dictionary size under 2^12", "4c5a495001" + "0b00"],
		["lzip with a dictionary size over 2^29", "4c5a495001" + "1e00"],
		["lzip of version 2", "4c5a495002d300"],
		["xar with a header size under 28", "78617221" + "0018" + "0001"],
		[
			"xar with a header size that is no multiple of 4",
			"78617221" + "001d" + "0001",
		],
		["squashfs of major version 0", squashfsSuperblock("68737173", "00000000")],
		["squashfs of major version 5", squashfsSuperblock("68737173", "05000000")],
		[
			"cab with no zero reserved bytes and no cabinet version",
			`4d534346ffffffff${"11".repeat(4)}${"22".repeat(4)}${"33".repeat(8)}0000`,
		],
	])("passes a file that starts like %s but is not one", (_label, header) => {
		checkoutFeatureBranch(repository);
		repository.write("data.bin", Buffer.from(header + "41".repeat(40), "hex"));
		repository.commit("not an archive");
		const result = scanPushedBranch(repository);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
	});

	// One git and one perl read every changed blob of a range, and perl must stay in step with
	// git's stream: a blob of 200 KB, one of exactly 1024 bytes, one of 1025, an empty one, and a
	// tar archive or a Git LFS pointer after all of them. The refusal names the blob it is about.
	describe("the blobs of one range, read in one pass", () => {
		it("passes a range of blobs of every size around the limit of what is read", () => {
			checkoutFeatureBranch(repository);
			writeNeighbours(repository);
			repository.commit("sizes");
			const result = scanPushedBranch(repository);
			expect(result.status, result.output).toBe(EXIT_CLEAN);
		});

		it.each([
			["a tar archive", "c-archive.tar", tarHeader(), "An archive's content"],
			[
				"a Git LFS pointer",
				"z-pointer.bin",
				Buffer.from(
					`version https://git-lfs.github.com/spec/v1\noid sha256:${"a".repeat(64)}\nsize 9\n`,
				),
				"LFS pointer",
			],
		])("names %s that comes among them", (_label, name, content, reason) => {
			checkoutFeatureBranch(repository);
			writeNeighbours(repository);
			repository.write(name, content);
			const blob = repository.git(["hash-object", name]);
			repository.commit("sizes and one more");
			const result = scanPushedBranch(repository);
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain(reason);
			expect(result.output).toContain(`blob ${blob.slice(0, 12)}`);
		});

		it("refuses when an object of the range is missing, instead of reading on", () => {
			checkoutFeatureBranch(repository);
			repository.write("lost.txt", "an object that is about to go\n");
			const blob = repository.git(["hash-object", "lost.txt"]);
			repository.commit("lost");
			rmSync(
				join(
					repository.directory,
					".git/objects",
					blob.slice(0, 2),
					blob.slice(2),
				),
			);
			const result = scanPushedBranch(repository);
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain("failed");
		});

		it.each([
			[
				"an object git says is missing",
				"0000000000000000000000000000000000000000 missing\n",
			],
			[
				"an object that is no blob",
				"0000000000000000000000000000000000000000 tree 0\n\n",
			],
			[
				"a blob that is shorter than git says",
				"0000000000000000000000000000000000000000 blob 9\nabc\n",
			],
			[
				"a blob with no line feed after it",
				"0000000000000000000000000000000000000000 blob 3\nabcX",
			],
		])("refuses %s in the stream perl reads", (_label, stream) => {
			checkoutFeatureBranch(repository);
			repository.write("a.txt", "abc\n");
			repository.commit("one blob");
			const shim = createGitShimAnsweringBatch(stream);
			const result = scanPushedBranch(repository, "feature", {
				environment: shim.environment,
			});
			shim.cleanup();
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain("git cannot read the changed blobs");
		});

		it("refuses when perl prints fewer lines than there are changed blobs", () => {
			checkoutFeatureBranch(repository);
			repository.write("a.txt", "abc\n");
			repository.write("b.txt", "def\n");
			repository.commit("two blobs");
			// One well-formed blob only: perl succeeds, one line is missing.
			const shim = createGitShimAnsweringBatch(
				"0000000000000000000000000000000000000000 blob 3\nabc\n",
			);
			const result = scanPushedBranch(repository, "feature", {
				environment: shim.environment,
			});
			shim.cleanup();
			expect(result.status, result.output).toBe(EXIT_REFUSED);
			expect(result.output).toContain("read 1 of the 2 changed blobs");
		});

		it("is not changed by what perl would load or how it would read, from the environment", () => {
			checkoutFeatureBranch(repository);
			writeNeighbours(repository);
			repository.commit("sizes");
			const result = scanPushedBranch(repository, "feature", {
				environment: {
					PERL5OPT: "-MNo::Such::Module",
					PERL5LIB: "/no/such/directory",
					PERLLIB: "/no/such/directory",
					PERL5DB: "BEGIN { die 'debugger' }",
					PERLIO: ":crlf",
					PERL_UNICODE: "SDA",
				},
			});
			expect(result.status, result.output).toBe(EXIT_CLEAN);
		});
	});

	// A text that only opens with the letters of a format is not a file of that format.
	it.each([
		["bzip2", "BZh9 is the header of a bzip2 file\n"],
		["bzip2 with a level that is no digit", "BZhx1AY&SY"],
		["cab", "MSCF is how a cabinet file starts\n"],
		["lzip", "LZIP files start with these letters\n"],
		["lzip with a version that is not 0 or 1", "LZIP\u0002xyz\n"],
		["xar", "xar! is how an xar archive starts\n"],
		["squashfs (little endian)", "hsqs is how a squashfs image starts\n"],
		["squashfs (big endian)", "sqsh is how a squashfs image starts\n"],
		["xar!", "xar!\n"],
	])("passes a text that starts like %s without being one", (_label, text) => {
		checkoutFeatureBranch(repository);
		repository.write("notes.txt", text);
		repository.commit("notes");
		const result = scanPushedBranch(repository);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
	});
});
