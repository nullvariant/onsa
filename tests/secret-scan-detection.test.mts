import { mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { afterEach, beforeEach, expect, it, vi } from "vitest";

import {
	createRepositoryWithRemote,
	type TestRepository,
} from "./support/git-repository.mjs";
import { describeWithGitleaks, fakeAwsKeyId } from "./support/gitleaks.mjs";
import {
	checkoutFeatureBranch,
	commitClean,
	commitLeak,
	createCiPushArguments,
	EXIT_CLEAN,
	expectFindings,
	listFindingFilesFromOutput,
	runPrePush,
	runScan,
	scanPushedBranch,
} from "./support/scan-runner.mjs";

// Every scan starts git and gitleaks several times, and the tests run them synchronously.
vi.setConfig({ testTimeout: 50_000 });

// Node cannot encode UTF-32; every code unit of the ASCII text is the byte and three zeros.
function encodeUtf32(text: string, byteOrder: "le" | "be"): Buffer {
	const units = [...text].map((character) => {
		const unit = Buffer.alloc(4);
		if (byteOrder === "le") {
			unit.writeUInt32LE(character.codePointAt(0) ?? 0);
		} else {
			unit.writeUInt32BE(character.codePointAt(0) ?? 0);
		}
		return unit;
	});
	return Buffer.concat(units);
}

describeWithGitleaks("scan.sh finds what it must", () => {
	let repository: TestRepository;

	// A fresh repository per case: no earlier case's branches or commits are in the range.
	beforeEach(() => {
		repository = createRepositoryWithRemote();
	});

	afterEach(() => {
		repository.cleanup();
	});

	it("passes a clean branch", () => {
		checkoutFeatureBranch(repository);
		commitClean(repository);
		const result = scanPushedBranch(repository);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
		expect(result.output).toContain("Secret scan passed.");
	});

	// One commit holds every case, so one scan reads them all; the report names each file.
	it("catches a key in every path that gitleaks' default config exempts, and in a plain file", () => {
		const paths = [
			"a.txt",
			"a.svg",
			"package-lock.json",
			"pnpm-lock.yaml",
			"yarn.lock",
			"go.sum",
			"node_modules/x/a.txt",
			"vendor/github.com/x/a.go",
			"venv/lib/python3.11/site.py",
			"docs/gitleaks.toml",
			"logo.png",
			"manual.pdf",
		];
		checkoutFeatureBranch(repository);
		for (const path of paths) {
			repository.write(path, `aws_access_key_id = ${fakeAwsKeyId}\n`);
		}
		repository.commit("every path");
		const result = scanPushedBranch(repository);
		expectFindings(result);
		expect(new Set(listFindingFilesFromOutput(result.output))).toEqual(
			new Set(paths),
		);
		expect(result.output).not.toContain(fakeAwsKeyId);
	});

	it("catches a key in files whose names have characters git quotes", () => {
		const names = [
			"日本語.txt",
			'dq"uote.txt',
			"tab\there.txt",
			"new\nline.txt",
			" b/x.txt",
			"é.txt",
			"'single'.txt",
		];
		checkoutFeatureBranch(repository);
		for (const name of names) {
			repository.write(name, `aws_access_key_id = ${fakeAwsKeyId}\n`);
		}
		repository.commit("odd names");
		const result = scanPushedBranch(repository);
		expectFindings(result);
		// The verbose report prints one `File:` line per finding, so a name with a newline is cut at
		// it; gitleaks-config.test.mts compares the exact names through the JSON report.
		expect(new Set(listFindingFilesFromOutput(result.output))).toEqual(
			// The report pads the value, so a leading space is not distinguishable there.
			new Set([
				...names
					.filter((name) => !name.includes("\n"))
					.map((name) => name.trim()),
				"new",
			]),
		);
	});

	it("catches a key in a -diff file, a binary file and a file with a NUL byte", () => {
		checkoutFeatureBranch(repository);
		repository.write(".gitattributes", "hidden.txt -diff\nhidden.dat binary\n");
		repository.write("hidden.txt", `aws_access_key_id = ${fakeAwsKeyId}\n`);
		repository.write("hidden.dat", `aws_access_key_id = ${fakeAwsKeyId}\n`);
		repository.write(
			"nul.bin",
			Buffer.concat([
				Buffer.from("0001", "hex"),
				Buffer.from(`aws_access_key_id = ${fakeAwsKeyId}\n`),
			]),
		);
		repository.commit("hidden content");
		const result = scanPushedBranch(repository);
		expectFindings(result);
		expect(new Set(listFindingFilesFromOutput(result.output))).toEqual(
			new Set(["hidden.txt", "hidden.dat", "nul.bin"]),
		);
	});

	it("catches a key that exists only in a merge commit", () => {
		checkoutFeatureBranch(repository);
		repository.write("shared.txt", "base\n");
		repository.commit("base");
		repository.git(["checkout", "-q", "-b", "side"]);
		repository.write("shared.txt", "side change\n");
		repository.commit("side change");
		repository.git(["checkout", "-q", "feature"]);
		repository.write("shared.txt", "feature change\n");
		repository.commit("feature change");
		try {
			repository.git(["merge", "--no-commit", "--no-ff", "side"]);
		} catch {
			// the conflict is expected; the resolution below is the evil merge
		}
		repository.write("shared.txt", `resolved with ${fakeAwsKeyId}\n`);
		repository.git(["add", "-A"]);
		repository.git(["commit", "-q", "--no-edit"]);
		const result = scanPushedBranch(repository);
		expectFindings(result);
	});

	it("catches a line that carries a gitleaks:allow comment", () => {
		checkoutFeatureBranch(repository);
		repository.write(
			"allowed.txt",
			`aws_access_key_id = ${fakeAwsKeyId} # gitleaks:allow\n`,
		);
		repository.commit("add an allowed line");
		const result = scanPushedBranch(repository);
		expectFindings(result);
	});

	it("catches a key in a commit message", () => {
		checkoutFeatureBranch(repository);
		commitClean(repository, `message with ${fakeAwsKeyId}`);
		const result = scanPushedBranch(repository);
		expectFindings(result);
		expect(result.output).toContain("message or header");
	});

	it("catches a key in the author name", () => {
		checkoutFeatureBranch(repository);
		repository.write("src/app.txt", "nothing secret\n");
		repository.commit("author name", { GIT_AUTHOR_NAME: fakeAwsKeyId });
		expectFindings(scanPushedBranch(repository));
	});

	it("catches a key in the committer email", () => {
		checkoutFeatureBranch(repository);
		repository.write("src/app.txt", "nothing secret\n");
		repository.commit("committer email", {
			GIT_COMMITTER_EMAIL: `${fakeAwsKeyId}@example.test`,
		});
		expectFindings(scanPushedBranch(repository));
	});

	it("catches a key in a changed file name", () => {
		checkoutFeatureBranch(repository);
		repository.write(`notes-${fakeAwsKeyId}.txt`, "nothing secret\n");
		repository.commit("file name");
		const result = scanPushedBranch(repository);
		expectFindings(result);
		expect(result.output).toContain("changed file names");
	});

	it("catches a key in the pushed branch name", () => {
		checkoutFeatureBranch(repository);
		commitClean(repository);
		const result = scanPushedBranch(repository, `topic-${fakeAwsKeyId}`);
		expectFindings(result);
		expect(result.output).toContain("ref names");
	});

	it("catches a key in the head ref name", () => {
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
			`topic-${fakeAwsKeyId}`,
		]);
		expectFindings(result);
	});

	it("catches a key in an annotated tag message when the push names the tag object", () => {
		repository.git(["tag", "-a", "v9.9.9", "-m", `release ${fakeAwsKeyId}`]);
		const tagObject = repository.git(["rev-parse", "v9.9.9"]);
		const result = runScan(
			repository,
			createCiPushArguments(tagObject, "refs/tags/v9.9.9"),
		);
		expectFindings(result);
		expect(result.output).toContain("annotated tag objects");
	});

	it("catches the same key when the push names the commit the tag points to", () => {
		repository.git(["tag", "-a", "v9.9.9", "-m", `release ${fakeAwsKeyId}`]);
		const commit = repository.git(["rev-parse", "v9.9.9^{commit}"]);
		const result = runScan(
			repository,
			createCiPushArguments(commit, "refs/tags/v9.9.9"),
		);
		expectFindings(result);
	});

	it("passes a clean annotated tag", () => {
		repository.git(["tag", "-a", "v9.9.9", "-m", "release"]);
		const tagObject = repository.git(["rev-parse", "v9.9.9"]);
		const result = runScan(
			repository,
			createCiPushArguments(tagObject, "refs/tags/v9.9.9"),
		);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
	});

	it("scans a UTF-16 file after decoding it", () => {
		checkoutFeatureBranch(repository);
		repository.write(
			"wide.txt",
			Buffer.concat([
				Buffer.from("fffe", "hex"),
				Buffer.from(`aws_access_key_id = ${fakeAwsKeyId}\n`, "utf16le"),
			]),
		);
		repository.commit("utf-16");
		const result = scanPushedBranch(repository);
		expectFindings(result);
		expect(result.output).toContain("UTF-16 and UTF-32 files, decoded");
	});

	// The little-endian UTF-32 mark (ff fe 00 00) starts with the UTF-16 little-endian mark
	// (ff fe): the longer mark must be tried first, or the file is decoded as UTF-16.
	it.each([
		["little-endian", "fffe0000", "le"],
		["big-endian", "0000feff", "be"],
	] as const)("scans a %s UTF-32 file after decoding it", (_label, mark, byteOrder) => {
		checkoutFeatureBranch(repository);
		repository.write(
			"wide.txt",
			Buffer.concat([
				Buffer.from(mark, "hex"),
				encodeUtf32(`aws_access_key_id = ${fakeAwsKeyId}\n`, byteOrder),
			]),
		);
		repository.commit("utf-32");
		const result = scanPushedBranch(repository);
		expectFindings(result);
		expect(result.output).toContain("UTF-16 and UTF-32 files, decoded");
	});

	it("passes a UTF-16 file without a secret", () => {
		checkoutFeatureBranch(repository);
		repository.write(
			"wide.txt",
			Buffer.concat([
				Buffer.from("fffe", "hex"),
				Buffer.from("hello\n", "utf16le"),
			]),
		);
		repository.commit("utf-16");
		expect(scanPushedBranch(repository).status).toBe(EXIT_CLEAN);
	});

	// One audit reads every case below, each in its own place in the repository.
	it("catches a key on a branch that is not checked out, in a -diff file, in a gitleaks:allow line, in a message, a tag and a branch name", () => {
		checkoutFeatureBranch(repository);
		repository.write(".gitattributes", "hidden.txt -diff\n");
		commitLeak(repository, "hidden.txt");
		repository.write(
			"allowed.txt",
			`aws_access_key_id = ${fakeAwsKeyId} # gitleaks:allow\n`,
		);
		repository.commit(`message ${fakeAwsKeyId}`);
		repository.git(["tag", "-a", "v9.9.9", "-m", `release ${fakeAwsKeyId}`]);
		repository.git(["branch", `topic-${fakeAwsKeyId}`]);
		repository.git(["checkout", "-q", "main"]);
		const result = runScan(repository, ["audit"]);
		expectFindings(result);
		expect(new Set(listFindingFilesFromOutput(result.output))).toEqual(
			new Set(["hidden.txt", "allowed.txt"]),
		);
		for (const label of [
			"the commit objects of",
			"annotated tag objects: suspected secret",
			"ref names: suspected secret",
		]) {
			expect(result.output, label).toContain(label);
		}
	});

	it("passes commits that are clean", () => {
		checkoutFeatureBranch(repository);
		commitClean(repository);
		const result = runPrePush(repository);
		expect(result.status, result.output).toBe(EXIT_CLEAN);
	});

	it("catches a key in a -diff file of a new branch", () => {
		checkoutFeatureBranch(repository);
		repository.write(".gitattributes", "hidden.txt -diff\n");
		commitLeak(repository, "hidden.txt");
		const result = runPrePush(repository);
		expectFindings(result);
	});

	it("decodes a UTF-16 file that replaces a symlink (a type change)", () => {
		checkoutFeatureBranch(repository);
		symlinkSync("target", join(repository.directory, "data"));
		repository.commit("a symlink");
		rmSync(join(repository.directory, "data"));
		repository.write(
			"data",
			Buffer.concat([
				Buffer.from("fffe", "hex"),
				Buffer.from(`aws_access_key_id = ${fakeAwsKeyId}\n`, "utf16le"),
			]),
		);
		repository.commit("a regular file in its place");
		expectFindings(scanPushedBranch(repository));
	});

	it("does not let a .gitleaksignore in the working directory hide a finding on stdin", () => {
		checkoutFeatureBranch(repository);
		commitClean(repository, `message ${fakeAwsKeyId}`);
		const subdirectory = join(repository.directory, "sub");
		mkdirSync(subdirectory);
		let ignored = "";
		for (let line = 1; line <= 80; line += 1) {
			ignored += `:aws-access-token:${line}\n`;
		}
		writeFileSync(join(subdirectory, ".gitleaksignore"), ignored);
		const result = runScan(
			repository,
			createCiPushArguments(
				repository.git(["rev-parse", "HEAD"]),
				"refs/heads/feature",
			),
			{},
			subdirectory,
		);
		expectFindings(result);
	});
});
