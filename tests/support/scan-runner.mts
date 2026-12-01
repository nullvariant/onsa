import {
	chmodSync,
	cpSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	symlinkSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { expect } from "vitest";

import { type TestRepository, zeroSha } from "./git-repository.mjs";
import { fakeAwsKeyId, readGitleaksPin } from "./gitleaks.mjs";
import { repositoryRoot, scanScriptPath } from "./paths.mjs";
import { createCleanEnvironment, runCommand } from "./process.mjs";

export const EXIT_CLEAN = 0;
export const EXIT_FINDINGS = 1;
export const EXIT_REFUSED = 2;
export const FINDINGS_MESSAGE = "suspected secrets were found";

export type ScanResult = { status: number | null; output: string };

export function runScan(
	repository: TestRepository,
	args: string[],
	environment: Record<string, string> = {},
	cwd: string = repository.directory,
	scriptPath: string = scanScriptPath,
): ScanResult {
	const result = runCommand("bash", [scriptPath, ...args], {
		cwd,
		env: createCleanEnvironment(environment),
	});
	return { status: result.status, output: result.stdout + result.stderr };
}

/**
 * A copy of the scan scripts and the canonical config with the content of limits.env replaced:
 * the boundary of the limit is the same at 5 as at 200, and a test needs 6 commits, not 201.
 */
export function createScanCopyWithLimits(limitsText: string) {
	const copy = mkdtempSync(join(tmpdir(), "onsa-copy-"));
	cpSync(
		join(repositoryRoot, "scripts/secret-scan"),
		join(copy, "scripts/secret-scan"),
		{ recursive: true },
	);
	cpSync(
		join(repositoryRoot, "configs/gitleaks"),
		join(copy, "configs/gitleaks"),
		{ recursive: true },
	);
	// scan-support.sh sources the exit statuses from scripts/ci.
	cpSync(join(repositoryRoot, "scripts/ci"), join(copy, "scripts/ci"), {
		recursive: true,
	});
	writeFileSync(join(copy, "scripts/secret-scan/limits.env"), limitsText);
	return {
		scriptPath: join(copy, "scripts/secret-scan/scan.sh"),
		cleanup: () => rmSync(copy, { recursive: true, force: true }),
	};
}

/** Runs the scan from a copy of the scripts that has the given limits.env, then removes the copy. */
export function runScanWithLimits(
	repository: TestRepository,
	limitsText: string,
	args: string[],
	environment: Record<string, string> = {},
): ScanResult {
	const copy = createScanCopyWithLimits(limitsText);
	try {
		return runScan(
			repository,
			args,
			environment,
			repository.directory,
			copy.scriptPath,
		);
	} finally {
		copy.cleanup();
	}
}

/** The programs scan.sh requires, read from the one list it checks them against. */
export function readRequiredTools(): string[] {
	const source = readFileSync(scanScriptPath, "utf8");
	const match = /for tool in ([a-z0-9 ]+); do\n\s+command -v "\$tool"/.exec(
		source,
	);
	if (match === null) {
		throw new Error("the list of required tools is not in scan.sh");
	}
	return match[1].split(" ");
}

/**
 * A directory that holds only the programs the scan needs (symlinks to the ones on this
 * machine's PATH), bash and sh, but not those named in `omitted`: a PATH made of it shows what the
 * scan does when a program is missing.
 */
export function createToolDirectory(omitted: string[]) {
	const directory = mkdtempSync(join(tmpdir(), "onsa-tools-"));
	const wanted = [
		...readRequiredTools(),
		"sha256sum",
		"shasum",
		"bash",
		"sh",
	].filter((tool) => !omitted.includes(tool));
	for (const tool of wanted) {
		const found = runCommand("which", [tool]).stdout.trim();
		if (found !== "") {
			symlinkSync(found, join(directory, tool));
		}
	}
	return {
		environment: { PATH: directory },
		cleanup: () => rmSync(directory, { recursive: true, force: true }),
	};
}

/** Findings are status 1 and say so; a bash error is status 1 too, and says something else. */
export function expectFindings(result: ScanResult) {
	expect(result.status, result.output).toBe(EXIT_FINDINGS);
	expect(result.output).toContain(FINDINGS_MESSAGE);
}

/** The files the verbose report names, one `File:` line per finding. */
export function listFindingFilesFromOutput(output: string): string[] {
	return output
		.split("\n")
		.filter((line) => line.startsWith("File:"))
		.map((line) => line.slice("File:".length).trim());
}

export function createCiPushArguments(
	after: string,
	ref: string,
	options: { before?: string; defaultBranch?: string } = {},
): string[] {
	return [
		"ci-push",
		"--before",
		options.before ?? zeroSha,
		"--after",
		after,
		"--ref",
		ref,
		"--default-branch",
		options.defaultBranch ?? "main",
	];
}

/** A push of a branch, as CI sees it (a new branch unless `before` is given). */
export function scanPushedBranch(
	repository: TestRepository,
	branch = "feature",
	options: {
		before?: string;
		defaultBranch?: string;
		environment?: Record<string, string>;
		scriptPath?: string;
	} = {},
): ScanResult {
	return runScan(
		repository,
		createCiPushArguments(
			repository.git(["rev-parse", "HEAD"]),
			`refs/heads/${branch}`,
			options,
		),
		options.environment,
		repository.directory,
		options.scriptPath,
	);
}

export function checkoutFeatureBranch(repository: TestRepository) {
	repository.git(["checkout", "-q", "-b", "feature"]);
}

/** The variables pre-commit sets for a pre-push hook. */
export function createPrePushEnvironment(
	repository: TestRepository,
	overrides: Record<string, string | undefined> = {},
): Record<string, string> {
	const environment: Record<string, string | undefined> = {
		PRE_COMMIT_TO_REF: repository.git(["rev-parse", "HEAD"]),
		PRE_COMMIT_REMOTE_NAME: "origin",
		PRE_COMMIT_LOCAL_BRANCH: "refs/heads/feature",
		PRE_COMMIT_REMOTE_BRANCH: "refs/heads/feature",
		...overrides,
	};
	return Object.fromEntries(
		Object.entries(environment).filter(
			(entry): entry is [string, string] => entry[1] !== undefined,
		),
	);
}

export function runPrePush(
	repository: TestRepository,
	overrides: Record<string, string | undefined> = {},
): ScanResult {
	const environment = createPrePushEnvironment(repository, overrides);
	// An override of undefined removes the variable instead of inheriting it.
	return runScan(repository, ["pre-push"], environment);
}

export function commitLeak(
	repository: TestRepository,
	path = "leak.txt",
	message = "leak",
): string {
	repository.write(path, `aws_access_key_id = ${fakeAwsKeyId}\n`);
	return repository.commit(message);
}

export function commitClean(repository: TestRepository, message = "clean") {
	repository.write("src/app.txt", "nothing secret\n");
	return repository.commit(message);
}

/** A gitleaks stand-in that answers `version` and replays recorded output for every scan. */
export type ShimOptions = {
	version?: string;
	/** What the stand-in prints on stdout for a scan of a range (a real gitleaks prints findings there). */
	rangeStdout?: string;
	/** Read the whole of stdin in every scan that is not a stdin scan, as a careless tool would. */
	readsStdin?: boolean;
	rangeStderr?: string;
	rangeExit?: number;
	commitStderr?: string;
	commitExit?: number;
	stdinStderr?: string;
	stdinExit?: number;
};

export const cleanRangeStderr =
	"12:00AM INF 2 commits scanned.\n12:00AM INF scanned ~100 bytes (100 bytes) in 1ms\n12:00AM INF no leaks found\n";
export const cleanCommitStderr =
	"12:00AM INF 1 commits scanned.\n12:00AM INF scanned ~50 bytes (50 bytes) in 1ms\n12:00AM INF no leaks found\n";
export const cleanStdinStderr =
	"12:00AM INF scanned ~10 bytes (10 bytes) in 1ms\n12:00AM INF no leaks found\n";

export function createGitleaksShim(options: ShimOptions = {}) {
	const directory = mkdtempSync(join(tmpdir(), "onsa-gitleaks-shim-"));
	const write = (name: string, content: string) =>
		writeFileSync(join(directory, name), content);
	write("range.stdout", options.rangeStdout ?? "");
	write("calls.log", "");
	write("range.stderr", options.rangeStderr ?? cleanRangeStderr);
	write("commit.stderr", options.commitStderr ?? cleanCommitStderr);
	write("stdin.stderr", options.stdinStderr ?? cleanStdinStderr);
	const shim = join(directory, "gitleaks");
	writeFileSync(
		shim,
		`#!/bin/sh
shim_directory='${directory}'
if [ "$1" = version ]; then echo '${options.version ?? readGitleaksPin().version}'; exit 0; fi
if [ "$1" = stdin ]; then cat > /dev/null; cat "$shim_directory/stdin.stderr" >&2; exit ${options.stdinExit ?? 0}; fi
${options.readsStdin ? "cat > /dev/null" : ":"}
case "$*" in
  *'^!'*) echo "commit-pass" >> "$shim_directory/calls.log"; cat "$shim_directory/commit.stderr" >&2; exit ${options.commitExit ?? 0} ;;
  *) echo "range" >> "$shim_directory/calls.log"; cat "$shim_directory/range.stdout"; cat "$shim_directory/range.stderr" >&2; exit ${options.rangeExit ?? 0} ;;
esac
`,
	);
	chmodSync(shim, 0o755);
	return {
		environment: { PATH: `${directory}:${process.env.PATH ?? ""}` },
		/** The scans the stand-in was asked for, in order: "range" or "commit-pass". */
		readCalls: () =>
			readFileSync(join(directory, "calls.log"), "utf8")
				.split("\n")
				.filter(Boolean),
		cleanup: () => rmSync(directory, { recursive: true, force: true }),
	};
}

/**
 * A `command` on PATH that exits with `status` for every call whose arguments (joined by spaces,
 * and with a space at each end) contain `failingText`, and runs the real one for the others.
 */
export function createFailingCommandShim(
	command: string,
	failingText: string,
	status: number,
) {
	const realCommand = runCommand("which", [command]).stdout.trim();
	const directory = mkdtempSync(join(tmpdir(), `onsa-${command}-shim-`));
	const shim = join(directory, command);
	writeFileSync(
		shim,
		`#!/bin/sh\ncase " $* " in *"${failingText}"*) echo "fatal: shim" >&2; exit ${status};; esac\nexec '${realCommand}' "$@"\n`,
	);
	chmodSync(shim, 0o755);
	return {
		environment: { PATH: `${directory}:${process.env.PATH ?? ""}` },
		cleanup: () => rmSync(directory, { recursive: true, force: true }),
	};
}

/**
 * A git on PATH that answers `cat-file --batch` with the given text, whatever it is asked for
 * (a stream git itself would not print, for example `<sha> missing`), and runs the others.
 */
export function createGitShimAnsweringBatch(batchOutput: string) {
	const realGit = runCommand("which", ["git"]).stdout.trim();
	const directory = mkdtempSync(join(tmpdir(), "onsa-git-batch-shim-"));
	const shim = join(directory, "git");
	writeFileSync(
		shim,
		`#!/bin/sh\ncase " $* " in *" cat-file --batch "*) cat > /dev/null; printf '%s' '${batchOutput}'; exit 0;; esac\nexec '${realGit}' "$@"\n`,
	);
	chmodSync(shim, 0o755);
	return {
		environment: { PATH: `${directory}:${process.env.PATH ?? ""}` },
		cleanup: () => rmSync(directory, { recursive: true, force: true }),
	};
}

/** A git on PATH that fails every command that contains the given words, and runs the others. */
export function createFailingGitShim(failingWords: string) {
	return createFailingCommandShim("git", ` ${failingWords} `, 128);
}

/**
 * A git on PATH that records the GIT_* variables every invocation sees (a scan's own calls and
 * gitleaks's), then runs the real git. `readInvocations` returns one record per invocation:
 * the sorted `NAME=value` lines and an `ARGUMENTS=` line with the command.
 */
export function createRecordingGitShim() {
	const realGit = runCommand("which", ["git"]).stdout.trim();
	const directory = mkdtempSync(join(tmpdir(), "onsa-git-recorder-"));
	const log = join(directory, "invocations.log");
	writeFileSync(log, "");
	const shim = join(directory, "git");
	writeFileSync(
		shim,
		`#!/bin/sh\n{ env | grep '^GIT_' | sort; echo "ARGUMENTS=$*"; echo '--'; } >> '${log}'\nexec '${realGit}' "$@"\n`,
	);
	chmodSync(shim, 0o755);
	return {
		environment: { PATH: `${directory}:${process.env.PATH ?? ""}` },
		readInvocations: (): string[][] =>
			readFileSync(log, "utf8")
				.split("--\n")
				.filter((record) => record.trim() !== "")
				.map((record) => record.split("\n").filter(Boolean)),
		/** The command line of every invocation, as `ARGUMENTS=` recorded it, without the prefix. */
		readCommands: (): string[] =>
			readFileSync(log, "utf8")
				.split("\n")
				.filter((line) => line.startsWith("ARGUMENTS="))
				.map((line) => line.slice("ARGUMENTS=".length)),
		cleanup: () => rmSync(directory, { recursive: true, force: true }),
	};
}
