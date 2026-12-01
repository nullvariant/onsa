import {
	copyFileSync,
	mkdirSync,
	mkdtempSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { canonicalGitleaksConfigPath } from "./paths.mjs";
import { createCleanEnvironment, runCommand } from "./process.mjs";

const gitIdentity = {
	GIT_AUTHOR_NAME: "Test Author",
	GIT_AUTHOR_EMAIL: "author@example.test",
	GIT_COMMITTER_NAME: "Test Committer",
	GIT_COMMITTER_EMAIL: "committer@example.test",
};

export const zeroSha = "0".repeat(40);

// A full SHA of one repeated hex digit, for the places where only its shape matters.
export function createFullSha(hexDigit: string): string {
	return hexDigit.repeat(40);
}

const createFileContent = (index: number) => `file ${index}\n`;

// A fast-import line that writes bulk/file-N.txt with the given mode.
const createFileModifyCommand = (index: number, mode: string) =>
	`M ${mode} inline bulk/file-${index}.txt\ndata ${createFileContent(index).length}\n${createFileContent(index)}`;

export type AddCommitsOptions = {
	/** Each commit adds a small file. */
	addsContent?: boolean;
	/**
	 * One commit adds `count` files, then `count` commits each delete one of them ("delete") or
	 * change its mode without changing its content ("chmod"). Only the first adds content.
	 */
	change?: "delete" | "chmod";
};

export type TestRepository = {
	directory: string;
	remoteDirectory: string;
	git: (args: string[], environment?: Record<string, string>) => string;
	write: (relativePath: string, content: string | Buffer) => void;
	commit: (message: string, environment?: Record<string, string>) => string;
	/**
	 * Adds commits to the checked-out branch in one git process (git fast-import): empty ones,
	 * or ones that each add a small file.
	 */
	addCommits: (count: number, options?: AddCommitsOptions) => void;
	cleanup: () => void;
};

/**
 * A repository whose default branch `main` holds onsa's config copy and has been pushed to
 * a bare remote called `origin`, so `refs/remotes/origin/main` exists as it does in CI.
 */
export function createRepositoryWithRemote(): TestRepository {
	const root = mkdtempSync(join(tmpdir(), "onsa-scan-"));
	const directory = join(root, "work");
	const remoteDirectory = join(root, "remote.git");
	mkdirSync(directory);

	const git = (args: string[], environment: Record<string, string> = {}) => {
		const result = runCommand("git", args, {
			cwd: directory,
			env: createCleanEnvironment({ ...gitIdentity, ...environment }),
		});
		if (result.status !== 0) {
			throw new Error(`git ${args.join(" ")} failed: ${result.stderr}`);
		}
		return result.stdout.trim();
	};
	const write = (relativePath: string, content: string | Buffer) => {
		const target = join(directory, relativePath);
		mkdirSync(dirname(target), { recursive: true });
		writeFileSync(target, content);
	};
	const commit = (
		message: string,
		environment: Record<string, string> = {},
	) => {
		git(["add", "-A", "-f"], environment);
		git(["commit", "-q", "--allow-empty", "-m", message], environment);
		return git(["rev-parse", "HEAD"]);
	};

	const addCommits = (count: number, options: AddCommitsOptions = {}) => {
		const branch = git(["symbolic-ref", "HEAD"]);
		const tip = git(["rev-parse", "HEAD"]);
		let stream = "";
		let isFirst = true;
		const addCommit = (message: string, changes: string) => {
			stream += `commit ${branch}\ncommitter T <t@example.test> 1700000000 +0000\ndata ${message.length}\n${message}\n`;
			if (isFirst) {
				stream += `from ${tip}\n`;
				isFirst = false;
			}
			stream += `${changes}\n`;
		};
		if (options.change !== undefined) {
			let seed = "";
			for (let index = 0; index < count; index += 1) {
				seed += createFileModifyCommand(index, "100644");
			}
			addCommit("seed", seed);
		}
		for (let index = 0; index < count; index += 1) {
			const message = `commit ${index}`;
			if (options.change === "delete") {
				addCommit(message, `D bulk/file-${index}.txt\n`);
			} else if (options.change === "chmod") {
				addCommit(message, createFileModifyCommand(index, "100755"));
			} else {
				addCommit(
					message,
					options.addsContent ? createFileModifyCommand(index, "100644") : "",
				);
			}
		}
		const result = runCommand("git", ["fast-import", "--quiet"], {
			cwd: directory,
			env: createCleanEnvironment(),
			input: stream,
		});
		if (result.status !== 0) {
			throw new Error(`git fast-import failed: ${result.stderr}`);
		}
		git(["reset", "-q", "--hard", "HEAD"]);
	};

	git(["init", "-q", "-b", "main"]);
	git(["config", "commit.gpgsign", "false"]);
	copyFileSync(canonicalGitleaksConfigPath, join(directory, ".gitleaks.toml"));
	write("README.md", "clean\n");
	commit("initial commit");
	git(["init", "-q", "--bare", remoteDirectory]);
	git(["remote", "add", "origin", remoteDirectory]);
	git(["push", "-q", "origin", "main"]);

	return {
		directory,
		remoteDirectory,
		git,
		write,
		commit,
		addCommits,
		cleanup: () => rmSync(root, { recursive: true, force: true }),
	};
}
