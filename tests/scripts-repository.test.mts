import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { repositoryRoot } from "./support/paths.mjs";
import { createCleanEnvironment, runCommand } from "./support/process.mjs";
import { readRequiredTools } from "./support/scan-runner.mjs";

describe("the scripts of the repository", () => {
	// Workflows run the scripts as `bash script.sh`, but a developer or another tool runs them
	// directly, and a lost executable bit shows up only then. The files that are only sourced
	// (scan-support.sh, exit-statuses.sh) are not executable.
	it("keep every runnable shell script executable in the git index", () => {
		const listed = runCommand("git", ["ls-files", "-s", "--", "scripts"], {
			cwd: repositoryRoot,
			env: createCleanEnvironment(),
		});
		expect(listed.status, listed.stderr).toBe(0);
		const modes = Object.fromEntries(
			listed.stdout
				.split("\n")
				.filter(Boolean)
				.map((line) => {
					// `<mode> <object> <stage>\t<path>`
					const [fields, path] = line.split("\t");
					return [path, fields.split(" ")[0]];
				}),
		);
		const sourced = [
			"scripts/secret-scan/scan-support.sh",
			"scripts/ci/exit-statuses.sh",
		];
		const runnable = Object.keys(modes).filter(
			(path) => path.endsWith(".sh") && !sourced.includes(path),
		);
		expect(runnable.length).toBeGreaterThanOrEqual(6);
		for (const path of runnable) {
			expect(modes[path], path).toBe("100755");
		}
		for (const path of sourced) {
			expect(modes[path], path).toBe("100644");
		}
	});

	// The programs the scan starts, in the one place scan.sh checks for them, and the README's
	// list of what the scan needs.
	it("list in the README the programs scan.sh requires, and the hash programs", () => {
		const readme = readFileSync(join(repositoryRoot, "README.md"), "utf8");
		const line = readme
			.split("\n")
			.find((text) => text.startsWith("- **Tools.**"));
		expect(line).toBeDefined();
		const listed = /on `PATH`: (.*?)\. It refuses/.exec(line ?? "")?.[1] ?? "";
		const names = listed
			.replace(", and one of sha256sum and shasum", "")
			.split(", ");
		expect(names).toEqual([
			"git",
			...readRequiredTools().filter((tool) => tool !== "git"),
		]);
		expect(listed).toContain("one of sha256sum and shasum");
		expect(readRequiredTools().length).toBeGreaterThan(10);
	});
});
