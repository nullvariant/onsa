import {
	spawnSync,
	type SpawnSyncOptionsWithStringEncoding,
} from "node:child_process";

/**
 * Runs a command resolved from PATH. The tests deliberately use the tools a developer or a CI
 * runner has installed (git, bash, gitleaks, tar, sha256sum): the scan under test runs them too.
 */
export function runCommand(
	command: string,
	args: string[],
	options: Omit<SpawnSyncOptionsWithStringEncoding, "encoding"> = {},
) {
	return spawnSync(command, args, { ...options, encoding: "utf8" });
}

function isMachineSpecific(name: string): boolean {
	return (
		name.startsWith("GIT_") ||
		name.startsWith("GITHUB_") ||
		name.startsWith("RUNNER_") ||
		name === "CI"
	);
}

/**
 * The environment of the test process without what would make a result depend on the machine:
 * a developer's global git config, the variables a git hook hands its children, and the
 * variables a CI runner sets (GITHUB_ACTIONS, GITHUB_STEP_SUMMARY, RUNNER_TEMP, CI ...), which
 * the scripts read to tell a runner from a terminal. A test that means "on a runner" passes the
 * variables it needs in `extra`.
 */
export function createCleanEnvironment(
	extra: Record<string, string> = {},
): Record<string, string> {
	const environment: Record<string, string> = {};
	for (const [name, value] of Object.entries(process.env)) {
		if (value !== undefined && !isMachineSpecific(name)) {
			environment[name] = value;
		}
	}
	return {
		...environment,
		GIT_CONFIG_GLOBAL: "/dev/null",
		GIT_CONFIG_NOSYSTEM: "1",
		...extra,
	};
}
