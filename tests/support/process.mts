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

/**
 * The environment of the test process without what would make a result depend on the machine:
 * a developer's global git config and the variables a git hook hands its children.
 */
export function createCleanEnvironment(
	extra: Record<string, string> = {},
): Record<string, string> {
	const environment: Record<string, string> = {};
	for (const [name, value] of Object.entries(process.env)) {
		if (value !== undefined && !name.startsWith("GIT_")) {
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
