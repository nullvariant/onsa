import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";
import { parse } from "yaml";

import { configsDirectory, repositoryRoot } from "./support/paths.mjs";

type DependabotUpdate = {
	"package-ecosystem": string;
	directory?: string;
	directories?: string[];
	schedule: { interval: string; day: string; timezone: string };
	"open-pull-requests-limit": number;
	cooldown: { "default-days": number };
	[key: string]: unknown;
};
type DependabotConfig = { version: number; updates: DependabotUpdate[] };

type PackageRule = {
	description: string;
	matchPackageNames?: string[];
	matchManagers?: string[];
	matchUpdateTypes?: string[];
	matchCurrentVersion?: string;
	minimumReleaseAge?: string;
	enabled?: boolean;
	automerge?: boolean;
	groupName?: string;
};
type RenovateConfig = {
	extends: string[];
	description: string[];
	timezone: string;
	dependencyDashboard: { enabled: boolean };
	platformAutomerge: boolean;
	ignoreTests: boolean;
	toolSettings: { pnpmMinimumReleaseAgeExcludeSecurityUpdates: boolean };
	minimumReleaseAge: string;
	minimumReleaseAgeBehaviour: string;
	"pre-commit"?: { enabled: boolean };
	packageRules?: PackageRule[];
	[key: string]: unknown;
};

function readDependabot(path: string): {
	raw: string;
	config: DependabotConfig;
} {
	const raw = readFileSync(path, "utf8");
	return { raw, config: parse(raw) };
}

function readRenovate(path: string): RenovateConfig {
	return JSON.parse(readFileSync(path, "utf8"));
}

const dependabotTemplatePath = resolve(
	configsDirectory,
	"dependabot/dependabot.yml",
);
const renovateTemplatePath = resolve(
	configsDirectory,
	"renovate/renovate.json",
);
const ownDependabotPath = resolve(repositoryRoot, ".github/dependabot.yml");
const ownRenovatePath = resolve(repositoryRoot, "renovate.json");

/** An ecosystem's block without the place of its manifests, which differs between repositories. */
function withoutLocation(update: DependabotUpdate) {
	return Object.fromEntries(
		Object.entries(update).filter(
			([key]) => key !== "directory" && key !== "directories",
		),
	);
}

/** The sentence of each file's header that the other copies of it must repeat word for word. */
function listHeaderComments(raw: string): string {
	return raw
		.split("\n")
		.filter((line) => line.startsWith("#"))
		.join("\n");
}

describe("dependabot templates and onsa's own dependabot.yml", () => {
	const template = readDependabot(dependabotTemplatePath);
	const own = readDependabot(ownDependabotPath);

	for (const [subject, { config }] of [
		["the template", template],
		["onsa's own file", own],
	] as const) {
		describe(subject, () => {
			it("uses version 2", () => {
				expect(config.version).toBe(2);
			});

			it("switches off every version-update PR; security updates have a separate limit", () => {
				for (const update of config.updates) {
					expect(
						update["open-pull-requests-limit"],
						update["package-ecosystem"],
					).toBe(0);
				}
			});

			it("keeps a 7-day cooldown on every ecosystem, the value Semgrep's package_managers rules ask for", () => {
				for (const update of config.updates) {
					expect(update.cooldown, update["package-ecosystem"]).toEqual({
						"default-days": 7,
					});
				}
			});

			it("states the schedule the key requires, in one timezone", () => {
				for (const update of config.updates) {
					expect(update.schedule, update["package-ecosystem"]).toEqual({
						interval: "weekly",
						day: "monday",
						timezone: "Asia/Tokyo",
					});
				}
			});

			it("carries no option that would make a PR open or merge by itself", () => {
				const allowedKeys = new Set([
					"package-ecosystem",
					"directory",
					"directories",
					"schedule",
					"open-pull-requests-limit",
					"cooldown",
				]);
				for (const update of config.updates) {
					expect(
						Object.keys(update).filter((key) => !allowedKeys.has(key)),
						update["package-ecosystem"],
					).toEqual([]);
				}
			});
		});
	}

	it("the template covers exactly the ecosystems of the standard: GitHub Actions, npm (which covers pnpm) and pip", () => {
		expect(
			template.config.updates.map((update) => update["package-ecosystem"]),
		).toEqual(["github-actions", "npm", "pip"]);
	});

	it("onsa's own file repeats the template's blocks for the ecosystems onsa uses, apart from where the manifests are", () => {
		for (const update of own.config.updates) {
			const matching = template.config.updates.find(
				(candidate) =>
					candidate["package-ecosystem"] === update["package-ecosystem"],
			);
			expect(withoutLocation(update)).toEqual(
				withoutLocation(matching as never),
			);
		}
		expect(
			own.config.updates.map((update) => update["package-ecosystem"]),
		).toEqual(["github-actions", "npm"]);
	});

	it("onsa's own file starts with the template's explanation", () => {
		expect(listHeaderComments(own.raw)).toBe(listHeaderComments(template.raw));
	});

	it("states nothing that is false once the file is copied", () => {
		expect(listHeaderComments(template.raw)).not.toMatch(
			/placeholder|Copy this file|Usage:|configs\/|template/i,
		);
	});
});

/** What Renovate resolves for one update, for the match keys the templates use. */
type UpdateUnderTest = {
	packageName: string;
	manager: string;
	updateType: "major" | "minor" | "patch";
	currentVersion: string;
	/** A fix for a known vulnerability: Renovate forces these on, whatever the rules say. */
	isVulnerabilityFix: boolean;
};

const supportedMatchKeys = [
	"matchPackageNames",
	"matchManagers",
	"matchUpdateTypes",
	"matchCurrentVersion",
];
const supportedEffectKeys = [
	"minimumReleaseAge",
	"enabled",
	"automerge",
	"groupName",
];

/** Renovate's glob: `*` stays inside one path segment, so `@scope/pkg-*` does not cross a `/`. */
function matchesGlob(pattern: string, value: string): boolean {
	const source = pattern
		.split("*")
		.map((part) => part.replaceAll(/[.+?^${}()|[\]\\]/g, String.raw`\$&`))
		.join("[^/]*");
	return new RegExp(`^${source}$`).test(value);
}

function matchesRule(rule: PackageRule, update: UpdateUnderTest): boolean {
	if (
		rule.matchPackageNames &&
		!rule.matchPackageNames.some((pattern) =>
			matchesGlob(pattern, update.packageName),
		)
	) {
		return false;
	}
	if (rule.matchManagers && !rule.matchManagers.includes(update.manager)) {
		return false;
	}
	if (
		rule.matchUpdateTypes &&
		!rule.matchUpdateTypes.includes(update.updateType)
	) {
		return false;
	}
	if (rule.matchCurrentVersion !== undefined) {
		const negated = rule.matchCurrentVersion.startsWith("!");
		const regex = rule.matchCurrentVersion.replace(/^!?\/(.*)\/$/, "$1");
		if (new RegExp(regex).test(update.currentVersion) === negated) {
			return false;
		}
	}
	return true;
}

/**
 * The preset security:only-security-updates disables every package and re-enables the
 * vulnerability alerts; the repository's own rules come after the preset, in order, and the
 * last matching rule wins for each setting.
 */
function resolveUpdate(config: RenovateConfig, update: UpdateUnderTest) {
	let enabled = false;
	let automerge = false;
	let groupName: string | undefined;
	for (const rule of config.packageRules ?? []) {
		if (!matchesRule(rule, update)) {
			continue;
		}
		enabled = rule.enabled ?? enabled;
		automerge = rule.automerge ?? automerge;
		groupName = rule.groupName ?? groupName;
	}
	return {
		enabled: update.isVulnerabilityFix || enabled,
		automerge,
		groupName,
	};
}

function vulnerabilityFix(
	packageName: string,
	manager: string,
	currentVersion: string,
	updateType: UpdateUnderTest["updateType"],
): UpdateUnderTest {
	return {
		packageName,
		manager,
		updateType,
		currentVersion,
		isVulnerabilityFix: true,
	};
}

function newVersion(
	packageName: string,
	manager: string,
	currentVersion: string,
	updateType: UpdateUnderTest["updateType"],
): UpdateUnderTest {
	return {
		packageName,
		manager,
		updateType,
		currentVersion,
		isVulnerabilityFix: false,
	};
}

describe("configs/renovate/renovate.json", () => {
	const template = readRenovate(renovateTemplatePath);
	const rules = template.packageRules ?? [];

	it("starts from the security-only preset and nothing else", () => {
		expect(template.extends).toEqual(["security:only-security-updates"]);
	});

	it("waits 7 days for a new version and never treats a version without a release date as old enough", () => {
		expect(template.minimumReleaseAge).toBe("7 days");
		expect(template.minimumReleaseAgeBehaviour).toBe("timestamp-required");
	});

	it("states the 7-day wait in every rule that names packages, as Semgrep's package_managers rule asks of each such rule", () => {
		const naming = rules.filter((rule) => rule.matchPackageNames);
		expect(naming.length).toBeGreaterThan(0);
		for (const rule of naming) {
			expect(rule.minimumReleaseAge, rule.description).toBe("7 days");
		}
	});

	it("leaves merging to Renovate, after the checks, rather than to GitHub's auto-merge", () => {
		expect(template.platformAutomerge).toBe(false);
		// Renovate merges only when every status check has succeeded, unless this is true.
		expect(template.ignoreTests).toBe(false);
	});

	it("lets a vulnerability fix younger than pnpm's own release age in, by that exact version only", () => {
		expect(template.toolSettings).toEqual({
			pnpmMinimumReleaseAgeExcludeSecurityUpdates: true,
		});
	});

	it("manages the onsa rev of .pre-commit-config.yaml, which must equal the workflow's onsa commit", () => {
		expect(template["pre-commit"]).toEqual({ enabled: true });
	});

	it("explains every rule, and itself", () => {
		expect(template.description.length).toBeGreaterThan(0);
		for (const rule of rules) {
			expect(rule.description.length, rule.description).toBeGreaterThan(20);
		}
	});

	it("uses only the keys the behaviour tests below understand, so no rule goes untested", () => {
		for (const rule of rules) {
			const keys = Object.keys(rule).filter((key) => key !== "description");
			for (const key of keys) {
				expect(
					[...supportedMatchKeys, ...supportedEffectKeys],
					rule.description,
				).toContain(key);
			}
		}
	});

	it("enables only onsa; nothing else gains a PR from a rule", () => {
		for (const rule of rules.filter((candidate) => candidate.enabled)) {
			expect(rule.matchPackageNames).toEqual([
				"nullvariant/onsa",
				"@nullvariant/onsa-*",
			]);
		}
	});

	it("puts the rule that bars merging a workflow change after every rule that merges", () => {
		const last = rules.at(-1);
		expect(last).toMatchObject({
			matchManagers: ["github-actions"],
			automerge: false,
		});
		expect(last?.matchPackageNames).toBeUndefined();
		expect(last?.matchUpdateTypes).toBeUndefined();
	});

	describe("what each kind of update resolves to", () => {
		const cases: [string, UpdateUnderTest, boolean, boolean][] = [
			// [name, update, expected enabled, expected automerge (checked only for an enabled update)]
			[
				"a vulnerability fix, patch of 1.x",
				vulnerabilityFix("left-pad", "npm", "1.2.3", "patch"),
				true,
				true,
			],
			[
				"a vulnerability fix, minor of 1.x",
				vulnerabilityFix("left-pad", "npm", "1.2.3", "minor"),
				true,
				true,
			],
			[
				"a vulnerability fix, major",
				vulnerabilityFix("left-pad", "npm", "1.2.3", "major"),
				true,
				false,
			],
			[
				"a vulnerability fix, patch of 0.x",
				vulnerabilityFix("left-pad", "npm", "0.4.1", "patch"),
				true,
				false,
			],
			[
				"a vulnerability fix, minor of 0.x",
				vulnerabilityFix("left-pad", "npm", "0.4.1", "minor"),
				true,
				false,
			],
			[
				"a vulnerability fix, patch of a Python package",
				vulnerabilityFix("requests", "pep621", "2.31.0", "patch"),
				true,
				true,
			],
			[
				"a vulnerability fix, minor of mypy (locked to a minor)",
				vulnerabilityFix("mypy", "pep621", "1.18.0", "minor"),
				true,
				false,
			],
			[
				"a vulnerability fix, patch of mypy",
				vulnerabilityFix("mypy", "pep621", "1.18.0", "patch"),
				true,
				true,
			],
			[
				"a vulnerability fix, minor of ruff",
				vulnerabilityFix("ruff", "pep621", "0.14.0", "minor"),
				true,
				false,
			],
			[
				"a vulnerability fix, minor of uv",
				vulnerabilityFix("uv", "pep621", "0.11.0", "minor"),
				true,
				false,
			],
			[
				"a vulnerability fix, minor of pip-audit",
				vulnerabilityFix("pip-audit", "pep621", "2.10.0", "minor"),
				true,
				false,
			],
			[
				"a vulnerability fix to an Action, patch",
				vulnerabilityFix(
					"actions/checkout",
					"github-actions",
					"7.0.0",
					"patch",
				),
				true,
				false,
			],
			[
				"a vulnerability fix to an Action, minor",
				vulnerabilityFix(
					"actions/checkout",
					"github-actions",
					"7.0.0",
					"minor",
				),
				true,
				false,
			],
			[
				"a plain new version of an npm package",
				newVersion("left-pad", "npm", "1.2.3", "patch"),
				false,
				false,
			],
			[
				"a plain new minor of an npm package",
				newVersion("left-pad", "npm", "1.2.3", "minor"),
				false,
				false,
			],
			[
				"a plain new version of an Action",
				newVersion("actions/checkout", "github-actions", "7.0.0", "major"),
				false,
				false,
			],
			[
				"an onsa package, patch of 0.x",
				newVersion("@nullvariant/onsa-eslint-config", "npm", "0.1.0", "patch"),
				true,
				true,
			],
			[
				"an onsa package, patch of 1.x",
				newVersion("@nullvariant/onsa-tsconfig", "npm", "1.0.0", "patch"),
				true,
				true,
			],
			[
				"an onsa package, minor",
				newVersion("@nullvariant/onsa-eslint-config", "npm", "0.1.0", "minor"),
				true,
				false,
			],
			[
				"an onsa package, major",
				newVersion("@nullvariant/onsa-eslint-config", "npm", "1.0.0", "major"),
				true,
				false,
			],
			[
				"the onsa reusable workflow, patch",
				newVersion("nullvariant/onsa", "github-actions", "1.0.0", "patch"),
				true,
				false,
			],
			[
				"the onsa reusable workflow, minor",
				newVersion("nullvariant/onsa", "github-actions", "1.0.0", "minor"),
				true,
				false,
			],
			[
				"the onsa rev of .pre-commit-config.yaml, patch",
				newVersion("nullvariant/onsa", "pre-commit", "1.0.0", "patch"),
				true,
				false,
			],
		];

		it.each(
			cases,
		)("%s", (_name, update, expectedEnabled, expectedAutomerge) => {
			const resolved = resolveUpdate(template, update);
			expect(resolved.enabled).toBe(expectedEnabled);
			// A disabled update raises no PR, so there is no merge to decide.
			if (resolved.enabled) {
				expect(resolved.automerge).toBe(expectedAutomerge);
			}
		});

		it("moves the onsa workflow reference and the onsa pre-commit rev in one PR", () => {
			const workflow = resolveUpdate(
				template,
				newVersion("nullvariant/onsa", "github-actions", "1.0.0", "minor"),
			);
			const hook = resolveUpdate(
				template,
				newVersion("nullvariant/onsa", "pre-commit", "1.0.0", "minor"),
			);
			expect(workflow.groupName).toBe("onsa");
			expect(hook.groupName).toBe("onsa");
		});

		it("never merges an update that changes a workflow, whatever else a rule says", () => {
			for (const updateType of ["patch", "minor", "major"] as const) {
				for (const currentVersion of ["0.3.0", "1.3.0"]) {
					for (const isVulnerabilityFix of [true, false]) {
						for (const packageName of [
							"actions/checkout",
							"nullvariant/onsa",
							"step-security/harden-runner",
						]) {
							const resolved = resolveUpdate(template, {
								packageName,
								manager: "github-actions",
								updateType,
								currentVersion,
								isVulnerabilityFix,
							});
							expect(
								resolved.automerge,
								`${packageName} ${currentVersion} ${updateType}`,
							).toBe(false);
						}
					}
				}
			}
		});
	});
});

describe("onsa's own renovate.json", () => {
	const own = readRenovate(ownRenovatePath);
	const template = readRenovate(renovateTemplatePath);

	it("carries the template's security-only settings", () => {
		for (const key of [
			"extends",
			"timezone",
			"dependencyDashboard",
			"platformAutomerge",
			"ignoreTests",
			"toolSettings",
			"minimumReleaseAge",
			"minimumReleaseAgeBehaviour",
		] as const) {
			expect(own[key], key).toEqual(template[key]);
		}
	});

	it("merges nothing without the owner and takes no exception for onsa: its own dependencies are the owner's call", () => {
		expect(own.packageRules).toBeUndefined();
		expect(own.automerge).toBeUndefined();
		expect(own["pre-commit"]).toBeUndefined();
	});
});
