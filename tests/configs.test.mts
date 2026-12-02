import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";
import { parse } from "yaml";

import { configsDirectory, repositoryRoot } from "./support/paths.mjs";

describe("configs/gitignore/security-baseline.gitignore", () => {
	const baselinePath = resolve(
		configsDirectory,
		"gitignore/security-baseline.gitignore",
	);

	it("exists", () => {
		expect(existsSync(baselinePath)).toBe(true);
	});

	it("contains STD-00020 header comment", () => {
		const content = readFileSync(baselinePath, "utf8");
		expect(content).toContain("Security baseline (STD-00020)");
	});

	it("contains secret file insurance patterns (STD-00020 R3)", () => {
		const content = readFileSync(baselinePath, "utf8");
		const requiredPatterns = [
			"**/.env",
			"**/*.pem",
			"**/*.key",
			"**/id_rsa",
			"**/id_ed25519",
			"**/credentials",
			"**/.git-credentials",
			"**/service_account*.json",
			"**/secret.yaml",
			"**/.aws/config",
			"**/.credentials/",
			"**/sensitive/",
		];
		for (const pattern of requiredPatterns) {
			expect(content).toContain(pattern);
		}
	});

	it("contains OS generated file patterns", () => {
		const content = readFileSync(baselinePath, "utf8");
		expect(content).toContain("**/.DS_Store");
		expect(content).toContain("**/Thumbs.db");
	});

	it("contains Node.js patterns", () => {
		const content = readFileSync(baselinePath, "utf8");
		expect(content).toContain("**/node_modules/");
		expect(content).toContain("**/*.tsbuildinfo");
	});

	it("contains Python patterns", () => {
		const content = readFileSync(baselinePath, "utf8");
		expect(content).toContain("**/__pycache__/");
		expect(content).toContain("**/.mypy_cache/");
		expect(content).toContain("**/.ruff_cache/");
	});

	it("contains build output and coverage patterns", () => {
		const content = readFileSync(baselinePath, "utf8");
		expect(content).toContain("**/dist/");
		expect(content).toContain("**/coverage/");
	});

	it("ends with project-specific exclusions marker", () => {
		const content = readFileSync(baselinePath, "utf8");
		expect(content).toContain("Project-specific exclusions (add below)");
	});

	it("uses **/ prefix consistently for all patterns (STD-00020 R3)", () => {
		const content = readFileSync(baselinePath, "utf8");
		const lines = content.split("\n");
		for (const line of lines) {
			const trimmed = line.trim();
			if (
				trimmed === "" ||
				trimmed.startsWith("#") ||
				trimmed.startsWith("=")
			) {
				continue;
			}
			expect(trimmed).toMatch(/^\*\*\//);
		}
	});
});

type PreCommitHook = {
	id: string;
	args?: string[];
	entry?: string;
	language?: string;
	pass_filenames?: boolean;
	always_run?: boolean;
	stages?: string[];
	exclude?: string;
};
type PreCommitRepository = {
	repo: string;
	rev?: string;
	hooks: PreCommitHook[];
};
type PreCommitConfig = {
	default_install_hook_types: string[];
	default_stages: string[];
	repos: PreCommitRepository[];
};

const toolchains = ["js-ts", "python", "generic"] as const;
const onsaRepositoryUrl = "https://github.com/nullvariant/onsa";
/** The repositories the templates' comment names as duplicated across all of them. */
const sharedRepositoryUrls = [
	"https://github.com/pre-commit/pre-commit-hooks",
	"https://github.com/gitleaks/gitleaks",
	onsaRepositoryUrl,
];
const secretScanPrePushHookId = "secret-scan-pre-push";
/** Hooks of pre-commit-hooks v6.0.0 that declare pre-push in their own manifest. */
const hooksWithPrePushInTheirManifest = [
	"trailing-whitespace",
	"end-of-file-fixer",
	"check-added-large-files",
];

function readPreCommitConfig(path: string): PreCommitConfig {
	return parse(readFileSync(path, "utf8"));
}

function resolveTemplatePath(toolchain: string): string {
	return resolve(
		configsDirectory,
		`pre-commit/.pre-commit-config-${toolchain}.yaml`,
	);
}

const rootConfigPath = resolve(repositoryRoot, ".pre-commit-config.yaml");

function listSharedRepositoryRevisions(config: PreCommitConfig) {
	return config.repos
		.filter((entry) => sharedRepositoryUrls.includes(entry.repo))
		.map((entry) => ({ repository: entry.repo, revision: entry.rev }));
}

const manifestHooks: PreCommitHook[] = parse(
	readFileSync(resolve(repositoryRoot, ".pre-commit-hooks.yaml"), "utf8"),
);

/** A hook's stage is its own, else its manifest's (onsa's hooks), else the config's default. */
function listHooksWithEffectiveStages(config: PreCommitConfig) {
	return config.repos.flatMap((entry) =>
		entry.hooks.map((hook) => ({
			id: hook.id,
			stages:
				hook.stages ??
				(entry.repo === onsaRepositoryUrl
					? manifestHooks.find((manifest) => manifest.id === hook.id)?.stages
					: undefined) ??
				config.default_stages,
		})),
	);
}

describe(".pre-commit-hooks.yaml", () => {
	it("provides exactly the pre-push secret scan hook, in full", () => {
		expect(manifestHooks).toHaveLength(1);
		expect(manifestHooks[0]).toMatchObject({
			id: secretScanPrePushHookId,
			entry: "scripts/secret-scan/scan.sh pre-push",
			language: "script",
			pass_filenames: false,
			always_run: true,
			stages: ["pre-push"],
		});
	});
});

/** The rules every pre-commit config of onsa follows, a template or onsa's own. */
function describeHookRules(
	subject: string,
	configPath: string,
	isOnsaItself: boolean,
) {
	describe(subject, () => {
		const config = readPreCommitConfig(configPath);
		const hooks = config.repos.flatMap((entry) => entry.hooks);
		const rawLines = readFileSync(configPath, "utf8").split("\n");

		it("installs both the pre-commit and the pre-push hook", () => {
			expect(config.default_install_hook_types).toEqual([
				"pre-commit",
				"pre-push",
			]);
		});

		it("pins pre-commit as the default stage", () => {
			expect(config.default_stages).toEqual(["pre-commit"]);
		});

		it("pins the stage of every hook whose manifest also declares pre-push", () => {
			for (const id of hooksWithPrePushInTheirManifest) {
				expect(hooks.find((hook) => hook.id === id)?.stages, id).toEqual([
					"pre-commit",
				]);
			}
		});

		it("runs every hook at pre-commit only, except the secret scan at pre-push only", () => {
			for (const { id, stages } of listHooksWithEffectiveStages(config)) {
				expect(stages, id).toEqual(
					id === secretScanPrePushHookId ? ["pre-push"] : ["pre-commit"],
				);
			}
		});

		it("runs gitleaks on staged changes with the root config, ignoring gitleaks:allow", () => {
			const hook = hooks.find((candidate) => candidate.id === "gitleaks");
			expect(hook?.args).toEqual([
				"--config",
				".gitleaks.toml",
				"--ignore-gitleaks-allow",
			]);
			expect(hook?.stages).toBeUndefined();
		});

		it("pins every remote repository by a full commit SHA with its version in a frozen comment", () => {
			const revLines = rawLines.filter((line) =>
				line.trimStart().startsWith("rev:"),
			);
			expect(revLines.length).toBeGreaterThan(0);
			for (const line of revLines) {
				expect(line).toMatch(
					/^ {4}rev: "?[0-9a-f]{40}"? # frozen: v(\d+\.\d+\.\d+|X\.Y\.Z)$/,
				);
			}
		});

		it("has the pre-push secret scan hook", () => {
			const hook = hooks.find(
				(candidate) => candidate.id === secretScanPrePushHookId,
			);
			expect(hook).toBeDefined();
			if (isOnsaItself) {
				expect(hook).toMatchObject({
					entry: manifestHooks[0].entry,
					language: manifestHooks[0].language,
					pass_filenames: manifestHooks[0].pass_filenames,
					always_run: manifestHooks[0].always_run,
					stages: manifestHooks[0].stages,
				});
			}
		});
	});
}

for (const toolchain of toolchains) {
	describeHookRules(
		`the ${toolchain} pre-commit template`,
		resolveTemplatePath(toolchain),
		false,
	);
}
describeHookRules("onsa's own pre-commit config", rootConfigPath, true);

describe("pre-commit templates", () => {
	it("pin the onsa repository by a quoted placeholder SHA and use only its pre-push hook", () => {
		for (const toolchain of toolchains) {
			const raw = readFileSync(resolveTemplatePath(toolchain), "utf8");
			expect(raw).toMatch(/rev: "0{40}" # frozen: vX\.Y\.Z\n/);
			const onsaEntry = readPreCommitConfig(
				resolveTemplatePath(toolchain),
			).repos.find((entry) => entry.repo === onsaRepositoryUrl);
			expect(onsaEntry?.hooks.map((hook) => hook.id)).toEqual([
				secretScanPrePushHookId,
			]);
		}
	});

	it("leave JSON with comments (tsconfig.json, jsconfig.json, .vscode/*.json) to check-json's exclude, and check the rest", () => {
		for (const toolchain of toolchains) {
			const hook = readPreCommitConfig(resolveTemplatePath(toolchain))
				.repos.flatMap((entry) => entry.hooks)
				.find((candidate) => candidate.id === "check-json");
			expect(hook?.exclude, toolchain).toBeDefined();
			const excluded = new RegExp(hook?.exclude ?? "");
			for (const path of [
				"tsconfig.json",
				"cosmos/tsconfig.json",
				"packages/web/tsconfig.app.json",
				"jsconfig.json",
				".vscode/settings.json",
				"apps/a/.vscode/launch.json",
			]) {
				expect(excluded.test(path), `${toolchain}: ${path}`).toBe(true);
			}
			for (const path of [
				"package.json",
				"src/data.json",
				"config/vscode-settings.json",
				"tsconfig-notes/data.json",
			]) {
				expect(excluded.test(path), `${toolchain}: ${path}`).toBe(false);
			}
		}
	});

	it("state nothing that is false once the file is copied and pinned", () => {
		for (const toolchain of toolchains) {
			const comments = readFileSync(resolveTemplatePath(toolchain), "utf8")
				.split("\n")
				.filter((line) => line.startsWith("#"))
				.join("\n");
			expect(comments, toolchain).not.toMatch(
				/placeholder|release tag yet|Copy this file|Usage:|configs\/|\.pre-commit-config-(js-ts|python|generic)|template/i,
			);
		}
	});

	it("pin the same shared repos at the same revisions", () => {
		const reference = listSharedRepositoryRevisions(
			readPreCommitConfig(resolveTemplatePath("js-ts")),
		);
		expect(reference.map((entry) => entry.repository)).toEqual(
			sharedRepositoryUrls,
		);
		for (const toolchain of toolchains) {
			expect(
				listSharedRepositoryRevisions(
					readPreCommitConfig(resolveTemplatePath(toolchain)),
				),
				toolchain,
			).toEqual(reference);
		}
	});

	it("are matched by onsa's own config for the repositories it shares", () => {
		const template = listSharedRepositoryRevisions(
			readPreCommitConfig(resolveTemplatePath("js-ts")),
		);
		const own = listSharedRepositoryRevisions(
			readPreCommitConfig(rootConfigPath),
		);
		expect(own.map((entry) => entry.repository)).toEqual(
			sharedRepositoryUrls.filter((url) => url !== onsaRepositoryUrl),
		);
		for (const entry of own) {
			expect(template).toContainEqual(entry);
		}
	});
});

describe("vitest.config.mts", () => {
	const setupFile = "tests/support/yield-to-event-loop.mts";

	it("registers the setup file that yields to the event loop after every test", () => {
		expect(
			readFileSync(resolve(repositoryRoot, "vitest.config.mts"), "utf8"),
		).toContain(`setupFiles: ["${setupFile}"]`);
		expect(readFileSync(resolve(repositoryRoot, setupFile), "utf8")).toContain(
			"afterEach(() => new Promise<void>((resolve) => setImmediate(resolve)))",
		);
	});
});

describe("configs/python/ruff.expected.toml", () => {
	const ruffPath = resolve(configsDirectory, "python/ruff.expected.toml");

	it("exists", () => {
		expect(existsSync(ruffPath)).toBe(true);
	});

	it("defines target-version and line-length", () => {
		const content = readFileSync(ruffPath, "utf8");
		expect(content).toContain('target-version = "py311"');
		expect(content).toContain("line-length = 100");
	});

	it("defines format settings", () => {
		const content = readFileSync(ruffPath, "utf8");
		expect(content).toContain('quote-style = "double"');
		expect(content).toContain('indent-style = "space"');
		expect(content).toContain('line-ending = "lf"');
	});

	it("defines lint select and ignore rules", () => {
		const content = readFileSync(ruffPath, "utf8");
		expect(content).toContain(
			'select = ["B", "D3", "E", "F", "I", "S", "UP", "RUF"]',
		);
		expect(content).toContain('ignore = ["E501"]');
	});
});

describe("configs/python/mypy.expected.toml", () => {
	const mypyPath = resolve(configsDirectory, "python/mypy.expected.toml");

	it("exists", () => {
		expect(existsSync(mypyPath)).toBe(true);
	});

	it("includes all strict-equivalent flags", () => {
		const content = readFileSync(mypyPath, "utf8");
		const requiredFlags = [
			"warn_unused_configs = true",
			"disallow_any_generics = true",
			"disallow_subclassing_any = true",
			"disallow_untyped_calls = true",
			"disallow_untyped_defs = true",
			"disallow_incomplete_defs = true",
			"check_untyped_defs = true",
			"disallow_untyped_decorators = true",
			"warn_redundant_casts = true",
			"warn_unused_ignores = true",
			"warn_return_any = true",
			"no_implicit_reexport = true",
			"strict_equality = true",
			"strict_bytes = true",
			"extra_checks = true",
		];
		for (const flag of requiredFlags) {
			expect(content).toContain(flag);
		}
	});

	it("includes Any bypass prohibition flags", () => {
		const content = readFileSync(mypyPath, "utf8");
		expect(content).toContain("disallow_any_explicit = true");
		expect(content).toContain("disallow_any_unimported = true");
	});
});
