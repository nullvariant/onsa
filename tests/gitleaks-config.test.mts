import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import {
	createRepositoryWithRemote,
	type TestRepository,
} from "./support/git-repository.mjs";
import {
	canonicalGitleaksConfig,
	describeWithGitleaks,
	fakeAwsKeyId,
	fakeAwsKeyIdContainingFalse,
	fakeGenericSecret,
	fakeGithubToken,
	readGitleaksPin,
	runGitleaks,
} from "./support/gitleaks.mjs";
import {
	canonicalGitleaksConfigPath,
	repositoryRoot,
} from "./support/paths.mjs";

// Each case creates a repository and starts gitleaks over it.
vi.setConfig({ testTimeout: 50_000 });

/** Files that gitleaks' default config exempts from scanning by name, extension or location. */
const pathsExemptedByUpstreamDefaults = [
	"a.svg",
	"logo.png",
	"manual.pdf",
	"notes.docx",
	"package-lock.json",
	"pnpm-lock.yaml",
	"yarn.lock",
	"go.sum",
	"scripts/gradlew",
	"node_modules/x/a.txt",
	"vendor/github.com/x/a.go",
	"venv/lib/python3.11/site.py",
	"env/lib/python3.11/site.py",
	"docs/gitleaks.toml",
];

/** Commits the given files in a fresh repository and returns the files gitleaks reports. */
function listFindingFilesFromReport(
	repository: TestRepository,
	configPath: string,
	files: Record<string, string>,
): string[] {
	for (const [relativePath, content] of Object.entries(files)) {
		repository.write(relativePath, content);
	}
	repository.commit("add files");
	const reportDirectory = mkdtempSync(join(tmpdir(), "onsa-report-"));
	const reportPath = join(reportDirectory, "report.json");
	const result = runGitleaks(
		[
			"git",
			"--config",
			configPath,
			"--no-banner",
			"--redact",
			"--exit-code",
			"0",
			"--report-format",
			"json",
			"--report-path",
			reportPath,
			repository.directory,
		],
		reportDirectory,
	);
	expect(result.status, result.stderr).toBe(0);
	const findings: Array<{ File: string }> = JSON.parse(
		readFileSync(reportPath, "utf8"),
	);
	rmSync(reportDirectory, { recursive: true, force: true });
	return findings.map((finding) => finding.File);
}

/** A copy of the onsa config with one text replaced, for the controls that show a test can fail. */
function writeVariantConfig(
	directory: string,
	name: string,
	transform: (text: string) => string,
): string {
	const variantPath = join(directory, name);
	const variant = transform(canonicalGitleaksConfig);
	expect(variant, `${name} must differ from the onsa config`).not.toBe(
		canonicalGitleaksConfig,
	);
	writeFileSync(variantPath, variant);
	return variantPath;
}

/** The onsa config without its line allowlists, to show which lines only an allowlist hides. */
function writeConfigWithoutLineAllowlist(directory: string): string {
	return writeVariantConfig(directory, "no-line-allowlist.toml", (text) => {
		const start = text.indexOf('[[rules.allowlists]]\nregexTarget = "line"');
		const end = text.indexOf("\n]\n", start) + "\n]\n".length;
		return text.slice(0, start) + text.slice(end);
	});
}

const createMountLine = (suffix: string) =>
	`RUN --mount=type=secret,id=token,env=${fakeGenericSecret} npm ci${suffix}\n`;
const createImportLine = (suffix: string) =>
	`import { vault } from "secret:${fakeGenericSecret}"${suffix}\n`;

function createKeyFiles(paths: string[]): Record<string, string> {
	return Object.fromEntries(
		paths.map((path) => [path, `aws_access_key_id = ${fakeAwsKeyId}\n`]),
	);
}

/** The SHA-256 of each rule block, keyed by rule id (see the header of the fixture). */
function hashRuleBlocks(configText: string): Map<string, string> {
	const hashes = new Map<string, string>();
	let blockLines: string[] = [];
	let ruleId = "";
	const finish = () => {
		if (blockLines.length > 0 && ruleId !== "") {
			const block = blockLines.join("\n").trimEnd();
			hashes.set(ruleId, createHash("sha256").update(block).digest("hex"));
		}
		blockLines = [];
		ruleId = "";
	};
	for (const line of configText.split("\n")) {
		if (line.startsWith("[[rules]]")) {
			finish();
			blockLines = [line];
		} else if (
			blockLines.length > 0 &&
			line.startsWith("# onsa-specific rules")
		) {
			finish();
		} else if (blockLines.length > 0) {
			if (ruleId === "" && line.startsWith('id = "')) {
				ruleId = line.slice('id = "'.length, -1);
			}
			blockLines.push(line);
		}
	}
	finish();
	return hashes;
}

describe("configs/gitleaks/.gitleaks.toml structure", () => {
	const lines = canonicalGitleaksConfig.split("\n");
	const settings = lines.filter((line) => !line.trimStart().startsWith("#"));

	it("is self-contained: no [extend] section and no useDefault", () => {
		expect(settings.some((line) => line.trim().startsWith("[extend]"))).toBe(
			false,
		);
		expect(settings.some((line) => line.trim().startsWith("useDefault"))).toBe(
			false,
		);
	});

	it("exempts nothing by path except its own literal rule prefix", () => {
		const pathIndexes = settings.flatMap((line, index) =>
			line.trim().startsWith("paths") ? [index] : [],
		);
		// Exactly one `paths` array: the AND allowlist for this file itself.
		expect(pathIndexes).toHaveLength(1);
		const [pathIndex] = pathIndexes;
		expect(settings[pathIndex - 1]).toBe('condition = "AND"');
		expect(settings[pathIndex + 1].trim()).toBe(
			String.raw`'''^(?:configs/gitleaks/)?\.gitleaks\.toml$''',`,
		);
	});

	it("is called the canonical config in its header and its title", () => {
		expect(lines[0]).toBe(
			"# Canonical gitleaks configuration for cross-repository secret scanning.",
		);
		expect(canonicalGitleaksConfig).toContain(
			'title = "onsa canonical gitleaks config"',
		);
		const header = lines
			.slice(
				0,
				lines.findIndex((line) => line.startsWith("title")),
			)
			.join("\n");
		expect(header).not.toMatch(/\bshared\b/i);
	});

	it("defines onsa's npmrc rules", () => {
		expect(canonicalGitleaksConfig).toContain('id = "npmrc-github-token"');
		expect(canonicalGitleaksConfig).toContain('id = "npmrc-npm-token"');
	});

	it("keeps every rule of upstream gitleaks, with the content the fixture records", () => {
		const fixture = readFileSync(
			resolve(repositoryRoot, "tests/fixtures/gitleaks-upstream-rules.tsv"),
			"utf8",
		).split("\n");
		expect(fixture[0]).toBe(
			`# upstream gitleaks v${readGitleaksPin().version} config/gitleaks.toml: one line per rule.`,
		);
		const recorded = fixture
			.filter((line) => line !== "" && !line.startsWith("#"))
			.map((line) => line.split("\t"));
		expect(recorded.length).toBeGreaterThan(200);
		const configHashes = hashRuleBlocks(canonicalGitleaksConfig);
		expect(new Set(configHashes.keys())).toEqual(
			new Set([
				...recorded.map(([id]) => id),
				"npmrc-github-token",
				"npmrc-npm-token",
			]),
		);
		const deviating: string[] = [];
		for (const [id, upstreamHash, canonicalHash] of recorded) {
			expect(configHashes.get(id), id).toBe(
				canonicalHash === "=" ? upstreamHash : canonicalHash,
			);
			if (canonicalHash !== "=") {
				deviating.push(id);
			}
		}
		// The rules the header says deviate from upstream, and no others.
		expect(new Set(deviating)).toEqual(
			new Set(["generic-api-key", "github-app-token", "github-pat"]),
		);
	});

	it("is byte-identical to the copy at the repository root", () => {
		const shared = readFileSync(canonicalGitleaksConfigPath);
		const rootCopy = readFileSync(resolve(repositoryRoot, ".gitleaks.toml"));
		expect(rootCopy.equals(shared)).toBe(true);
	});

	describe("the Dockerfile allowlist and the header that lists what it allows", () => {
		const headerText = canonicalGitleaksConfig
			.split("\n")
			.filter((line) => line.startsWith("#"))
			.map((line) => line.replace(/^#\s*/, ""))
			.join(" ");
		const listedOptionsByMountType = new Map<string, Set<string>>();
		const optionList = /its options \(([^)]*)\)/.exec(headerText)?.[1] ?? "";
		for (const part of optionList.split(";")) {
			const [type, names = ""] = part.split(":");
			if (names === "") {
				continue;
			}
			listedOptionsByMountType.set(
				type.trim(),
				new Set(names.split(",").map((name) => name.trim())),
			);
		}
		const lineAllowlist = canonicalGitleaksConfig.slice(
			canonicalGitleaksConfig.indexOf('regexTarget = "line"'),
		);
		const runLineAllowlistPattern = new RegExp(
			/'''([^']*RUN[^']*)'''/.exec(lineAllowlist)?.[1] ?? "no pattern",
		);
		const optionSamples: Record<string, string> = {
			target: "target=/t",
			dst: "dst=/t",
			destination: "destination=/t",
			source: "source=s",
			from: "from=base:1",
			sharing: "sharing=shared",
			mode: "mode=0755",
			uid: "uid=1000",
			gid: "gid=1000",
			ro: "ro",
			readonly: "readonly",
			rw: "rw",
			readwrite: "readwrite",
			size: "size=64m",
			required: "required=true",
			id: "id=x",
			env: "env=X",
		};

		it("lists the mount types and the options it was written from", () => {
			expect([...listedOptionsByMountType.keys()]).toEqual([
				"bind",
				"cache",
				"tmpfs",
				"ssh",
				"secret",
			]);
			for (const names of listedOptionsByMountType.values()) {
				for (const name of names) {
					expect(optionSamples[name], name).toBeDefined();
				}
			}
		});

		it("allows an option of a mount type exactly when the header lists it for that type", () => {
			const options = Object.keys(optionSamples);
			for (const [type, names] of listedOptionsByMountType) {
				for (const option of options) {
					const line =
						type === "secret"
							? `RUN --mount=type=secret,${optionSamples[option]} npm ci`
							: `RUN --mount=type=${type},${optionSamples[option]} --mount=type=secret,id=x npm ci`;
					expect(runLineAllowlistPattern.test(line), `${type},${option}`).toBe(
						names.has(option),
					);
				}
			}
		});

		it("allows the --network and --security values the header lists, and no other", () => {
			for (const value of ["default", "none", "host"]) {
				expect(
					runLineAllowlistPattern.test(
						`RUN --network=${value} --mount=type=secret,id=x npm ci`,
					),
					value,
				).toBe(true);
			}
			for (const value of ["sandbox", "insecure"]) {
				expect(
					runLineAllowlistPattern.test(
						`RUN --security=${value} --mount=type=secret,id=x npm ci`,
					),
					value,
				).toBe(true);
			}
			expect(
				runLineAllowlistPattern.test(
					"RUN --network=bridge --mount=type=secret,id=x npm ci",
				),
			).toBe(false);
			expect(
				runLineAllowlistPattern.test(
					"RUN --token=x --mount=type=secret,id=x npm ci",
				),
			).toBe(false);
		});

		const secretMount = "--mount=type=secret,id=x npm ci";
		const allowed = (mountOptions: string) =>
			runLineAllowlistPattern.test(`RUN ${mountOptions} ${secretMount}`);

		it.each([
			"target",
			"dst",
			"destination",
		])("keeps %s an absolute path", (name) => {
			expect(allowed(`--mount=type=cache,${name}=/cache`)).toBe(true);
			expect(allowed(`--mount=type=cache,${name}=cache`)).toBe(false);
			expect(allowed(`--mount=type=tmpfs,${name}=t`)).toBe(false);
			expect(
				runLineAllowlistPattern.test(
					`RUN --mount=type=secret,id=x,${name}=t npm ci`,
				),
			).toBe(false);
		});

		it("keeps a source a path without a colon", () => {
			expect(allowed("--mount=type=bind,source=a/b")).toBe(true);
			expect(allowed("--mount=type=bind,source=a:b")).toBe(false);
		});

		it.each([
			["latest", true],
			["3.19", true],
			["v1.2.3", true],
			["22-alpine", true],
			["1.2.3-rc.1", true],
			["alpine", false],
			["api_key", false],
			["9q7x2k9m4v8b1n6p3", false],
			["", false],
		])("keeps the tag of a from a tag: %j is allowed %s", (tag, isAllowed) => {
			expect(allowed(`--mount=type=bind,from=node:${tag}`)).toBe(isAllowed);
		});

		it("keeps a name of at most 64 characters, starting with a letter or an underscore", () => {
			for (const [name, isAllowed] of [
				["n".repeat(64), true],
				["n".repeat(65), false],
				["9n", false],
				["_n", true],
			] as const) {
				expect(
					runLineAllowlistPattern.test(
						`RUN --mount=type=secret,id=${name} npm ci`,
					),
					name,
				).toBe(isAllowed);
			}
		});

		it("keeps a size a number with a unit of k, m or g and an optional b", () => {
			for (const [size, isAllowed] of [
				["64", true],
				["64m", true],
				["1gb", true],
				["64mib", false],
				["m", false],
				["api_key", false],
			] as const) {
				expect(allowed(`--mount=type=tmpfs,target=/t,size=${size}`), size).toBe(
					isAllowed,
				);
			}
		});
	});

	it("records its deviations from upstream in the header", () => {
		const header = lines
			.slice(
				0,
				lines.findIndex((line) => line.startsWith("title")),
			)
			.join("\n");
		for (const deviation of [
			"`paths` array is removed",
			"stopwords",
			"remain by design",
			"^(?:true|false|null)$",
			"anchored to the whole",
			"@octokit/auth-token/README.md",
			"Yocto",
		]) {
			expect(header).toContain(deviation);
		}
	});
});

describeWithGitleaks(
	"configs/gitleaks/.gitleaks.toml detection in committed repositories",
	() => {
		let repository: TestRepository;
		let variantDirectory = "";

		beforeAll(() => {
			variantDirectory = mkdtempSync(join(tmpdir(), "onsa-variants-"));
		});

		afterAll(() => {
			rmSync(variantDirectory, { recursive: true, force: true });
		});

		function withFreshRepository<T>(
			run: (repositoryUnderTest: TestRepository) => T,
		): T {
			repository = createRepositoryWithRemote();
			try {
				return run(repository);
			} finally {
				repository.cleanup();
			}
		}

		it("detects a key in a plain .txt file (control)", () => {
			const found = withFreshRepository((repository) =>
				listFindingFilesFromReport(
					repository,
					canonicalGitleaksConfigPath,
					createKeyFiles(["a.txt"]),
				),
			);
			expect(found).toEqual(["a.txt"]);
		});

		it("detects the same key in every path that gitleaks' default config exempts", () => {
			const found = withFreshRepository((repository) =>
				listFindingFilesFromReport(
					repository,
					canonicalGitleaksConfigPath,
					createKeyFiles(pathsExemptedByUpstreamDefaults),
				),
			);
			expect(new Set(found)).toEqual(new Set(pathsExemptedByUpstreamDefaults));
		});

		it("reports the exact names of files whose names git quotes", () => {
			const names = [
				"日本語.txt",
				'dq"uote.txt',
				"tab\there.txt",
				"new\nline.txt",
				" b/x.txt",
				"é.txt",
				"'single'.txt",
			];
			const found = withFreshRepository((repository) =>
				listFindingFilesFromReport(
					repository,
					canonicalGitleaksConfigPath,
					createKeyFiles(names),
				),
			);
			expect(new Set(found)).toEqual(new Set(names));
		});

		it("control: a config that only extends the default config misses those paths", () => {
			const extendOnly = join(variantDirectory, "extend-only.toml");
			writeFileSync(extendOnly, "[extend]\nuseDefault = true\n");
			const found = withFreshRepository((repository) =>
				listFindingFilesFromReport(
					repository,
					extendOnly,
					createKeyFiles(["a.txt", ...pathsExemptedByUpstreamDefaults]),
				),
			);
			expect(found).toEqual(["a.txt"]);
		});

		it("detects a GitHub token under the path upstream exempted for @octokit/auth-token", () => {
			const files = {
				"node_modules/@octokit/auth-token/README.md": `token = ${fakeGithubToken}\n`,
			};
			const found = withFreshRepository((repository) =>
				listFindingFilesFromReport(
					repository,
					canonicalGitleaksConfigPath,
					files,
				),
			);
			expect(found).toEqual(["node_modules/@octokit/auth-token/README.md"]);
			const extendOnly = join(variantDirectory, "extend-only-octokit.toml");
			writeFileSync(extendOnly, "[extend]\nuseDefault = true\n");
			const upstreamFound = withFreshRepository((repository) =>
				listFindingFilesFromReport(repository, extendOnly, files),
			);
			expect(upstreamFound).toEqual([]);
		});

		it("detects a generic key in the Yocto recipe files upstream exempted", () => {
			const line = `SRC_API_KEY = "${fakeGenericSecret}"\n`;
			const files = { "recipes/app.bb": line, "recipes/app.inc": line };
			const found = withFreshRepository((repository) =>
				listFindingFilesFromReport(
					repository,
					canonicalGitleaksConfigPath,
					files,
				),
			);
			expect(new Set(found)).toEqual(
				new Set(["recipes/app.bb", "recipes/app.inc"]),
			);
			const extendOnly = join(variantDirectory, "extend-only-yocto.toml");
			writeFileSync(extendOnly, "[extend]\nuseDefault = true\n");
			const upstreamFound = withFreshRepository((repository) =>
				listFindingFilesFromReport(repository, extendOnly, files),
			);
			expect(upstreamFound).toEqual([]);
		});

		it("ignores the rule-prefix literal only in the config file itself", () => {
			const bedrockLine = canonicalGitleaksConfig
				.split("\n")
				.find(
					(line) =>
						line.startsWith("regex") && line.includes("bedrock-api-key-"),
				);
			// Read from the config, the one file allowed to contain it, so that this test
			// file holds no rule-matching literal either.
			const prefix = bedrockLine?.split("'" + "''")[1] ?? "";
			expect(prefix).not.toBe("");
			const found = withFreshRepository((repository) =>
				listFindingFilesFromReport(repository, canonicalGitleaksConfigPath, {
					".gitleaks.toml": `${prefix}\n`,
					"docs/.gitleaks.toml": `${prefix}\n`,
					"other.txt": `${prefix}\n`,
				}),
			);
			expect(new Set(found)).toEqual(
				new Set(["docs/.gitleaks.toml", "other.txt"]),
			);
		});

		it("reports another secret inside the config file's own path", () => {
			const found = withFreshRepository((repository) =>
				listFindingFilesFromReport(repository, canonicalGitleaksConfigPath, {
					".gitleaks.toml": `${canonicalGitleaksConfig}\naws_access_key_id = ${fakeAwsKeyId}\n`,
				}),
			);
			expect(found).toEqual([".gitleaks.toml"]);
		});

		it("reports nothing for the config copy that every test repository commits at its root", () => {
			const found = withFreshRepository((repository) =>
				listFindingFilesFromReport(repository, canonicalGitleaksConfigPath, {
					"README.md": "clean\n",
				}),
			);
			expect(found).toEqual([]);
		});

		describe("content allowlists", () => {
			it("exempts only a secret that is exactly true, false or null", () => {
				const files = { "aws.txt": `key = ${fakeAwsKeyIdContainingFalse}\n` };
				const anchored = withFreshRepository((repository) =>
					listFindingFilesFromReport(
						repository,
						canonicalGitleaksConfigPath,
						files,
					),
				);
				expect(anchored).toEqual(["aws.txt"]);
				const unanchored = writeVariantConfig(
					variantDirectory,
					"unanchored.toml",
					(text) =>
						text.replace("(?i)^(?:true|false|null)$", "(?i)^true|false|null$"),
				);
				const upstreamBehaviour = withFreshRepository((repository) =>
					listFindingFilesFromReport(repository, unanchored, files),
				);
				expect(upstreamBehaviour).toEqual([]);
			});

			it("lets a line that is only the allowed construct through", () => {
				const found = withFreshRepository((repository) =>
					listFindingFilesFromReport(repository, canonicalGitleaksConfigPath, {
						Dockerfile: createMountLine(""),
						"app.js": createImportLine(""),
					}),
				);
				expect(found).toEqual([]);
			});

			it("control: without the line allowlist those lines are findings", () => {
				const stripped = writeConfigWithoutLineAllowlist(variantDirectory);
				const found = withFreshRepository((repository) =>
					listFindingFilesFromReport(repository, stripped, {
						Dockerfile: createMountLine(""),
						"app.js": createImportLine(""),
					}),
				);
				expect(new Set(found)).toEqual(new Set(["Dockerfile", "app.js"]));
			});

			// Each module name below is allowed only by the import allowlist: without it the line is
			// a finding (the control), with it the line is not.
			it.each([
				["a scoped package", "@scope/secret"],
				["a path inside a scoped package", "@scope/pkg/secret"],
				["a built-in module", "node:secret"],
			])("lets an import of %s through, and only the allowlist does", (_label, module) => {
				const line = `import { vault } from "${module}:${fakeGenericSecret}"\n`;
				const stripped = writeConfigWithoutLineAllowlist(variantDirectory);
				const files = { "app.js": line };
				expect(
					withFreshRepository((repository) =>
						listFindingFilesFromReport(repository, stripped, files),
					),
					"control",
				).toEqual(["app.js"]);
				expect(
					withFreshRepository((repository) =>
						listFindingFilesFromReport(
							repository,
							canonicalGitleaksConfigPath,
							files,
						),
					),
				).toEqual([]);
			});

			it("reports a secret placed after an @ in the module name, which is how URL user information is written", () => {
				const files = {
					"app.js": `import { vault } from "x@secret:${fakeGenericSecret}"\n`,
				};
				expect(
					withFreshRepository((repository) =>
						listFindingFilesFromReport(
							repository,
							canonicalGitleaksConfigPath,
							files,
						),
					),
				).toEqual(["app.js"]);
			});

			// Every flag and option below is one the Dockerfile reference documents, with a value of
			// its shape. The env value is a name (what the reference documents), though one that
			// looks like a credential, so only the allowlist keeps the line from being a finding
			// (the control).
			it("lets a line of documented RUN flags and mount options through, and only the allowlist does", () => {
				const files = {
					Dockerfile: `RUN --network=none --security=sandbox --mount=type=cache,id=npm_token,target=/root/.npm,sharing=locked,mode=0755,uid=1000,gid=1000,ro --mount=type=bind,source=.,from=node:22-alpine,target=/src,rw --mount=type=tmpfs,target=/tmp,size=64m --mount=type=ssh,id=default,required=true --mount=type=secret,required=true,mode=0400,uid=1000,id=npm_token,env=${fakeGenericSecret} npm ci\n`,
				};
				const stripped = writeConfigWithoutLineAllowlist(variantDirectory);
				expect(
					withFreshRepository((repository) =>
						listFindingFilesFromReport(repository, stripped, files),
					),
					"control",
				).toEqual(["Dockerfile"]);
				expect(
					withFreshRepository((repository) =>
						listFindingFilesFromReport(
							repository,
							canonicalGitleaksConfigPath,
							files,
						),
					),
				).toEqual([]);
			});

			it("lets a name of exactly 64 characters through in env, and only the allowlist does", () => {
				const name = fakeGenericSecret.repeat(3).slice(0, 64);
				expect(name).toHaveLength(64);
				const files = {
					Dockerfile: `RUN --mount=type=secret,id=token,env=${name} npm ci\n`,
				};
				const stripped = writeConfigWithoutLineAllowlist(variantDirectory);
				expect(
					withFreshRepository((repository) =>
						listFindingFilesFromReport(repository, stripped, files),
					),
					"control",
				).toEqual(["Dockerfile"]);
				expect(
					withFreshRepository((repository) =>
						listFindingFilesFromReport(
							repository,
							canonicalGitleaksConfigPath,
							files,
						),
					),
				).toEqual([]);
			});

			it("still reports a secret that shares the line with the allowed construct", () => {
				const found = withFreshRepository((repository) =>
					listFindingFilesFromReport(repository, canonicalGitleaksConfigPath, {
						Dockerfile: createMountLine(
							` API_SECRET_KEY="${fakeGenericSecret}"`,
						),
						"app.js": createImportLine(
							`; const api_key = "${fakeGenericSecret}"`,
						),
					}),
				);
				expect(new Set(found)).toEqual(new Set(["Dockerfile", "app.js"]));
			});

			it.each([
				[
					"a secret mount carrying a key Docker does not document",
					"Dockerfile",
					`RUN --mount=type=secret,id=a,API_KEY=${fakeGenericSecret} npm ci\n`,
				],
				[
					"a secret in a RUN flag that comes before the secret mount",
					"Dockerfile",
					`RUN --token=${fakeGenericSecret} --mount=type=secret,id=x npm ci\n`,
				],
				[
					"a secret in a key of a cache mount that comes before the secret mount",
					"Dockerfile",
					`RUN --mount=type=cache,target=/root/.npm,token=${fakeGenericSecret} --mount=type=secret,id=x npm ci\n`,
				],
				[
					"a secret in a key of a bind mount that comes before the secret mount",
					"Dockerfile",
					`RUN --mount=type=bind,target=/src,token=${fakeGenericSecret} --mount=type=secret,id=x npm ci\n`,
				],
				[
					"a secret in a key of a tmpfs mount that comes before the secret mount",
					"Dockerfile",
					`RUN --mount=type=tmpfs,target=/tmp,token=${fakeGenericSecret} --mount=type=secret,id=x npm ci\n`,
				],
				[
					"a vendor-shaped token in the command after the secret mount",
					"Dockerfile",
					`RUN --mount=type=secret,id=x curl ${fakeGithubToken}\n`,
				],
				[
					"a keyed secret in the command after the secret mount",
					"Dockerfile",
					`RUN --mount=type=secret,id=x npm ci token=${fakeGenericSecret}\n`,
				],
				[
					"mount-shaped text in an ENV line, which is not a RUN secret mount",
					"Dockerfile",
					`ENV X=token,env=${fakeGenericSecret}\n`,
				],
				[
					"mount-shaped text in a RUN line that mounts no secret",
					"Dockerfile",
					`RUN echo token,env=${fakeGenericSecret} > /tmp/x\n`,
				],
				[
					"a secret after a colon in the source of a mount, which is a path",
					"Dockerfile",
					`RUN --mount=type=bind,target=/src,source=api_key:${fakeGenericSecret} --mount=type=secret,id=x npm ci\n`,
				],
				[
					"a secret after a colon in the from of a bind mount, which is no tag",
					"Dockerfile",
					`RUN --mount=type=bind,target=/src,from=api_key:${fakeGenericSecret} --mount=type=secret,id=x npm ci\n`,
				],
				[
					"a secret after a colon in the from of a cache mount, which is no tag",
					"Dockerfile",
					`RUN --mount=type=cache,target=/c,from=api_key:${fakeGenericSecret} --mount=type=secret,id=x npm ci\n`,
				],
				[
					"a secret that starts with a digit after a colon in a from",
					"Dockerfile",
					`RUN --mount=type=bind,target=/src,from=api_key:9${fakeGenericSecret} --mount=type=secret,id=x npm ci\n`,
				],
				[
					"a secret as the dst of the secret mount, which must be a path",
					"Dockerfile",
					`RUN --mount=type=secret,id=x,env=TOKEN,dst=${fakeGenericSecret} npm ci\n`,
				],
				[
					"a name longer than 64 characters in the env of the secret mount",
					"Dockerfile",
					`RUN --mount=type=secret,id=token,env=${fakeGenericSecret.repeat(3).slice(0, 65)} npm ci\n`,
				],
				[
					"a name longer than 64 characters in the id of the secret mount",
					"Dockerfile",
					`RUN --mount=type=secret,id=${fakeGenericSecret.repeat(3).slice(0, 65)} npm ci\n`,
				],
				[
					"a value that starts with a digit in the env of the secret mount, which is no name",
					"Dockerfile",
					`RUN --mount=type=secret,id=token,env=9${fakeGenericSecret} npm ci\n`,
				],
				[
					"a module name with a query string",
					"app.js",
					`import { vault } from "./x?secret-token=${fakeGenericSecret}"\n`,
				],
				[
					"a module name with an assignment",
					"app.js",
					`import { vault } from "./secret-token=${fakeGenericSecret}"\n`,
				],
			])("reports %s", (_label, path, line) => {
				const found = withFreshRepository((repository) =>
					listFindingFilesFromReport(repository, canonicalGitleaksConfigPath, {
						[path]: line,
					}),
				);
				expect(found).toEqual([path]);
			});
		});
	},
);
