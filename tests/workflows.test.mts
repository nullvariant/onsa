import {
	cpSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { parse } from "yaml";

import { writeFiles } from "./support/files.mjs";
import { createFullSha } from "./support/git-repository.mjs";
import { readGitleaksPin } from "./support/gitleaks.mjs";
import {
	configsDirectory,
	repositoryRoot,
	secretScanScriptsDirectory,
	workflowsDirectory,
} from "./support/paths.mjs";
import { createCleanEnvironment, runCommand } from "./support/process.mjs";

function extractUsesLines(raw: string): string[] {
	return raw
		.split("\n")
		.map((line) => line.trim())
		.filter((line) => line.startsWith("uses:") || line.startsWith("- uses:"));
}

function readWorkflow(name: string) {
	const filePath = resolve(workflowsDirectory, name);
	const raw = readFileSync(filePath, "utf8");
	return parse(raw);
}

describe("ci.yml", () => {
	it("exists and is valid YAML", () => {
		const workflow = readWorkflow("ci.yml");
		expect(typeof workflow).toBe("object");
		expect(workflow.name).toBe("CI");
	});

	it("triggers on workflow_call only", () => {
		const workflow = readWorkflow("ci.yml");
		expect(workflow.on).toHaveProperty("workflow_call");
		expect(Object.keys(workflow.on)).toEqual(["workflow_call"]);
	});

	it("defines expected inputs with correct types", () => {
		const workflow = readWorkflow("ci.yml");
		const inputs = workflow.on.workflow_call.inputs;

		expect(inputs["node-version"].type).toBe("string");
		expect(inputs["node-version"].default).toBe("24");

		expect(inputs["test-command"].type).toBe("string");
		expect(inputs["test-command"].default).toBe("pnpm test");

		expect(inputs["has-python"].type).toBe("boolean");
		expect(inputs["has-python"].default).toBe(false);
	});

	it("grants no permissions at the top and contents: read to every job", () => {
		const workflow = readWorkflow("ci.yml");
		expect(workflow.permissions).toEqual({});
		for (const [name, job] of Object.entries<{ permissions: unknown }>(
			workflow.jobs,
		)) {
			expect(job.permissions, name).toEqual({ contents: "read" });
		}
	});

	it("defines lint, typecheck, test, and gitignore-conformance jobs", () => {
		const workflow = readWorkflow("ci.yml");
		const jobIds = Object.keys(workflow.jobs);
		expect(jobIds).toContain("lint");
		expect(jobIds).toContain("typecheck");
		expect(jobIds).toContain("test");
		expect(jobIds).toContain("gitignore-conformance");
	});

	it("defines python-config-conformance job gated by has-python input", () => {
		const workflow = readWorkflow("ci.yml");
		const job = workflow.jobs["python-config-conformance"];
		expect(job).toBeDefined();
		expect(job.if).toContain("inputs.has-python");
	});

	it("every job has harden-runner as first step (except container jobs)", () => {
		const workflow = readWorkflow("ci.yml");
		for (const [, job] of Object.entries<Record<string, unknown>>(
			workflow.jobs,
		)) {
			const steps = (job as { steps: Array<{ uses?: string }> }).steps;
			const firstStep = steps[0];
			expect(firstStep.uses).toContain("step-security/harden-runner@");
		}
	});

	it("all third-party actions use SHA pinning", () => {
		const workflow = readWorkflow("ci.yml");
		for (const [, job] of Object.entries<Record<string, unknown>>(
			workflow.jobs,
		)) {
			for (const step of (job as { steps: Array<{ uses?: string }> }).steps) {
				if (step.uses) {
					expect(step.uses).toMatch(/@[0-9a-f]{40}/);
				}
			}
		}
	});
});

describe("security.yml", () => {
	it("exists and is valid YAML", () => {
		const workflow = readWorkflow("security.yml");
		expect(typeof workflow).toBe("object");
		expect(workflow.name).toBe("Security");
	});

	it("triggers on workflow_call only", () => {
		const workflow = readWorkflow("security.yml");
		expect(workflow.on).toHaveProperty("workflow_call");
		expect(Object.keys(workflow.on)).toEqual(["workflow_call"]);
	});

	it("defines opt-in boolean inputs for each security tool", () => {
		const workflow = readWorkflow("security.yml");
		const inputs = workflow.on.workflow_call.inputs;

		expect(inputs["enable-dependency-review"].type).toBe("boolean");
		expect(inputs["enable-dependency-review"].default).toBe(true);

		expect(inputs["enable-semgrep"].type).toBe("boolean");
		expect(inputs["enable-semgrep"].default).toBe(true);

		expect(inputs).not.toHaveProperty("enable-gitleaks");
	});

	it("grants no permissions at the top and contents: read to every job", () => {
		const workflow = readWorkflow("security.yml");
		expect(workflow.permissions).toEqual({});
		for (const [name, job] of Object.entries<{ permissions: unknown }>(
			workflow.jobs,
		)) {
			expect(job.permissions, name).toEqual({ contents: "read" });
		}
	});

	it("defines expected security jobs", () => {
		const workflow = readWorkflow("security.yml");
		const jobIds = Object.keys(workflow.jobs);
		expect(jobIds).toContain("dependency-review");
		expect(jobIds).toContain("semgrep");
		expect(jobIds).toEqual(["dependency-review", "semgrep"]);
	});

	it("dependency-review job is gated by enable-dependency-review input", () => {
		const workflow = readWorkflow("security.yml");
		expect(workflow.jobs["dependency-review"].if).toContain(
			"inputs.enable-dependency-review",
		);
	});

	it("semgrep job is gated by enable-semgrep input", () => {
		const workflow = readWorkflow("security.yml");
		expect(workflow.jobs.semgrep.if).toContain("inputs.enable-semgrep");
	});

	it("does not scan for secrets: the single entry point is secret-scan.yml", () => {
		const raw = readFileSync(
			resolve(workflowsDirectory, "security.yml"),
			"utf8",
		);
		expect(raw).not.toContain("gitleaks");
		expect(raw).not.toContain("secret-scan");
	});

	it("all third-party actions use SHA pinning (except container images)", () => {
		const workflow = readWorkflow("security.yml");
		for (const [, job] of Object.entries<Record<string, unknown>>(
			workflow.jobs,
		)) {
			for (const step of (job as { steps?: Array<{ uses?: string }> }).steps ??
				[]) {
				if (step.uses) {
					expect(step.uses).toMatch(/@[0-9a-f]{40}/);
				}
			}
		}
	});
});

type Step = {
	name?: string;
	id?: string;
	if?: string;
	uses?: string;
	run?: string;
	env?: Record<string, string>;
	with?: Record<string, unknown>;
};

function findStep(workflowName: string, jobId: string, stepName: string): Step {
	const steps: Step[] = readWorkflow(workflowName).jobs[jobId].steps;
	const step = steps.find((candidate) => candidate.name === stepName);
	expect(step, `step '${stepName}' of ${workflowName}`).toBeDefined();
	return step as Step;
}

/** The directories a runner has: a work tree for the caller's repository and a temp directory. */
function createRunner() {
	const root = mkdtempSync(join(tmpdir(), "onsa-runner-"));
	const workspace = join(root, "workspace");
	const runnerTemp = join(root, "temp");
	mkdirSync(workspace);
	mkdirSync(runnerTemp);
	return {
		workspace,
		runnerTemp,
		pinnedOnsaDirectory: join(runnerTemp, "pinned-onsa"),
		cleanup: () => rmSync(root, { recursive: true, force: true }),
	};
}

/** Puts onsa's scripts and canonical config where the fetch step leaves them. */
function installPinnedOnsa(
	pinnedOnsaDirectory: string,
	options: { canonicalConfig?: string | Buffer; scanScript?: string } = {},
) {
	const { canonicalConfig, scanScript } = options;
	cpSync(
		secretScanScriptsDirectory,
		join(pinnedOnsaDirectory, "scripts/secret-scan"),
		{ recursive: true },
	);
	// scan-support.sh sources the exit statuses from scripts/ci, where the fetched onsa has them.
	mkdirSync(join(pinnedOnsaDirectory, "scripts/ci"), { recursive: true });
	cpSync(
		join(repositoryRoot, "scripts/ci/exit-statuses.sh"),
		join(pinnedOnsaDirectory, "scripts/ci/exit-statuses.sh"),
	);
	if (scanScript !== undefined) {
		writeFileSync(
			join(pinnedOnsaDirectory, "scripts/secret-scan/scan.sh"),
			scanScript,
		);
	}
	if (canonicalConfig !== undefined) {
		mkdirSync(join(pinnedOnsaDirectory, "configs/gitleaks"), {
			recursive: true,
		});
		writeFileSync(
			join(pinnedOnsaDirectory, "configs/gitleaks/.gitleaks.toml"),
			canonicalConfig,
		);
	}
}

/** Runs the `run` script of a step with bash as the runner would, in the runner's work tree. */
function runStep(
	step: Step,
	runner: ReturnType<typeof createRunner>,
	environment: Record<string, string> = {},
	directory: string = runner.workspace,
) {
	const outputFile = join(runner.runnerTemp, "github-output");
	const environmentFile = join(runner.runnerTemp, "github-env");
	writeFileSync(outputFile, "");
	writeFileSync(environmentFile, "");
	const result = runCommand("bash", ["-eo", "pipefail", "-c", step.run ?? ""], {
		cwd: directory,
		env: createCleanEnvironment({
			RUNNER_TEMP: runner.runnerTemp,
			GITHUB_OUTPUT: outputFile,
			GITHUB_ENV: environmentFile,
			// What the fetch step hands the steps after it through GITHUB_ENV.
			PINNED_ONSA_DIRECTORY: runner.pinnedOnsaDirectory,
			GITHUB_REPOSITORY: "owner/consumer",
			...environment,
		}),
	});
	return {
		status: result.status,
		output: result.stdout + result.stderr,
		githubOutput: readFileSync(outputFile, "utf8"),
		githubEnvironment: readFileSync(environmentFile, "utf8"),
	};
}

/** A runner for one case; the case runs against it and it is removed afterwards. */
function withRunner<T>(use: (runner: ReturnType<typeof createRunner>) => T): T {
	const runner = createRunner();
	try {
		return use(runner);
	} finally {
		runner.cleanup();
	}
}

function runGitOrFail(args: string[], cwd: string): string {
	const result = runCommand("git", args, {
		cwd,
		env: createCleanEnvironment({
			GIT_AUTHOR_NAME: "t",
			GIT_AUTHOR_EMAIL: "t@example.test",
			GIT_COMMITTER_NAME: "t",
			GIT_COMMITTER_EMAIL: "t@example.test",
		}),
	});
	expect(result.status, result.stderr).toBe(0);
	return result.stdout.trim();
}

/** A bare repository whose one commit holds onsa's paths and something else. */
function createRemote(root: string) {
	const remote = join(root, "remote/owner/onsa.git");
	mkdirSync(remote, { recursive: true });
	const git = runGitOrFail;
	const source = join(root, "source");
	mkdirSync(source);
	git(["init", "-q", "-b", "main"], source);
	writeFiles(source, {
		"scripts/secret-scan/scan.sh": "#!/bin/sh\n",
		"scripts/ci/exit-statuses.sh": "# statuses\n",
		"configs/gitleaks/.gitleaks.toml": "# canonical\n",
		"README.md": "not fetched\n",
	});
	git(["add", "-A"], source);
	git(["commit", "-q", "-m", "onsa"], source);
	git(["init", "-q", "--bare"], remote);
	git(["config", "uploadpack.allowAnySHA1InWant", "true"], remote);
	git(["push", "-q", remote, "main"], source);
	return {
		base: `file://${join(root, "remote")}`,
		sha: git(["rev-parse", "HEAD"], source),
	};
}

function createPinnedWorkflow(sha: string): string {
	return `name: x\non: push\njobs:\n  scan:\n    uses: nullvariant/onsa/.github/workflows/secret-scan.yml@${sha} # v1.2.3\n`;
}

const secretScanJobId = "secret-scan";
const resolveStepName = "Resolve the pinned onsa commit";
const fetchStepName = "Fetch onsa scripts and configs at the pinned commit";
const installStepName = "Install gitleaks";
const scanStepName = "Scan the commits of this event";
const conformanceStepName =
	"Check .gitleaks.toml conformance (verbatim copy of onsa's)";
const referencesStepName = "Check onsa references are pinned by SHA";
const callersStepName = "Check the callers of onsa's workflows are in place";

describe("secret-scan.yml", () => {
	const raw = readFileSync(
		resolve(workflowsDirectory, "secret-scan.yml"),
		"utf8",
	);
	const workflow = readWorkflow("secret-scan.yml");
	const job = workflow.jobs[secretScanJobId];
	const steps: Step[] = job.steps;

	it("triggers on workflow_call only, without inputs", () => {
		expect(Object.keys(workflow.on)).toEqual(["workflow_call"]);
		expect(workflow.on.workflow_call).toBeNull();
	});

	it("grants no permissions at the top and only contents: read to the job", () => {
		expect(workflow.permissions).toEqual({});
		expect(job.permissions).toEqual({ contents: "read" });
	});

	it("describes in its header what it scans: pull requests by their base, not by where the head is", () => {
		const header = raw.slice(0, raw.indexOf("\non:\n"));
		expect(header).not.toContain("from a fork");
		expect(header).toContain("of a pull request that are not on its base");
		expect(header).toContain("not refs/pull/*");
	});

	it("starts with harden-runner blocking egress except to the endpoints the job needs", () => {
		expect(steps[0].uses).toMatch(
			/^step-security\/harden-runner@[0-9a-f]{40}$/,
		);
		expect(steps[0].with?.["egress-policy"]).toBe("block");
		const endpoints = String(steps[0].with?.["allowed-endpoints"])
			.trim()
			.split(" ");
		expect(endpoints).toEqual([
			"github.com:443",
			"api.github.com:443",
			"objects.githubusercontent.com:443",
			"release-assets.githubusercontent.com:443",
		]);
	});

	it("pins every action by full SHA with a version comment and does not use gitleaks-action", () => {
		const uses = extractUsesLines(raw);
		expect(uses.length).toBeGreaterThan(0);
		for (const line of uses) {
			expect(line).toMatch(/@[0-9a-f]{40} # v\d/);
			expect(line).not.toContain("gitleaks-action");
		}
	});

	it("uses actions that run on the node24 runtime (checkout v7, harden-runner v2.20)", () => {
		for (const line of extractUsesLines(raw)) {
			expect(line).toMatch(
				/actions\/checkout@[0-9a-f]{40} # v7\.|harden-runner@[0-9a-f]{40} # v2\.20\./,
			);
		}
	});

	it("has exactly these steps in this order, so the checks after the scan still run when it fails", () => {
		expect(steps.map((step) => step.name)).toEqual([
			"Harden Runner",
			"Checkout (full history)",
			resolveStepName,
			fetchStepName,
			installStepName,
			scanStepName,
			conformanceStepName,
			referencesStepName,
			callersStepName,
		]);
	});

	it("has no condition on any step but the checks that must run after a failure, and no way to end the job early", () => {
		for (const step of steps) {
			const expected =
				step.name === conformanceStepName ||
				step.name === referencesStepName ||
				step.name === callersStepName
					? "${{ !cancelled() }}"
					: undefined;
			expect(step.if, step.name).toBe(expected);
		}
		expect(raw).not.toContain("noop");
		expect(raw).not.toContain("PR_HEAD_REPOSITORY");
	});

	it("skips only a deleted ref of a push", () => {
		expect(job.if).toBe(
			"${{ github.event_name != 'push' || !github.event.deleted }}",
		);
	});

	it("takes every event field from the github context into env, and nothing else", () => {
		expect(job.env).toEqual({
			EVENT_NAME: "${{ github.event_name }}",
			PUSH_BEFORE_SHA: "${{ github.event.before }}",
			PUSH_AFTER_SHA: "${{ github.event.after }}",
			PUSH_REF: "${{ github.ref }}",
			DEFAULT_BRANCH: "${{ github.event.repository.default_branch }}",
			PULL_REQUEST_BASE_SHA: "${{ github.event.pull_request.base.sha }}",
			PULL_REQUEST_HEAD_SHA: "${{ github.event.pull_request.head.sha }}",
			PULL_REQUEST_HEAD_REF: "${{ github.event.pull_request.head.ref }}",
		});
		for (const step of steps) {
			expect(step.run ?? "", step.name).not.toContain("${{");
		}
	});

	it("checks out the caller with full history and without persisting credentials", () => {
		const checkouts = steps.filter((step) =>
			step.uses?.includes("actions/checkout@"),
		);
		expect(checkouts.map((step) => step.name)).toEqual([
			"Checkout (full history)",
		]);
		expect(checkouts[0].with).toEqual({
			"fetch-depth": 0,
			"persist-credentials": false,
		});
	});

	it("keeps onsa's scripts and configs out of the caller's work tree", () => {
		expect(raw).not.toContain(".onsa-configs");
		const scripts = steps.map((step) => step.run ?? "").join("\n");
		expect(scripts).toContain(
			'pinned_onsa_directory="${RUNNER_TEMP}/pinned-onsa"',
		);
		// The path is spelled once; the steps after the fetch read it from PINNED_ONSA_DIRECTORY.
		expect(scripts.split("pinned-onsa")).toHaveLength(2);
		expect(scripts).toContain(
			'echo "PINNED_ONSA_DIRECTORY=${pinned_onsa_directory}" >> "$GITHUB_ENV"',
		);
		expect(scripts).not.toContain("GITHUB_WORKSPACE");
	});

	it("installs gitleaks and scans through onsa's scripts, with no version literal in the workflow", () => {
		expect(
			findStep("secret-scan.yml", secretScanJobId, installStepName).run,
		).toBe(
			'bash "${PINNED_ONSA_DIRECTORY}/scripts/secret-scan/install-gitleaks.sh"',
		);
		expect(raw.includes(readGitleaksPin().version)).toBe(false);
		expect(raw).not.toContain("GITLEAKS_VERSION");
	});

	it("fetches every path of onsa that the workflow and the scripts read", () => {
		const sparse = findStep(
			"secret-scan.yml",
			secretScanJobId,
			fetchStepName,
		).env?.ONSA_SPARSE_PATHS?.split(" ");
		expect(sparse).toEqual([
			"configs/gitleaks",
			"configs/workflows",
			"scripts/secret-scan",
			"scripts/ci",
		]);
		const readPaths = new Set<string>();
		for (const step of steps) {
			for (const match of (step.run ?? "").matchAll(
				/\$\{PINNED_ONSA_DIRECTORY\}\/([\w./-]+)/g,
			)) {
				readPaths.add(match[1]);
			}
		}
		for (const script of readdirSync(secretScanScriptsDirectory)) {
			const text = readFileSync(
				resolve(secretScanScriptsDirectory, script),
				"utf8",
			);
			for (const match of text.matchAll(/\$\{onsa_root\}\/([\w./-]+)/g)) {
				readPaths.add(match[1]);
			}
		}
		expect(readPaths.size).toBeGreaterThan(3);
		for (const path of readPaths) {
			expect(
				(sparse ?? []).some((directory) =>
					`${path}/`.startsWith(`${directory}/`),
				),
				path,
			).toBe(true);
		}
	});

	describe(`step '${resolveStepName}'`, () => {
		const step = findStep("secret-scan.yml", secretScanJobId, resolveStepName);
		const validSha = createFullSha("a");

		it("passes the job.workflow_* properties in through env", () => {
			expect(step.id).toBe("pinned-onsa");
			expect(step.env).toEqual({
				ONSA_SHA: "${{ job.workflow_sha }}",
				ONSA_REPOSITORY: "${{ job.workflow_repository }}",
			});
		});

		function resolveWith(environment: Record<string, string>) {
			return withRunner((runner) => runStep(step, runner, environment));
		}

		it("outputs the SHA and the repository when both are valid", () => {
			const result = resolveWith({
				ONSA_SHA: validSha,
				ONSA_REPOSITORY: "nullvariant/onsa",
			});
			expect(result.status, result.output).toBe(0);
			expect(result.githubOutput).toBe(
				`sha=${validSha}\nrepository=nullvariant/onsa\n`,
			);
		});

		it.each([
			["empty", ""],
			["not hexadecimal", "z".repeat(40)],
			["too short", "a".repeat(39)],
			["too long", "a".repeat(41)],
			["upper case", "A".repeat(40)],
			["a branch name", "main"],
		])("fails when the SHA is %s", (_label, sha) => {
			const result = resolveWith({
				ONSA_SHA: sha,
				ONSA_REPOSITORY: "nullvariant/onsa",
			});
			expect(result.status).not.toBe(0);
			expect(result.githubOutput).toBe("");
		});

		it.each([
			["empty", ""],
			["without an owner", "onsa"],
			["with a path", "nullvariant/onsa/extra"],
			["with a space", "nullvariant/on sa"],
		])("fails when the repository is %s", (_label, repository) => {
			const result = resolveWith({
				ONSA_SHA: validSha,
				ONSA_REPOSITORY: repository,
			});
			expect(result.status).not.toBe(0);
			expect(result.githubOutput).toBe("");
		});
	});

	describe(`step '${fetchStepName}'`, () => {
		const step = findStep("secret-scan.yml", secretScanJobId, fetchStepName);
		// One bare remote for both cases: building it takes several git processes.
		let remoteRoot = "";
		let remote: ReturnType<typeof createRemote>;

		beforeAll(() => {
			remoteRoot = mkdtempSync(join(tmpdir(), "onsa-remote-"));
			remote = createRemote(remoteRoot);
		});

		afterAll(() => {
			rmSync(remoteRoot, { recursive: true, force: true });
		});

		it("fetches the repository named by the workflow, over https from github.com, never prompting", () => {
			expect(step.env).toEqual({
				ONSA_SHA: "${{ steps.pinned-onsa.outputs.sha }}",
				ONSA_REPOSITORY: "${{ steps.pinned-onsa.outputs.repository }}",
				ONSA_REMOTE_BASE: "https://github.com",
				ONSA_SPARSE_PATHS:
					"configs/gitleaks configs/workflows scripts/secret-scan scripts/ci",
				GIT_TERMINAL_PROMPT: "0",
			});
		});

		it("leaves the scripts and configs, at the pinned commit, in $RUNNER_TEMP/pinned-onsa and nothing in the work tree", () => {
			withRunner((runner) => {
				const result = runStep(step, runner, {
					ONSA_SHA: remote.sha,
					ONSA_REPOSITORY: "owner/onsa",
					ONSA_REMOTE_BASE: remote.base,
					ONSA_SPARSE_PATHS: step.env?.ONSA_SPARSE_PATHS ?? "",
					// The step writes this itself; a value from the runner must not stand in for it.
					PINNED_ONSA_DIRECTORY: "",
				});
				expect(result.status, result.output).toBe(0);
				expect(result.githubEnvironment).toBe(
					`PINNED_ONSA_DIRECTORY=${runner.pinnedOnsaDirectory}\n`,
				);
				expect(
					existsSync(
						join(runner.pinnedOnsaDirectory, "scripts/secret-scan/scan.sh"),
					),
				).toBe(true);
				expect(
					existsSync(
						join(runner.pinnedOnsaDirectory, "configs/gitleaks/.gitleaks.toml"),
					),
				).toBe(true);
				expect(
					existsSync(
						join(runner.pinnedOnsaDirectory, "scripts/ci/exit-statuses.sh"),
					),
				).toBe(true);
				expect(existsSync(join(runner.workspace, "scripts"))).toBe(false);
			});
		});

		it("fails when the pinned commit does not exist in the repository", () => {
			withRunner((runner) => {
				const result = runStep(step, runner, {
					ONSA_SHA: createFullSha("1"),
					ONSA_REPOSITORY: "owner/onsa",
					ONSA_REMOTE_BASE: remote.base,
					ONSA_SPARSE_PATHS: step.env?.ONSA_SPARSE_PATHS ?? "",
					// The step writes this itself; a value from the runner must not stand in for it.
					PINNED_ONSA_DIRECTORY: "",
				});
				expect(result.status).not.toBe(0);
				expect(result.output).toContain(createFullSha("1"));
				expect(result.githubEnvironment).toBe("");
			});
		});
	});

	describe(`step '${scanStepName}'`, () => {
		const step = findStep("secret-scan.yml", secretScanJobId, scanStepName);
		const recordingScan = `#!/usr/bin/env bash\nprintf '%s\\n' "$@" > "\${RUNNER_TEMP}/argv"\n`;
		const eventEnvironment = {
			PUSH_BEFORE_SHA: createFullSha("1"),
			PUSH_AFTER_SHA: createFullSha("2"),
			PUSH_REF: "refs/heads/feature",
			DEFAULT_BRANCH: "main",
			PULL_REQUEST_BASE_SHA: createFullSha("3"),
			PULL_REQUEST_HEAD_SHA: createFullSha("4"),
			PULL_REQUEST_HEAD_REF: "topic",
		};

		/** What the step passed to scan.sh, or undefined when it did not run it. */
		function scanWith(eventName: string) {
			return withRunner((runner) => {
				installPinnedOnsa(runner.pinnedOnsaDirectory, {
					scanScript: recordingScan,
				});
				const result = runStep(step, runner, {
					...eventEnvironment,
					EVENT_NAME: eventName,
				});
				const argvFile = join(runner.runnerTemp, "argv");
				return {
					status: result.status,
					output: result.output,
					argv: existsSync(argvFile)
						? readFileSync(argvFile, "utf8").trimEnd().split("\n")
						: undefined,
				};
			});
		}

		it("scans a push as before..after of the pushed ref against the default branch", () => {
			const result = scanWith("push");
			expect(result.status, result.output).toBe(0);
			expect(result.argv).toEqual([
				"ci-push",
				"--before",
				createFullSha("1"),
				"--after",
				createFullSha("2"),
				"--ref",
				"refs/heads/feature",
				"--default-branch",
				"main",
			]);
		});

		it("scans a pull request as head against base, not the other way round", () => {
			const result = scanWith("pull_request");
			expect(result.status, result.output).toBe(0);
			expect(result.argv).toEqual([
				"ci-pull-request",
				"--base",
				createFullSha("3"),
				"--head",
				createFullSha("4"),
				"--head-ref",
				"topic",
			]);
		});

		it.each(["schedule", "workflow_dispatch"])("audits on %s", (eventName) => {
			const result = scanWith(eventName);
			expect(result.status, result.output).toBe(0);
			expect(result.argv).toEqual(["audit"]);
		});

		it.each([
			"issues",
			"pull_request_target",
			"release",
			"",
		])("fails on the unsupported event '%s' without scanning", (eventName) => {
			const result = scanWith(eventName);
			expect(result.status).toBe(1);
			expect(result.argv).toBeUndefined();
			expect(result.output).toContain(
				"push, pull_request, schedule and workflow_dispatch",
			);
		});

		it.each([
			["findings", 1],
			["a refusal", 2],
		])("ends with the status of scan.sh when it reports %s", (_label, status) => {
			const result = withRunner((runner) => {
				installPinnedOnsa(runner.pinnedOnsaDirectory, {
					scanScript: `#!/usr/bin/env bash\nexit ${status}\n`,
				});
				return runStep(step, runner, {
					...eventEnvironment,
					EVENT_NAME: "push",
				});
			});
			expect(result.status).toBe(status);
		});
	});

	describe(`step '${conformanceStepName}'`, () => {
		const step = findStep(
			"secret-scan.yml",
			secretScanJobId,
			conformanceStepName,
		);
		const onsaSha = createFullSha("b");
		const marker = "CONFIG-CONTENT-MARKER";
		const canonical = Buffer.from(`# ${marker}\nline one\nline two\n`);

		it("compares the work tree's copy with the canonical config of the pinned checkout", () => {
			expect(step.env).toEqual({
				ONSA_SHA: "${{ steps.pinned-onsa.outputs.sha }}",
			});
			expect(step.run).toContain("${PINNED_ONSA_DIRECTORY}/configs/gitleaks");
		});

		function checkConformanceWith(
			files: Record<string, string | Buffer>,
			canonicalConfig: Buffer | undefined = canonical,
		) {
			return withRunner((runner) => {
				installPinnedOnsa(runner.pinnedOnsaDirectory, { canonicalConfig });
				writeFiles(runner.workspace, files);
				return runStep(step, runner, { ONSA_SHA: onsaSha });
			});
		}

		it("passes when the copy is byte-identical", () => {
			const result = checkConformanceWith({ ".gitleaks.toml": canonical });
			expect(result.status, result.output).toBe(0);
			expect(result.output).not.toContain(marker);
		});

		it.each([
			["one byte differs", Buffer.from(`# ${marker}\nline one\nline twO\n`)],
			[
				"line endings are CRLF",
				Buffer.from(canonical.toString().replaceAll("\n", "\r\n")),
			],
			["a trailing newline is missing", canonical.subarray(0, -1)],
			["the copy is empty", Buffer.alloc(0)],
		])("fails when %s, printing hashes and no file content", (_label, copy) => {
			const result = checkConformanceWith({ ".gitleaks.toml": copy });
			expect(result.status).toBe(1);
			expect(result.output).toMatch(
				/sha256 of the repository's file: [0-9a-f]{64}/,
			);
			expect(result.output).toMatch(/of onsa's: [0-9a-f]{64}/);
			expect(result.output).not.toContain(marker);
			expect(result.output).not.toContain("line one");
		});

		it("fails when the repository has no copy", () => {
			const result = checkConformanceWith({});
			expect(result.status).toBe(1);
			expect(result.output).toContain("not found in the repository root");
		});

		it("refuses when onsa's file is not available at the pinned commit", () => {
			const result = withRunner((runner) => {
				installPinnedOnsa(runner.pinnedOnsaDirectory);
				writeFiles(runner.workspace, { ".gitleaks.toml": canonical });
				return runStep(step, runner, { ONSA_SHA: onsaSha });
			});
			// onsa's file is the one thing the checked repository cannot explain: a refusal.
			expect(result.status).toBe(2);
			expect(result.output).toContain(onsaSha);
			expect(result.output).not.toContain(marker);
		});
	});

	describe(`step '${referencesStepName}'`, () => {
		const step = findStep(
			"secret-scan.yml",
			secretScanJobId,
			referencesStepName,
		);

		it("checks the repository the workflow was called at against the commit it runs", () => {
			expect(step.env).toEqual({
				ONSA_SHA: "${{ steps.pinned-onsa.outputs.sha }}",
				ONSA_REPOSITORY: "${{ steps.pinned-onsa.outputs.repository }}",
			});
		});

		function checkReferencesWith(
			files: Record<string, string>,
			sha = createFullSha("c"),
		) {
			return withRunner((runner) => {
				installPinnedOnsa(runner.pinnedOnsaDirectory);
				writeFiles(runner.workspace, files);
				return runStep(step, runner, {
					ONSA_SHA: sha,
					ONSA_REPOSITORY: "nullvariant/onsa",
				});
			});
		}

		it("passes a reference that is the commit this run uses", () => {
			const result = checkReferencesWith({
				".github/workflows/scan.yml": createPinnedWorkflow(createFullSha("c")),
			});
			expect(result.status, result.output).toBe(0);
		});

		it("fails a reference to another commit than the one this run uses", () => {
			const result = checkReferencesWith({
				".github/workflows/scan.yml": createPinnedWorkflow(createFullSha("d")),
			});
			expect(result.status).toBe(1);
			expect(result.output).toContain("this run uses");
		});

		it("passes onsa's own workflows, which call the reusable workflow by a local path", () => {
			const result = withRunner((runner) => {
				installPinnedOnsa(runner.pinnedOnsaDirectory);
				return runStep(
					step,
					runner,
					{ ONSA_SHA: createFullSha("c"), ONSA_REPOSITORY: "nullvariant/onsa" },
					repositoryRoot,
				);
			});
			expect(result.status, result.output).toBe(0);
		});
	});
});

describe("every job that fetches onsa resolves and fetches the pinned commit the same way", () => {
	const referenceResolve = findStep(
		"secret-scan.yml",
		secretScanJobId,
		resolveStepName,
	);
	const referenceFetch = findStep(
		"secret-scan.yml",
		secretScanJobId,
		fetchStepName,
	);
	it.each([
		["ci.yml", "gitignore-conformance", "configs/gitignore scripts/ci"],
		["ci.yml", "python-config-conformance", "configs/python scripts/ci"],
		["dependency-audit.yml", "dependency-audit", "scripts/ci"],
	])("in %s, job %s", (workflow, jobId, sparsePaths) => {
		const resolveStep = findStep(workflow, jobId, resolveStepName);
		expect(resolveStep.run).toBe(referenceResolve.run);
		expect(resolveStep.env).toEqual(referenceResolve.env);
		expect(resolveStep.id).toBe("pinned-onsa");
		const fetchStep = findStep(workflow, jobId, fetchStepName);
		expect(fetchStep.run).toBe(referenceFetch.run);
		expect(fetchStep.env).toEqual({
			...referenceFetch.env,
			ONSA_SPARSE_PATHS: sparsePaths,
		});
		const steps: Step[] = readWorkflow(workflow).jobs[jobId].steps;
		expect(steps.some((step) => step.with?.repository !== undefined)).toBe(
			false,
		);
	});

	it("with a comment on each copy that says why it is a copy", () => {
		for (const workflow of [
			"secret-scan.yml",
			"ci.yml",
			"dependency-audit.yml",
		]) {
			const raw = readFileSync(resolve(workflowsDirectory, workflow), "utf8");
			const copies = raw.split("      - name: Resolve the pinned onsa commit");
			expect(copies.length, workflow).toBeGreaterThan(1);
			for (const before of copies.slice(0, -1)) {
				expect(before, workflow).toContain(
					"the same in every job that fetches onsa",
				);
			}
		}
	});

	it("and ci.yml names no onsa repository literally and leaves nothing of onsa in the work tree", () => {
		const raw = readFileSync(resolve(workflowsDirectory, "ci.yml"), "utf8");
		expect(raw).not.toContain("repository: nullvariant/onsa");
		expect(raw).not.toContain(".onsa-configs");
	});

	it.each([
		["gitignore-conformance", "scripts/ci/check-gitignore-conformance.sh"],
		[
			"python-config-conformance",
			"scripts/ci/check-python-config-conformance.sh",
		],
	])("runs the %s check from the fetched scripts, not from the YAML", (jobId, script) => {
		const steps: Step[] = readWorkflow("ci.yml").jobs[jobId].steps;
		const check = steps.at(-1);
		expect(check?.run).toContain(script);
		expect(check?.run?.split("\n").length).toBeLessThanOrEqual(5);
	});
});

describe("the egress policy of the workflows", () => {
	type Expectation = {
		workflow: string;
		job: string;
		policy: "block" | "audit";
	};
	const expectations: Expectation[] = [
		{ workflow: "secret-scan.yml", job: "secret-scan", policy: "block" },
		{ workflow: "ci.yml", job: "gitignore-conformance", policy: "block" },
		{ workflow: "ci.yml", job: "lint", policy: "audit" },
		{ workflow: "ci.yml", job: "typecheck", policy: "audit" },
		{ workflow: "ci.yml", job: "test", policy: "audit" },
		{ workflow: "ci.yml", job: "python-config-conformance", policy: "audit" },
		{ workflow: "security.yml", job: "dependency-review", policy: "audit" },
		{ workflow: "onsa-ci.yml", job: "secret-scan-tests", policy: "audit" },
		{
			workflow: "dependency-audit.yml",
			job: "dependency-audit",
			policy: "audit",
		},
	];

	it.each(expectations)("is $policy for $job of $workflow", ({
		workflow,
		job,
		policy,
	}) => {
		const steps: Step[] = readWorkflow(workflow).jobs[job].steps;
		expect(steps[0].with?.["egress-policy"]).toBe(policy);
		const raw = readFileSync(resolve(workflowsDirectory, workflow), "utf8");
		const jobStart = raw.indexOf(`\n  ${job}:\n`);
		const policyLine = raw
			.slice(jobStart)
			.split("\n")
			.find((line) => line.includes("egress-policy:"));
		if (policy === "audit") {
			expect(policyLine, "an audit job says why").toContain(
				"# audit, not block:",
			);
		} else {
			expect(policyLine).not.toContain("#");
		}
	});
});

describe("onsa-secret-scan.yml", () => {
	const workflow = readWorkflow("onsa-secret-scan.yml");

	it("runs the reusable scan on every push and pull request, with no filter", () => {
		expect(workflow.on).toEqual({ push: null, pull_request: null });
		expect(workflow.jobs[secretScanJobId].uses).toBe(
			"./.github/workflows/secret-scan.yml",
		);
	});

	it("grants no permissions at the top and only contents: read to the job", () => {
		expect(workflow.permissions).toEqual({});
		expect(workflow.jobs[secretScanJobId].permissions).toEqual({
			contents: "read",
		});
	});
});

describe("onsa-ci.yml secret-scan-tests job", () => {
	const job = readWorkflow("onsa-ci.yml").jobs["secret-scan-tests"];
	const steps: Step[] = job.steps;

	it("is named for what it runs and has read-only permissions", () => {
		expect(job.name).toBe("Secret Scan Tests");
		expect(job.permissions).toEqual({ contents: "read" });
	});

	it("installs gitleaks with onsa's install script before it runs the tests", () => {
		const install = steps.findIndex((step) => step.name === installStepName);
		const tests = steps.findIndex((step) => step.run?.includes("vitest run"));
		expect(install).toBeGreaterThan(-1);
		expect(steps[install].run).toBe(
			"bash scripts/secret-scan/install-gitleaks.sh",
		);
		expect(tests).toBeGreaterThan(install);
	});

	it("makes the tests that run gitleaks mandatory by requiring the binary", () => {
		const tests = steps.find((step) => step.run?.includes("vitest run"));
		expect(tests?.env).toEqual({ REQUIRE_GITLEAKS: "1" });
		// Positional arguments are substring filters: every test file whose name starts with them.
		expect(tests?.run).toBe(
			"pnpm exec vitest run tests/gitleaks tests/secret-scan",
		);
	});

	it("has no copy of the gitleaks version or checksum", () => {
		expect(JSON.stringify(job)).not.toContain("GITLEAKS_VERSION");
		expect(job.env).toBeUndefined();
	});
});

describe.each([
	["secret-scan-caller.yml", "secret-scan", { push: null, pull_request: null }],
	["secret-scan-audit-caller.yml", "secret-scan-audit", undefined],
	[
		"dependency-audit-caller.yml",
		"dependency-audit",
		{
			push: { branches: ["main"] },
			pull_request: null,
			schedule: [{ cron: "43 3 * * 1" }],
			workflow_dispatch: null,
		},
	],
])("configs/workflows/%s", (fileName, callerJobId, expectedTriggers) => {
	const raw = readFileSync(
		resolve(configsDirectory, "workflows", fileName),
		"utf8",
	);
	const workflow = parse(raw);

	it("triggers on the events it is for", () => {
		if (expectedTriggers) {
			expect(workflow.on).toEqual(expectedTriggers);
		} else {
			expect(Object.keys(workflow.on)).toEqual([
				"schedule",
				"workflow_dispatch",
			]);
			expect(workflow.on.schedule).toHaveLength(1);
			expect(workflow.on.workflow_dispatch).toBeNull();
		}
	});

	it("pins onsa's reusable workflow by a full SHA with the tag in a trailing comment", () => {
		const uses: string = workflow.jobs[callerJobId].uses;
		expect(uses).toMatch(
			/^nullvariant\/onsa\/\.github\/workflows\/(?:secret-scan|dependency-audit)\.yml@[0-9a-f]{40}$/,
		);
		expect(raw).toMatch(/@[0-9a-f]{40} # vX\.Y\.Z\n/);
	});

	it("grants no permissions at the top and only contents: read to the job", () => {
		expect(workflow.permissions).toEqual({});
		expect(workflow.jobs[callerJobId].permissions).toEqual({
			contents: "read",
		});
	});

	it("states nothing that is false once the file is copied and pinned", () => {
		// The header is written for the copy: no instruction to copy or replace, no placeholder
		// talk, no reference to a template file or to a path the consumer repository lacks.
		const comments = raw
			.split("\n")
			.filter((line) => line.startsWith("#"))
			.join("\n");
		expect(comments).not.toMatch(
			/placeholder|release tag yet|Copy this file|Usage:|configs\/|-caller\.yml/i,
		);
	});
});

describe("dependency-audit.yml", () => {
	const workflow = readWorkflow("dependency-audit.yml");
	const job = workflow.jobs["dependency-audit"];
	const steps: Step[] = job.steps;

	it("triggers on workflow_call only, without inputs that could weaken it", () => {
		expect(workflow.on).toEqual({ workflow_call: null });
	});

	it("grants no permissions at the top and only contents: read to the job", () => {
		expect(workflow.permissions).toEqual({});
		expect(job.permissions).toEqual({ contents: "read" });
	});

	it("has no condition on any step, tolerates no failure and never installs the caller's dependencies", () => {
		for (const step of steps) {
			expect(step.if, step.name).toBeUndefined();
			expect(step, step.name).not.toHaveProperty("continue-on-error");
			expect(step.run ?? "", step.name).not.toMatch(/install|\|\| true/);
		}
	});

	it("takes the pnpm version from onsa's package.json, not from the caller's", () => {
		const step = findStep(
			"dependency-audit.yml",
			"dependency-audit",
			"Read the pnpm version of onsa",
		);
		withRunner((runner) => {
			writeFiles(runner.pinnedOnsaDirectory, {
				"package.json": readFileSync(
					resolve(repositoryRoot, "package.json"),
					"utf8",
				),
			});
			const result = runStep(step, runner);
			expect(result.status, result.output).toBe(0);
			expect(result.githubOutput).toMatch(/^version=\d+\.\d+\.\d+\n$/);
			writeFiles(runner.pinnedOnsaDirectory, { "package.json": "{}\n" });
			expect(runStep(step, runner).status).toBe(1);
		});
	});

	it("is what onsa runs on itself, by a local path", () => {
		const caller = readWorkflow("onsa-dependency-audit.yml");
		expect(caller.jobs["dependency-audit"].uses).toBe(
			"./.github/workflows/dependency-audit.yml",
		);
	});
});
