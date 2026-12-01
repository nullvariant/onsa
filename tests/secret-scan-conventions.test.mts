import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import {
	scanScriptPath,
	secretScanScriptsDirectory,
} from "./support/paths.mjs";

const scanSource = readFileSync(scanScriptPath, "utf8");
const scanLines = scanSource.split("\n");

/** A line that ends in a backslash is one command with the line after it. */
function joinContinuedLines(lines: string[]): string[] {
	const joined: string[] = [];
	let pending = "";
	for (const line of lines) {
		if (line.endsWith("\\")) {
			pending += `${line.slice(0, -1)} `;
		} else {
			joined.push(pending + line);
			pending = "";
		}
	}
	return joined;
}

// What scan.sh runs: its own functions and those of the file it sources.
const sourceLines = [
	scanSource,
	readFileSync(join(secretScanScriptsDirectory, "scan-support.sh"), "utf8"),
].flatMap((source) => joinContinuedLines(source.split("\n")));

/** The functions of a bash script: name, and the lines of its body. */
function listFunctions(lines: string[]): Map<string, string[]> {
	const functions = new Map<string, string[]>();
	let name = "";
	let body: string[] = [];
	for (const line of lines) {
		const start = /^([a-z_]+)\(\) \{$/.exec(line);
		if (start) {
			name = start[1];
			body = [];
		} else if (line === "}" && name !== "") {
			functions.set(name, body);
			name = "";
		} else if (name !== "") {
			body.push(line);
		}
	}
	return functions;
}

/** Whether the line at `index` is inside a function body (between `name() {` and `}`). */
function isInsideFunction(index: number, lines: string[]): boolean {
	let inside = false;
	for (const [position, line] of lines.entries()) {
		if (position > index) {
			break;
		}
		if (/^[a-z_]+\(\) \{$/.test(line)) {
			inside = true;
		} else if (line === "}") {
			inside = false;
		}
	}
	return inside || /^[a-z_]+\(\) \{$/.test(lines[index]);
}

/**
 * The functions that end the script as a refusal (refuse_scan, git_or_refuse, and any function
 * with an `exit "$EXIT_REFUSED"`) or call one that does, to the end.
 */
function listRefusingFunctions(functions: Map<string, string[]>): Set<string> {
	const refusing = new Set(["refuse_scan", "git_or_refuse"]);
	for (const [name, body] of functions) {
		if (body.some((line) => line.includes('exit "$EXIT_REFUSED"'))) {
			refusing.add(name);
		}
	}
	let grew = true;
	while (grew) {
		grew = false;
		for (const [name, body] of functions) {
			if (
				!refusing.has(name) &&
				body.some((line) => callsOneOf(line, refusing))
			) {
				refusing.add(name);
				grew = true;
			}
		}
	}
	return refusing;
}

function findCalls(line: string, names: Set<string>): string[] {
	if (line.trim().startsWith("#")) {
		return [];
	}
	return [...names].filter((name) =>
		new RegExp(String.raw`(?<![\w-])${name}(?![\w-])`).test(line),
	);
}

function callsOneOf(line: string, names: Set<string>): boolean {
	return findCalls(line, names).length > 0;
}

/**
 * The refusing functions a line calls where errexit is off: in the condition of an if, elif,
 * while or until, after a `!`, in a test (`[`, `[[`) and on the left of an && or ||.
 */
function findCallsWhereErrexitIsOff(
	line: string,
	refusing: Set<string>,
	where: string,
): string[] {
	const text = line.trim();
	if (text.startsWith("#") || text === "") {
		return [];
	}
	const conditions: string[] = [];
	const keyword = ["if ", "elif ", "while ", "until "].find((word) =>
		text.startsWith(word),
	);
	if (keyword !== undefined) {
		const rest = text.slice(keyword.length);
		const cut = [rest.indexOf("; then"), rest.indexOf("; do")].filter(
			(position) => position >= 0,
		);
		conditions.push(cut.length > 0 ? rest.slice(0, Math.min(...cut)) : rest);
	} else if (text.startsWith("case ")) {
		conditions.push(text.slice("case ".length).split(/ in( |$)/)[0]);
	} else if (text.startsWith("!")) {
		conditions.push(text.slice(1));
	} else if (text.startsWith("[")) {
		conditions.push(text.split(/&&|\|\|/)[0]);
	}
	const segments = text.split(/&&|\|\|/);
	conditions.push(...segments.slice(0, -1));
	const calls = conditions.flatMap((condition) =>
		findCalls(condition, refusing).map(
			(name) => `${where}: ${name} in a condition: ${text}`,
		),
	);
	return [...new Set(calls)];
}

describe("how scan.sh is written", () => {
	const functions = listFunctions(sourceLines);

	it("finds the functions it is checked by", () => {
		expect(functions.size).toBeGreaterThan(30);
		expect(functions.has("git_or_refuse")).toBe(true);
	});

	// A function that refuses, directly or through another one, is one whose failing commands
	// end the scan only if errexit is on where it runs. Errexit is off for everything inside a
	// condition (if, while, `!`, the left side of && and ||), and a command substitution is a
	// subshell in which a refusal ends only the substitution: a mktemp or awk that fails there
	// would end as an empty result that passes. The refusing functions come from the source.
	describe("the functions that refuse", () => {
		const refusing = listRefusingFunctions(functions);

		it("are found, transitively, from refuse_scan and git_or_refuse", () => {
			for (const name of [
				"refuse_scan",
				"git_or_refuse",
				"make_work_file",
				"count_range",
				"read_blob_prefixes_hex",
				"read_limit",
				"list_commits",
				"list_content_adding_commits",
				"list_changed_blobs",
			]) {
				expect(refusing.has(name), name).toBe(true);
			}
			expect(refusing.has("is_commit")).toBe(false);
			// A function with its own `exit "$EXIT_REFUSED"` is a starting point too, and the
			// functions of scan-support.sh are in the population.
			expect(refusing.has("grep_text")).toBe(true);
			expect(refusing.has("print_usage")).toBe(true);
		});

		it("are never called where errexit is off", () => {
			const offending: string[] = [];
			for (const [name, body] of functions) {
				for (const line of body) {
					offending.push(...findCallsWhereErrexitIsOff(line, refusing, name));
				}
			}
			for (const [index, line] of sourceLines.entries()) {
				if (!isInsideFunction(index, sourceLines)) {
					offending.push(...findCallsWhereErrexitIsOff(line, refusing, "main"));
				}
			}
			expect(offending).toEqual([]);
		});

		it("is checked by a probe: a call on a line that continues is found, and so is one in a case", () => {
			const [continued] = joinContinuedLines([
				'  if [ -s "$(make_work_file)" ] \\',
				"    && true; then",
			]);
			expect(
				findCallsWhereErrexitIsOff(continued, refusing, "probe"),
			).toHaveLength(1);
			expect(
				findCallsWhereErrexitIsOff(
					'  case "$(count_range abc)" in',
					refusing,
					"probe",
				),
			).toHaveLength(1);
			expect(
				findCallsWhereErrexitIsOff('  case "$kind" in', refusing, "probe"),
			).toEqual([]);
		});

		it("is checked by a probe: a condition with a refusing call is found", () => {
			expect(
				findCallsWhereErrexitIsOff(
					'  if [ -s "$(make_work_file)" ]; then',
					refusing,
					"probe",
				),
			).toHaveLength(1);
			expect(
				findCallsWhereErrexitIsOff(
					"  count_range abc && echo yes",
					refusing,
					"probe",
				),
			).toHaveLength(1);
			expect(
				findCallsWhereErrexitIsOff(
					"  ! read_limit && echo no",
					refusing,
					"probe",
				),
			).toHaveLength(1);
			expect(
				findCallsWhereErrexitIsOff(
					'  [ -n "$x" ] || refuse_scan "no"',
					refusing,
					"probe",
				),
			).toEqual([]);
		});
	});

	it("asks bash to run command substitutions under errexit, and says why a bash without it is safe", () => {
		expect(scanSource).toContain("shopt -s inherit_errexit");
		expect(scanSource).toContain(
			"which is why none is used inside a condition",
		);
	});

	// The pattern the review found twice (`scan_*` functions that only register a text, and a
	// fixed name under the work directory that a second call would overwrite).
	it("names a function scan_* only if it runs a scan", () => {
		const runs =
			/\b(?:run_gitleaks|run_text_scan|scan_git_log|scan_registered_texts|scan_range)\b/;
		const offending = [...functions.entries()]
			.filter(([name]) => name.startsWith("scan_"))
			.filter(([, body]) => !body.some((line) => runs.test(line)))
			.map(([name]) => name);
		expect(offending).toEqual([]);
	});

	it("names a function register_* only if it registers and runs no scan", () => {
		const runs = /\b(?:run_gitleaks|run_text_scan|scan_git_log|scan_range)\b/;
		const offending = [...functions.entries()]
			.filter(([name]) => name.startsWith("register_"))
			.filter(([, body]) => body.some((line) => runs.test(line)))
			.map(([name]) => name);
		expect(offending).toEqual([]);
	});

	it("makes every temporary file through make_work_file, never under a fixed name", () => {
		const fixed = scanLines.filter(
			(line) =>
				line.includes("${work_directory}/") &&
				!line.includes("mktemp ") &&
				!line.includes("/empty"),
		);
		expect(fixed).toEqual([]);
	});

	it("has no `|| true` outside the one that tolerates a bash without inherit_errexit", () => {
		const hits = scanLines.filter((line) => /\|\| true\b/.test(line));
		expect(hits).toEqual(["shopt -s inherit_errexit 2> /dev/null || true"]);
	});

	it("starts with a header that says why it is one file", () => {
		expect(scanLines.slice(0, 5).join("\n")).toContain("One file on purpose");
	});
});
