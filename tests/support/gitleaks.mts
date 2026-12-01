import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe } from "vitest";

import {
	canonicalGitleaksConfigPath,
	secretScanScriptsDirectory,
} from "./paths.mjs";
import { runCommand } from "./process.mjs";

export const canonicalGitleaksConfig = readFileSync(
	canonicalGitleaksConfigPath,
	"utf8",
);

export function runGitleaks(args: string[], cwd?: string) {
	return runCommand("gitleaks", args, { cwd });
}

export const isGitleaksAvailable = runGitleaks(["version"]).status === 0;
// CI sets this so that a missing binary fails the run instead of skipping it.
export const isGitleaksRequired = process.env.REQUIRE_GITLEAKS === "1";

// Cases that run the real gitleaks: skipped where it is absent, unless REQUIRE_GITLEAKS=1.
export function describeWithGitleaks(name: string, body: () => void): void {
	describe.skipIf(!isGitleaksAvailable)(name, body);
}

if (!isGitleaksAvailable) {
	console.warn(
		"gitleaks CLI not found on PATH: the tests that run it are skipped (install gitleaks, or set REQUIRE_GITLEAKS=1 to make its absence fatal)",
	);
}

// Assembled at runtime so that no rule-matching literal exists in the test sources or in
// the repository history. Each value has the shape of a credential but belongs to no one.
export const fakeAwsKeyId = ["AKIA", "QYLPMN5HHHFPZAM2"].join("");
export const fakeAwsKeyIdContainingFalse = ["AKIA", "QYLPFALSE5HHHFPZ"].join(
	"",
);
export const fakeGithubToken = [
	"ghp_",
	"aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1eF3hJ5",
].join("");
export const fakeGenericSecret = [
	"q7x2k9m4",
	"v8b1n6p3",
	"z5c0w2j8",
	"h4d7y1t6",
].join("");

/** The pinned gitleaks version, read from the one file that names it. */
export function readGitleaksPin(): { version: string; linuxX64Sha256: string } {
	const pin = readFileSync(
		resolve(secretScanScriptsDirectory, "gitleaks-pin.env"),
		"utf8",
	);
	const read = (name: string) =>
		pin
			.split("\n")
			.find((line) => line.startsWith(`${name}=`))
			?.slice(name.length + 1) ?? "";
	return {
		version: read("GITLEAKS_VERSION"),
		linuxX64Sha256: read("GITLEAKS_LINUX_X64_SHA256"),
	};
}
