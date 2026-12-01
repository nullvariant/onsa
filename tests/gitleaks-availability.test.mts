import { describe, expect, it } from "vitest";

import {
	isGitleaksAvailable,
	isGitleaksRequired,
} from "./support/gitleaks.mjs";

// The tests that run gitleaks skip when the binary is absent, so that a developer without it
// can run the rest. CI sets REQUIRE_GITLEAKS=1 and this is the one test that then fails.
describe("gitleaks availability", () => {
	it.runIf(isGitleaksRequired)(
		"has the gitleaks CLI on PATH when it is required (REQUIRE_GITLEAKS=1)",
		() => {
			expect(isGitleaksAvailable, "gitleaks is not on PATH").toBe(true);
		},
	);
});
