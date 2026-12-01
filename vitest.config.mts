import { defineConfig } from "vitest/config";

export default defineConfig({
	test: {
		// Most cases start git, bash or gitleaks processes. On a loaded machine (parallel workers,
		// a slow CI runner) a case that takes 300 ms alone can pass the 5 s default; the files that
		// scan many commits raise it further with vi.setConfig.
		testTimeout: 30_000,
		// Lets the worker answer vitest between synchronous tests; see the file for why.
		setupFiles: ["tests/support/yield-to-event-loop.mts"],
		include: [
			"packages/*/tests/**/*.test.{ts,mts}",
			"tests/**/*.test.{ts,mts}",
		],
		coverage: {
			provider: "v8",
			include: ["packages/*/index.mjs"],
			reporter: ["text", "lcov"],
		},
	},
});
