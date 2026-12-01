import { resolve } from "node:path";

export const repositoryRoot = resolve(import.meta.dirname, "../..");
export const workflowsDirectory = resolve(repositoryRoot, ".github/workflows");
export const configsDirectory = resolve(repositoryRoot, "configs");
export const secretScanScriptsDirectory = resolve(
	repositoryRoot,
	"scripts/secret-scan",
);
export const scanScriptPath = resolve(secretScanScriptsDirectory, "scan.sh");
export const canonicalGitleaksConfigPath = resolve(
	configsDirectory,
	"gitleaks/.gitleaks.toml",
);
