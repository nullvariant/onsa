import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

// Writes each file under the directory, making the directories it needs.
export function writeFiles(
	directory: string,
	files: Record<string, string | Buffer>,
): void {
	for (const [path, content] of Object.entries(files)) {
		const target = join(directory, path);
		mkdirSync(dirname(target), { recursive: true });
		writeFileSync(target, content);
	}
}
