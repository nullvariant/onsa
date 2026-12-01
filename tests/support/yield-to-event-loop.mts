import { afterEach } from "vitest";

// The scan tests run git and gitleaks with spawnSync, which blocks the worker thread, and
// vitest chains synchronous tests through microtasks alone. Until the file ends, the worker
// would then never handle the reply to the progress reports it sends the main process, and
// vitest fails the run with `Timeout calling "onTaskUpdate"` after 60 seconds although every
// test passed. A macrotask between tests lets the worker answer.
afterEach(() => new Promise<void>((resolve) => setImmediate(resolve)));
