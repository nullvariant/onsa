# onsa

Tuning fork for nullvariant repositories — shared toolchain configurations and reusable workflows.

## Secret scanning

Every repository scans for secrets at three stages with the same rules, from one file:

| Stage      | Runs                                                                                      | Can it be skipped?                                                                                                  |
| ---------- | ----------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| pre-commit | `gitleaks` on the staged changes                                                          | Yes: `git commit --no-verify`, or a clone where `pre-commit install` was never run                                  |
| pre-push   | `scripts/secret-scan/scan.sh pre-push` over the commits being pushed                      | Yes: `git push --no-verify`, or a clone where `pre-commit install` was never run                                    |
| CI         | `secret-scan.yml` on every push and pull request, with no branch or path filter           | Not by a file a commit changes. A commit message that carries a skip directive, or a push of more than three tags, starts no run; see "Keeping the check from being removed" |

The local hooks are a convenience that catches a secret before it leaves the machine. CI is the stage that does not depend on a contributor's machine.

Scan results are one of three: findings (exit status 1), a pass (0), or a refusal (2). A refusal means the scan could not be sure (a tool of the wrong version, a range it cannot resolve, a file it cannot read) and never counts as a pass.

### What is scanned

- **Commits, not history.** CI scans the commits of a push that are not on the default branch (for a push to the default branch, `before..after`), and the commits of a pull request that are not on its base. pre-push scans the commits being pushed.
- **A new default branch.** When `before` is all zeros (the first push of a repository), everything reachable from the pushed commit is scanned. When `before` is empty, or is a commit the clone does not have (a force push replaced it), the scan refuses, because the commits pushed cannot be told apart. A new repository's first scan is still subject to the limit of content-adding commits: see "Long ranges" below.
- **Pull requests.** Every pull request run scans the commits of `head` that are not on `base`, whether the head is a branch of the repository or a fork's. A branch pushed for a pull request is therefore scanned twice (by the push run and by the pull request run): a pull request's check cannot pass on the strength of a push run that failed, was skipped or never ran. There is one check name.
- **pre-push sees one ref.** pre-commit hands a hook only the first ref of a push, so for a push of several refs the other refs are covered by CI only.
- **What a diff does not show.** Files with a `-diff` or `binary` attribute, files with a NUL byte, and content that exists only in a merge commit are scanned.
- **Text outside any diff.** Commit messages, raw commit headers (author, committer and every other header), changed file names, annotated tag objects and ref names are scanned. A push of an annotated tag is scanned both as the object the event names and as the object the tag ref points to.
- **UTF-16 and UTF-32.** A file with a byte order mark is decoded and scanned. One without a byte order mark is not recognised. A file that replaces another of a different type (a symlink that becomes a regular file) is read as it was left.
- **No suppression.** `gitleaks:allow` comments are ignored, and a `.gitleaksignore` file in the repository (tracked at any depth, or present in the root) makes the scan refuse. The pre-commit stage runs the upstream gitleaks hook, which honours a `.gitleaksignore` of the repository root: a secret that file hides passes pre-commit and is then caught by the refusal at pre-push and in CI.
- **One gitleaks version.** The pre-push hook refuses when the gitleaks on `PATH` is not the pinned version; CI installs the pinned release after verifying its SHA-256.
- **Tools.** The scan needs bash and these programs on `PATH`: git, gitleaks, perl, env, awk, sed, grep, cmp, od, iconv, tr, sort, wc, cat, rm, mkdir, mktemp, and one of sha256sum and shasum. It refuses (status 2) when one is missing. perl reads the binary stream of all changed blobs in one process.
- **Pinned git behaviour.** The scan runs git with no user or system config, without any `GIT_*` variable (a hook's, and the ones that change what git shows, such as `GIT_GRAFT_FILE` or `GIT_EXTERNAL_DIFF`), and with the settings that shape its output fixed (colour, root commits, renames, notes, signatures, decoration, quoting of names, replace refs). The repository's own `.git/config` still applies locally, where a developer can edit it; the pinned settings override it for what they cover.

### Long ranges

Besides one gitleaks run over a range, the scan runs gitleaks once more for every commit of the range that adds content, because gitleaks can drop a commit without a word. That costs about a second per commit, which does not fit a CI job's budget for a long history. A push, a pull request or pre-push whose range holds more content-adding commits than `PER_COMMIT_PASS_MAX_CONTENT_COMMITS` in `scripts/secret-scan/limits.env` is therefore **refused**: it cannot be verified, and nothing bypasses the per-commit check (a bypass would be a suppression). The limit counts only commits that add a line or a binary file, so empty commits, deletions and mode changes cannot be used to reach it.

What a range of that size needs is fewer content-adding commits:

- squash its content-adding commits down to at most the limit; or
- split the work into pull requests of at most the limit and merge them in order (every pull request's range is its own commits that are not on its base; when the pull requests are squash-merged, put each next one on the new default branch with `git rebase --onto <default branch> <tip of the previous pull request>`, or its range would still hold the commits of the one before); or
- where direct pushes to the default branch are allowed, push the history in batches of at most the limit.

`scan.sh audit` reads such a history for a one-off check, but it does not make a push pass.

### What is not scanned, and what is refused

| Content                                                                                                         | Treatment                                                                                          |
| --------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| Files that start with the magic number of an archive or a compressed file: zip, gzip, bzip2, xz, 7z, rar, zstd (and its skippable frames), tar, ar (`.deb`), lzma, lz4, lzip, lzop, compress (`.Z`), cab, rpm, xar, squashfs; office documents and jars are zip | Refused: a diff holds the archive's bytes, so their compressed content is not scanned. A file is refused when it starts with one of the listed headers, as the programs that read the format define them (for bzip2, lzip, cab, xar and squashfs that is more than the first letters, so a text that only opens with `BZh` or `MSCF` passes). Cab and xar are narrower than their readers on purpose, to avoid refusing a text: a cab is recognised by zero reserved bytes (4-7 or 12-15) or version 1.3, an xar by a header size of 28 to 255 that is a multiple of 4. A form outside the listed headers is not recognised, and the file is not refused; the streamed form of squashfs (the superblock at the end of the image) is not recognised either. A binary file that happens to start with a header of that form is refused though it is no archive |
| Formats that are not in the list above, an archive that does not start the file (brotli has no magic number at all) and the compressed streams inside other files (a PDF's) | Not recognised, so not scanned |
| Git LFS pointer files, whatever routed them: a file that starts, within its first 1024 bytes and after the white space git-lfs trims (Unicode white space included), with `version` and one of the three versions git-lfs accepts (`https://git-lfs.github.com/spec/v1`, `https://hawser.github.com/spec/v1`, `http://git-media.io/v/2`; git-lfs v3.8.1 `lfs/pointer.go` and `lfs/scanner.go`) | Refused: the content they point to is not in the repository |
| `filter=lfs` in a `.gitattributes` of the scanned tip                                                          | Refused: the content of those files is not in the repository                                       |
| A changed file whose name ends in a backslash                                                                   | Refused: gitleaks skips the content of such a file                                                 |
| UTF-16 or UTF-32 text without a byte order mark, and text in other encodings                                    | Not scanned                                                                                        |
| Anything in a repository that is outside the scanned range (older commits of a push scan)                       | Not scanned by a push or pull request scan; read by the audit                                       |
| Secrets in the pre-commit stage that the upstream hook cannot see (`-diff` and NUL files)                       | Not scanned at pre-commit; read at pre-push and in CI                                              |
| A push, pull request or pre-push range of more content-adding commits than the limit in `scripts/secret-scan/limits.env` | Refused: it cannot be verified there (see "Long ranges")                                  |
| The same, in the audit                                                                                           | The per-commit pass is skipped with a warning and a line in the step summary; the range scan still runs |
| gitleaks warnings that are not known to be benign for the pinned version                                         | Refused: only `leaks found: N` and git's two housekeeping lines are let through, as `scripts/secret-scan/benign-gitleaks-warnings.txt` lists them (derived from gitleaks v8.30.1 `cmd/root.go` and `sources/git.go`) |

### Auditing the whole history

A push or pull request scan reads only new commits, so older commits are read by an audit: `scan.sh audit` scans every commit of every branch and tag of the clone (CI's clone has no `refs/pull/*`, so commits that only a closed fork pull request holds are not reached), every annotated tag object and every ref name, with the same protections (the canonical config, no `gitleaks:allow`, no `.gitleaksignore`, what a diff does not show, the text outside diffs, decoding, refusals).

- In CI: copy `configs/workflows/secret-scan-audit-caller.yml` to `.github/workflows/secret-scan-audit.yml`. It runs the same reusable workflow on a schedule and on `workflow_dispatch`, and its checks (conformance, references) run as well.
- Locally: clone onsa at the SHA you pin, and run `bash <onsa>/scripts/secret-scan/scan.sh audit` from the repository root, with the pinned gitleaks on `PATH`.

The audit is not a gate: for a history of more content-adding commits than the limit in `limits.env` it skips the per-commit pass, with a warning and a line in the step summary, and still runs the range scan.

### Keeping the check from being removed

The workflow keeps a scan from being skipped by the files a commit changes. It cannot keep a commit from changing the workflow itself, and GitHub starts no run in some cases (a skip directive in a commit message, more than three tags pushed at once, below). The limits, and what to add outside the repository, as far as GitHub's documentation says:

- A required status check does not stop a job a conditional skips: GitHub's "Handling skipped but required checks" says that for a job skipped by a conditional, "the job reports Success". A caller job with `if: false` therefore satisfies a required check.
- A required status check does not stop `uses: ...@<sha>` being pointed at another commit (a rollback, an unreviewed branch, a commit of a fork), nor a pull request from a fork rewriting the workflow it runs. `secret-scan.yml` checks that the SHA a caller names for `secret-scan.yml` is the commit that is running, which catches a mistyped SHA; it does not defend against a caller that pins a commit of its choosing.
- GitHub starts no workflow run for a push or pull request whose commit message carries a skip directive: per GitHub's "Skipping workflow runs", `[skip ci]`, `[ci skip]`, `[no ci]`, `[skip actions]`, `[actions skip]`, and `skip-checks: true` as a trailer. pre-push refuses commits that carry one (`scripts/secret-scan/ci-skip-directives.txt`); a clone without the hook can still push one, and then no CI run starts.
- GitHub creates no push event "when more than three tags are pushed at once" (more than 5,000 branches likewise), per its "Events that trigger workflows". pre-push cannot enforce this: pre-commit hands a hook only the first ref of a push. Push at most three tags at a time.

Recommended additions, none of which this repository can switch on for you:

- A repository rule (ruleset) that requires the workflow to pass ("Require workflows to pass before merging"). GitHub announced it for organizations on GitHub Enterprise Cloud (github.blog/changelog/2023-10-11-requiring-workflows-with-repository-rules-is-generally-available); whether a personal account has it is unverified here. Without it, require the status check.
- CODEOWNERS on `.github/workflows/**`, `.pre-commit-config.yaml` and `.gitleaks.toml`, with "Require review from Code Owners" on the branch protection rule or ruleset (GitHub's "About code owners").
- GitHub secret scanning with push protection, an independent layer that reads the push on GitHub's side. Per GitHub's "About push protection", anyone with write access can bypass it by giving a reason unless bypass is delegated, and repository-level push protection requires GitHub Secret Protection to be enabled.

onsa's own pull request scan (`onsa-secret-scan.yml`) calls the reusable workflow by a local path (`./.github/workflows/secret-scan.yml`), which runs the version of the workflow and of `scripts/secret-scan/` that the pull request carries (unverified: GitHub does not state which commit a local call resolves to for a `pull_request` event; assume the pull request's). A pull request can therefore change the scan that scans it. CODEOWNERS on `.github/workflows/**` and `scripts/secret-scan/**`, with required code owner review, is what keeps that change reviewed.

### Adopting it in a repository

The pin is the full commit SHA of an onsa release, with the version tag of that release in the comment next to it.

1. Pick the onsa release to pin. Note its full 40-character commit SHA and its version tag.
2. Copy `configs/gitleaks/.gitleaks.toml` from that commit to the repository root as `.gitleaks.toml`, byte for byte. Do not edit it.
3. Copy one of the pre-commit templates to `.pre-commit-config.yaml`, by toolchain, and replace the placeholder `rev` of the onsa repository in it with the SHA from step 1 (every `rev` is a full SHA with its version in a `# frozen:` comment):

   | Template                                             | For                                                                                      |
   | ---------------------------------------------------- | ---------------------------------------------------------------------------------------- |
   | `configs/pre-commit/.pre-commit-config-js-ts.yaml`   | JavaScript / TypeScript repositories that use vitest                                     |
   | `configs/pre-commit/.pre-commit-config-python.yaml`  | Python repositories                                                                      |
   | `configs/pre-commit/.pre-commit-config-generic.yaml` | No JS/TS or Python toolchain (static sites, docs), and JS/TS repositories without vitest |

4. Install [gitleaks](https://github.com/gitleaks/gitleaks) on your `PATH` at the version the template's gitleaks hook pins, then run `pre-commit install`. The template's `default_install_hook_types` installs both the pre-commit and the pre-push hook.
5. Copy `configs/workflows/secret-scan-caller.yml` to `.github/workflows/secret-scan.yml` and replace the placeholder SHA and tag with the values from step 1. Keep the triggers a plain `push` and `pull_request`. The reference must stay pinned by full commit SHA, with the version tag in the trailing comment:

   ```yaml
   uses: nullvariant/onsa/.github/workflows/secret-scan.yml@<40-hex-sha> # v1.2.3
   ```

6. Copy `configs/workflows/secret-scan-audit-caller.yml` to `.github/workflows/secret-scan-audit.yml` and `configs/workflows/dependency-audit-caller.yml` to `.github/workflows/dependency-audit.yml`, with the same SHA and tag.
7. Remove every job whose purpose is a secret scan (a SAST job that includes a secrets ruleset is not one) and that runs directly, such as `gitleaks/gitleaks-action`, in `ci.yml`, `security.yml` or a file of its own: `secret-scan.yml` is the single entry point, and a second scan is a second thing to keep working. Delete the file if the scan is all it does; otherwise delete only that job. Keep the rest of the workflow. Note any repository secret only that job used (for example `GITLEAKS_LICENSE`) so it can be deleted, and update a required status check that named the removed job.
8. Add the outer layer (see above).

If the repository's `.gitignore` ignores names that contain `secret` (a pattern such as `*secret*`), it also ignores `.github/workflows/secret-scan.yml` and `secret-scan-audit.yml`, and `git add` refuses them. Add `!.github/workflows/secret-scan*.yml` after the last such pattern, with a comment saying why; the exception re-includes nothing else.

`secret-scan.yml` is the single entry point: `security.yml` (dependency review and Semgrep) does not scan for secrets.

### The checks that run with the scan

All run even when the scan failed, so every failure is reported at once, and none prints file content.

- **Conformance.** CI fails when the repository's `.gitleaks.toml` differs from onsa's `configs/gitleaks/.gitleaks.toml` at the pinned onsa commit. It prints the SHA-256 of both files. The scan itself always uses onsa's file from the pinned checkout, not the repository's copy, so a copy that was edited fails the conformance check but cannot weaken the scan. pre-push applies the same check to the `.gitleaks.toml` of the commit being pushed.
- **Callers.** CI fails when `.github/workflows/` lacks a copy of one of the `configs/workflows/*-caller.yml` templates of the pinned onsa commit, or a copy differs from its template in more than the pin. When a release of onsa distributes a new check, every repository that takes the release fails until it has the caller, so no repository can be left out unnoticed.
- **References.** CI reads two kinds of file, by different rules. In `.github/workflows/*.yml|yaml` and every `action.yml|yaml` of the repository (found with `git ls-files`), every line that names the onsa repository must be `@<40-hex-sha> # v<version>`; comment lines are not read. In `.pre-commit-config.yaml` the unit is the entry: a `- repo:` line (or a one-line flow entry `- {repo: ..., rev: ...}`) that names the onsa repository opens the onsa entry, and the `rev` lines inside it must be `rev: <40-hex-sha> # frozen: v<version>` (no space before the colon, no quotes around the key); the entry needs one and ends at the next list item at its depth or a shallower one, whatever that item starts with. A reference to `secret-scan.yml` and the `rev` of the onsa entry must also be the commit the running `secret-scan.yml` was pinned to. The check reads the text of each line; it does not parse YAML (no YAML tool is assumed to be installed). This check catches the common mistakes (a tag, a branch, a missing rev, a mistyped or another SHA). It reads the text of each line and does not parse YAML (no YAML tool is assumed to be installed), and it does not try to stop a deliberate evasion by YAML spelling (an alias, an anchor, a tag on a key, a quoted key, a name written with escapes such as `\x61`, a flow mapping that spans lines): those are not judged. Beyond the rules above it fails on any line of a workflow or an action that names the onsa repository without the pinned form (so a `uses:` over several lines is caught too), and in `.pre-commit-config.yaml` on a line that names the onsa repository and is neither a `- repo:` line nor a one-line flow entry (a `repo:` that follows its `rev:`, say), because its `rev` cannot be told from the lines, and on a merge key (`<<:`) inside the onsa entry.

### Bumping

Update the pin and the config together, in one commit:

1. Update the SHA and tag in every caller of onsa in `.github/workflows/` (copy the callers the new release adds), and the `rev` of the onsa repository in `.pre-commit-config.yaml`. The reference check fails unless they are the same commit.
2. Re-copy `configs/gitleaks/.gitleaks.toml` from the new commit to `.gitleaks.toml`.
3. Update the `rev` of the gitleaks hook in `.pre-commit-config.yaml` to the template of the new commit, and update the gitleaks on your `PATH` if the pinned version changed.

If the config changed between the old and the new commit and only the SHA is bumped, the conformance check fails until the copy is refreshed. Renovate bumps the SHA, not the copy: refresh the copy by hand in that pull request.

### Migrating from an `[extend] useDefault = true` config

In this order:

1. Remove every `.gitleaksignore` and every `gitleaks:allow` comment. The scan refuses a `.gitleaksignore` and ignores the comments, so findings they hid appear in the next steps.
2. Replace the repository's `.gitleaks.toml` with the byte copy of onsa's file (step 2 of adopting). A config that extends the default config inherits its path allowlist, which hides secrets in lockfiles, images, `node_modules/` and similar paths. Custom rules the repository added to its own config do not survive the replacement; propose them to onsa if they are worth keeping.
3. Audit the whole history with the new config, locally or with the audit workflow, and resolve what it reports (rotate real secrets; fix or remove the files of placeholders). The new config reads paths and content the old one skipped, so old history can hold findings the old config never showed. CI and pre-push scan only new commits, so they do not fail on those findings; the audit does.
4. Replace tag-only references to onsa's workflows with SHA references that carry the tag in a comment.
5. Remove the `enable-gitleaks` input from callers of `security.yml`; it no longer scans for secrets.
6. Add the callers, the templates and the outer layer (see above), and remove the jobs that run a secret scan directly (step 7 of adopting).

### Reusable security workflow

`.github/workflows/security.yml` bundles dependency review and Semgrep. It does not scan for secrets; use `secret-scan.yml`.

## Dependency audit

`.github/workflows/dependency-audit.yml` audits every dependency a repository declares for known vulnerabilities. Every repository calls it with the same file, `configs/workflows/dependency-audit-caller.yml`, whatever its language; one that declares no dependency passes.

- **What fails it.** A vulnerability of any severity; a `package.json` or `pyproject.toml` that declares dependencies without a `pnpm-lock.yaml` or `pylock.toml` that locks them; a lockfile or requirements file of another tool, which would otherwise go unaudited.
- **An audit that could not be completed fails too** (status 2): an unreachable registry is not the same as no vulnerability.
- **Nothing of the repository can weaken it.** Only the lockfiles are read, nothing is installed, and the repository's `packageManager`, `.npmrc` and `auditConfig` are not used. The tool versions are fixed in the workflow and in onsa's `package.json`.
- **No exceptions yet.** A vulnerability without a fixed version keeps the audit red until the dependency is replaced or a fix is published.

A repository that takes it removes its own `pnpm audit` and `pip-audit` jobs.

## Dependency update bots

Dependabot and Renovate open pull requests only for known-vulnerability fixes, plus one exception: Renovate also opens pull requests for new versions of onsa (the reusable workflow and the `@nullvariant/onsa-*` packages). A new version of anything else is not a reason to open a pull request.

| File                                | Goes to                      | What it does                                                                                                   |
| ----------------------------------- | ---------------------------- | -------------------------------------------------------------------------------------------------------------- |
| `configs/dependabot/dependabot.yml` | `.github/dependabot.yml`     | Turns off Dependabot's version updates. Security updates, which have their own limit, are not affected          |
| `configs/renovate/renovate.json`    | `renovate.json`              | Security fixes only, plus onsa. Merges a fix without a person only where the rules below allow it             |

### What the rules allow to merge without a person

A pull request is merged without a person only when all of these hold, and only after its checks pass:

- It is a vulnerability fix of a patch or minor version of a dependency at version 1.0 or later (not 0.x, whose releases promise no compatibility even for a patch), or a patch of an `@nullvariant/onsa-*` package.
- The tool is not one that is locked to a minor version (`mypy`, `ruff`, `uv` and `pip-audit` in the template), because a minor release of such a tool can add an error that fails CI.
- It does not change a workflow or the version of a reusable workflow or Action. The onsa reusable workflow is one of these, so an onsa update that touches it is always reviewed.

Everything else (a major version, a 0.x version, an onsa minor or major, anything that touches a workflow) is left to the owner. Dependabot's pull requests are never merged automatically; Renovate's matching pull request is the one that is.

The vulnerability-fix rules do not wait for the release age, because the hole stays open while waiting. A new onsa version waits 7 days, and a version whose publish date Renovate cannot read is not taken (`minimumReleaseAgeBehaviour: timestamp-required`). Every rule that names packages also states the 7 days itself, because Semgrep's `package_managers` rule asks for it in each such rule; for a vulnerability fix, the wait is replaced by the default of Renovate's `vulnerabilityAlerts` option, which sets `minimumReleaseAge` to `null` ([Renovate: options source](https://github.com/renovatebot/renovate/blob/main/lib/config/options/index.ts)).

### Fixes younger than pnpm's own wait

pnpm refuses a version younger than the `minimumReleaseAge` of `pnpm-workspace.yaml`, so a vulnerability fix published within the last 7 days would fail its pull request. The template sets `toolSettings.pnpmMinimumReleaseAgeExcludeSecurityUpdates`, which makes Renovate add the fixed version to `minimumReleaseAgeExclude` in `pnpm-workspace.yaml` ([Renovate: option](https://docs.renovatebot.com/configuration-options/#toolsettingspnpmminimumreleaseageexcludesecurityupdates)). The entry is the package name and the exact version, `name@1.2.3` (Renovate's `lib/modules/manager/npm/artifacts.ts`), never the name alone, so later versions of that package still wait; pnpm accepts exact versions there from 10.19.0. Renovate does this only when `pnpm-workspace.yaml` sets `minimumReleaseAge`. An entry stays in the file until someone removes it; this README does not claim that Renovate removes it.

### Adopting them in a repository

1. Copy `configs/dependabot/dependabot.yml` to `.github/dependabot.yml`. Delete the blocks of the ecosystems the repository does not use, and keep every other line: `open-pull-requests-limit: 0` is what turns the version updates off, and `cooldown` stays at 7 days. For a monorepo, replace `directory` of a block with `directories` (it accepts globs, such as `"/packages/*"`). For Python, use `package-ecosystem: "uv"` instead of `"pip"` when the repository has a `uv.lock`.
2. Copy `configs/renovate/renovate.json` to `renovate.json`. Keep every rule, including those for tools the repository does not use yet: a rule for an absent tool does nothing, while a missing one lets the tool's first update through (the minor-lock rule when Python is added later, the onsa-package rules when an onsa package is added later). Do not reorder the rules: the last rule that matches wins, and the rule that bars merging a workflow change must stay last.
3. Delete every rule that has `"automerge": true` if the pull request's checks do not yet cover lint, test, build and the dependency audit, and put the rules back when they do. Renovate merges a pull request once its checks are green (`ignoreTests` stays `false`, so it never ignores them, and `platformAutomerge` stays `false`, so Renovate itself merges rather than GitHub's auto-merge, which the repository may not offer); with no checks there is nothing that holds the merge back ([Renovate: automerge](https://docs.renovatebot.com/configuration-options/#automerge) warns that platform automerge can merge a pull request with failing tests when no status check is selected).
4. Settings that are not in the files and must be on: the dependency graph, Dependabot alerts and Dependabot security updates (Renovate reads the alerts to know which fixes to open; [Renovate: vulnerabilityAlerts](https://docs.renovatebot.com/configuration-options/#vulnerabilityalerts)); the repository's checks as required status checks of the default branch, so that nothing is merged before they pass.

### Merging them into an existing config

Replace, do not add to: an existing `extends` (`config:recommended`, for example), grouping rules and automerge rules for ordinary updates are what produce "because a newer version exists" pull requests, so they go. Keep only what a repository genuinely needs:

- The ecosystems and directories of its own manifests in `dependabot.yml`.
- A rule that names a package for a reason that still holds after the change (a group that must move together, say).
- A restriction on a package (`ignore` in Dependabot, `ignoreDeps` or `allowedVersions` in Renovate) also keeps a vulnerability fix for that package from arriving: Dependabot's options reference marks `ignore` as applying to security updates too. Keep one only if you can say why the hole it hides does not reach the repository, and write that reason next to it.

Another bot (a merge service that merges Dependabot or Renovate pull requests by author) defeats the table above, because it merges whatever the author sent. Remove its rules for those authors.

### Checking that it works

A trial is the only proof; the files cannot show how a bot behaves on a real alert. After adopting:

- No pull request appears for a version that is merely new, and a vulnerability fix appears for an alert (Dependabot's and Renovate's).
- A trial onsa update from a pinned older version produces one pull request that moves both the workflow reference and the `rev` of the onsa entry in `.pre-commit-config.yaml`, and it is not merged without a person.
- Renovate can read the versions and publish dates of the onsa packages from GitHub Packages; if it cannot, `timestamp-required` means no onsa package update is raised.
