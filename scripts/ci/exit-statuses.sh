#!/usr/bin/env bash
# The exit statuses of every script of onsa that checks something. Sourced, never run.
#   0  the check passed
#   1  it found something: a secret, a difference in the repository being checked
#   2  it could not run or could not pass: a bad argument, an input of onsa's own that is missing
#      or unreadable, a missing tool, content it cannot read
readonly EXIT_FINDINGS=1
readonly EXIT_REFUSED=2
