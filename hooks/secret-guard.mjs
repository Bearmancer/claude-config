#!/usr/bin/env bun
// secret-guard: PreToolUse hook whose only goal is to never print secret values.
//
// Reads the PreToolUse JSON on stdin. Prints a deny JSON to refuse the call, prints nothing to allow.
//
//  - Edit/Write/MultiEdit/NotebookEdit: allowed (writing prints nothing).
// Every deny reason says "do not print secret values". Some also name an allowed way: for example, refusing a registry
// read of the environment says how to read PATH, and refusing a secret variable says how to check whether it is set.
//
// KNOWN LIMITS (casual/accidental leaks only, not a security boundary):
//  - base64 or otherwise obfuscated commands, names built from strings, dynamic var names.
//  - a script file that prints the environment or reads the secrets file, then is run.
//  - readers fed by another command (ls ... | xargs cat), globs/vars that expand to the secrets path.
//  - quoted/heredoc text is only approximated; an assignment "X=" anywhere in the command whitelists $X.
//  - the %NAME% check needs 3+ name chars to avoid date/format strings.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { envCheck } from "./secret-guard/env-guard.mjs";
import { fileCheck } from "./secret-guard/file-guard.mjs";
import { loginCheck } from "./secret-guard/login-guard.mjs";
import { guardGrep, guardRead } from "./secret-guard/read-guard.mjs";
import { allow } from "./secret-guard/verdict.mjs";

function guardShell(cmd, tool, cwd) {
	if (!cmd) return allow();
	return envCheck(cmd, tool) ?? fileCheck(cmd, tool, cwd) ?? loginCheck(cmd, tool) ?? allow();
}

function decide(input) {
	const tool = input?.tool_name;
	const ti = input?.tool_input || {};
	const cwd = input?.cwd;
	switch (tool) {
		case "Read":
			return guardRead(ti.file_path ?? ti.path, cwd);
		case "Grep":
			return guardGrep(ti, cwd);
		case "Bash":
		case "PowerShell":
			return guardShell(ti.command, tool, cwd);
		case "mcp__terminal__run_in_terminal":
			return guardShell(ti.command, process.platform === "win32" ? "PowerShell" : "Bash", ti.cwd ?? cwd);
		default:
			return allow();
	}
}

function emitDeny(reason) {
	process.stdout.write(
		JSON.stringify({
			hookSpecificOutput: {
				hookEventName: "PreToolUse",
				permissionDecision: "deny",
				permissionDecisionReason: reason,
			},
		}),
	);
}

function main() {
	let raw = "";
	try {
		raw = fs.readFileSync(0, "utf8");
		const d = decide(JSON.parse(raw));
		if (d.decision === "deny") emitDeny(d.reason);
	} catch {
		if (/\.secrets|\benv\b|environ|printenv|\$env:|process\.env/i.test(raw)) {
			emitDeny(
				"secret-guard could not evaluate this call and it mentions the secrets dir or environment; refusing (fail closed): do not print secret values.",
			);
		}
	}
}

if (
	process.argv[1]
	&& path.resolve(process.argv[1]).toLowerCase() === path.resolve(fileURLToPath(import.meta.url)).toLowerCase()
) main();
