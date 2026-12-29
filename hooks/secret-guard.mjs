#!/usr/bin/env bun
// secret-guard: PreToolUse hook whose only goal is to never print secret values.
//
// Reads the PreToolUse JSON on stdin. Prints a deny JSON to refuse the call, prints nothing to allow.
//
// Secrets dir (~/.secrets):
//  - Read of a file under it: denied; the reason carries a redacted view (key names, <set>/<empty>).
//  - Grep: denied only when the search reaches the dir (path inside it, or an ancestor) AND
//    output_mode is "content". files_with_matches and count print no values and are allowed.
//  - Edit/Write/MultiEdit/NotebookEdit: allowed (writing prints nothing).
//  - Bash/PowerShell (block-only; anything else that merely mentions .secrets is allowed):
//      * readers on a secrets path: cat type more less head tail Get-Content gc grep egrep fgrep rg
//        findstr Select-String sls base64 xxd od Format-Hex strings; sed/awk without in-place (-i);
//        source or "." of the file when another statement prints (echo printf env set ...).
//      * script engines (python node deno bun pwsh powershell ruby perl) whose code has the secrets
//        path together with open/read/readFileSync/Get-Content/ReadAllText; bash/sh -c is re-checked.
//      * copy/move OUT: cp copy Copy-Item cpi mv move Move-Item mi robocopy xcopy whose source is in
//        the secrets dir and destination is outside it (copies inside the dir are allowed).
//
// Env vars (Bash/PowerShell): dumps (env, printenv, set, export -p, declare -x, Get-ChildItem env:,
// GetEnvironmentVariables(), whole process.env / os.environ, `env > file`) are denied, because they print values.
// A dump is allowed only when the whole command provably prints names only: `Get-ChildItem env: | Select-Object
// -ExpandProperty Name`, `(Get-ChildItem env:).Name`, `gci env: | % Name`, `[Environment]::GetEnvironmentVariables().Keys`,
// `env | cut -d= -f1`, `printenv | cut -d= -f1`, `env | sed 's/=.*//'`, `compgen -e` (each optionally `| sort`).
// The Get-ChildItem forms also take one filter on the name: `Get-ChildItem env: | ? Name -match 'proxy' | % Name`.
// Named access is a DENYLIST: reading a var is allowed unless its name looks like a secret: a token of the name
// (split on _ - . and camelCase) is KEY(S), APIKEY, TOKEN(S), SECRET(S), PASSWORD, PASSWD, PASS, CREDENTIAL(S), AUTH,
// AUTHORIZATION, COOKIE(S) or PAT, or the whole name ends with KEY, TOKEN, SECRET, PASSWORD, PASSWD, COOKIE, CREDENTIALS
// (MY_API_KEY, GITHUB_TOKEN, DB_PASSWORD, githubToken blocked; PATH, PSModulePath, GIT_AUTHOR_NAME allowed).
// In Bash only, $X/${X} is judged unless X is assigned in the same command. PowerShell plain $x is a local variable and ignored; in a Bash command that runs
// powershell/pwsh, the code's own foreach/assigned $x are locals too.
// Writes and deletes are allowed: `$env:X = ...` only when it starts a statement outside a string (any other
// $env:X is judged, so `echo $env:X = 1` and "k=$env:X=1" are denied), SetEnvironmentVariable,
// Remove-Item env:X, unset, reg delete, Test-Path env:X. A GetEnvironmentVariable('X') call is allowed
// only as a boolean existence check: `$null -eq|-ne <call>`, `<call> -eq|-ne $null` (left edge at a
// statement, paren or -and/-or/-not), `[bool]<call>`, `[string]::IsNullOrEmpty(<call>)`. Any other use of
// the call (echo, Out-String, `$x = <call>; echo $x`) is judged as a read.
// Registry reads of the user/system environment are denied: reg query|export|save, Get-ItemProperty(Value),
// (Get-Item ...).GetValue(...), [Registry]::GetValue(...), OpenSubKey('Environment')...GetValue(...)
// (names only, (Get-Item HKCU:\Environment).Property, stays allowed).
// Every deny reason says "do not print secret values".
//
// Test-only override: SECRET_GUARD_DIR replaces the secrets dir.
//
// KNOWN LIMITS (casual/accidental leaks only, not a security boundary):
//  - base64 or otherwise obfuscated commands, names built from strings, dynamic var names.
//  - a script file that prints the environment or reads the secrets file, then is run.
//  - readers fed by another command (ls ... | xargs cat), globs/vars that expand to the secrets path.
//  - quoted/heredoc text is only approximated; an assignment "X=" anywhere in the command whitelists $X.
//  - the %NAME% check needs 3+ name chars to avoid date/format strings.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HOME = os.homedir().replace(/\\/g, "/").toLowerCase();
// Env var names are judged by a denylist: a name is secret when one of its tokens (split on _ - . and camelCase)
// is a secret word, or the whole name ends with one. Token-based, so PATH, PSModulePath, GIT_AUTHOR_NAME stay readable.
const SECRET_TOKENS = new Set([
	"key",
	"keys",
	"apikey",
	"token",
	"tokens",
	"secret",
	"secrets",
	"password",
	"passwd",
	"pass",
	"credential",
	"credentials",
	"auth",
	"authorization",
	"cookie",
	"cookies",
	"pat",
]);
const SECRET_SUFFIX = /(?:key|token|secret|password|passwd|cookie|credentials)$/;
function isSecretName(name) {
	const n = String(name).replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
		.toLowerCase();
	return n.split(/[_\-.]+/).some((t) => SECRET_TOKENS.has(t)) || SECRET_SUFFIX.test(String(name).toLowerCase());
}

// Whole-command names-only listings of the environment: the output holds variable names, never values.
// Anchored on the entire command (an extra segment, redirect or tee makes it a dump again).
const LIST_ENV = String.raw`(?:get-childitem|gci|ls|dir)\s+env:[\\/]?`;
// Optional filter on the variable name, on one line: after a line break, "? Name" alone would pass every entry through,
// as a bare "select" does, so select keeps its arguments on its own line too.
// The text is a plain literal: no expansion, and no curly quotes, which also end a PowerShell string. A match pattern takes
// no brackets or quantifiers, so it is always valid: the error for an invalid one can print the entry with its value.
const NAME_TEST = String
	.raw`name[ \t]+-[ic]?(?:(?:not)?match[ \t]+(?:'[\w .^$|-]*'|"[\w .^|-]*"|\w+)|(?:(?:not)?like|eq|ne)[ \t]+(?:'[\w .*?-]*'|"[\w .*?-]*"|\w+))`;
const NAME_FILTER = String
	.raw`(?:[ \t]*\|[ \t]*(?:\?|where(?:-object)?)[ \t]+(?:${NAME_TEST}|\{[ \t]*\$_\.${NAME_TEST}[ \t]*\}))?`;
const SORT_TAIL = String.raw`(?:\s*\|\s*sort(?:-object)?(?:\s+-u(?:nique)?)?)?`;
const GEVS_KEYS = String
	.raw`\[(?:system\.)?environment\]::getenvironmentvariables\(\s*(?:['"](?:process|user|machine)['"])?\s*\)\.keys`;
const NAMES_ONLY = [
	new RegExp(
		String
			.raw`^${LIST_ENV}${NAME_FILTER}\s*\|\s*select(?:-object)?[ \t]+-(?:expandproperty|expand)[ \t]+name${SORT_TAIL}$`,
		"i",
	),
	new RegExp(String.raw`^\(\s*${LIST_ENV}${NAME_FILTER}\s*\)\.name${SORT_TAIL}$`, "i"),
	new RegExp(
		String.raw`^${LIST_ENV}${NAME_FILTER}\s*\|\s*(?:%|foreach-object)\s+(?:-membername\s+)?name${SORT_TAIL}$`,
		"i",
	),
	new RegExp(String.raw`^${GEVS_KEYS}${SORT_TAIL}$`, "i"),
	new RegExp(String.raw`^(?:env|printenv)\s*\|\s*cut\s+-d\s*['"]?=['"]?\s+-f\s*1${SORT_TAIL}$`, "i"),
	new RegExp(String.raw`^(?:env|printenv)\s*\|\s*sed\s+(?:-e\s+)?(['"])s/=\.\*//\1${SORT_TAIL}$`, "i"),
	new RegExp(String.raw`^compgen\s+-e${SORT_TAIL}$`, "i"),
];

const normSlash = (s) => String(s).replace(/\\/g, "/").toLowerCase();

function expand(text) {
	let s = normSlash(text);
	s = s.replace(/\$\{?env:(?:userprofile|home)\}?|%userprofile%|\$\{home\}|\$home(?![\w])/g, HOME);
	s = s.replace(/(^|[^a-z0-9])\/(?:mnt\/)?c\/users\//g, "$1c:/users/");
	s = s.replace(/(^|[\s"'=(:])~(?=\/|$|[\s"'])/g, "$1" + HOME);
	return s;
}

function secretsDirs() {
	const o = process.env.SECRET_GUARD_DIR;
	if (o) return [normSlash(o).replace(/\/+$/, "")];
	return [HOME + "/.secrets"];
}

function resolvePath(p, cwd) {
	let s = expand(p || "");
	if (!/^[a-z]:\//.test(s) && !s.startsWith("/") && cwd) s = expand(cwd) + "/" + s;
	return path.posix.normalize(s).replace(/\/+$/, "");
}

const under = (p, d) => p === d || p.startsWith(d + "/");
const isUnderSecrets = (p) => secretsDirs().some((d) => under(p, d));
const isAncestor = (p, d) => d.startsWith(p + "/");

function mentions(text) {
	const s = expand(text);
	return s.includes(".secrets") || secretsDirs().some((d) => s.includes(d));
}

const ENV_NAME =
	/(?<!process|meta|\bbun|\bdeno)\.env(?:rc)?(?![\w.-]{0,100}\.(?:example|sample|template)\b)(?![\w\\/-])|\.git-credentials(?![\w\\/-])/gi;
const SOURCE_NAME = /(?<=[\w*-])\.env(?:\.[\w-]{1,40}){0,4}\.(?:[cm]?[jt]sx?|py|go|rs|rb|java|kt|cs)(?![\w.:-])/gi;
function isSecretFile(p) {
	const name = path.posix.basename(normSlash(p)).replace(SOURCE_NAME, "");
	if (/\.git-credentials(?:[.:]|$)/.test(name)) return true;
	return /\.env(?:rc)?(?:[.:]|$)/.test(name) && !/\.(?:example|sample|template)$/.test(name);
}

export function redact(text) {
	return String(text)
		.split(/\r?\n/)
		.map((line) => {
			const bare = /^[^=]*=(?:=|\s*$)/.test(line)
				&& !/^\s*(?:export\s+)?[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+=\s*$/.test(line);
			if (bare || /^\s*#/.test(line)) return "<redacted line>";
			if (/^\s*$/.test(line) || /^\s*#/.test(line) || /^\s*\[[^\]]*\]\s*$/.test(line)) return line;
			const m = line.match(/^(\s*(?:export\s+)?[A-Za-z0-9_.-]+\s*=)(.*)$/);
			if (m) {
				const v = m[2].trim().replace(/^(['"])(.*)\1$/, "$2").trim();
				return m[1] + (v === "" || v === "<>" ? "<empty>" : "<set>");
			}
			return "<redacted line>";
		})
		.join("\n");
}

const allow = () => ({ decision: "allow" });
const deny = (reason) => ({ decision: "deny", reason });

function guardRead(p, cwd) {
	if (!p) return allow();
	const r = resolvePath(p, cwd);
	if (!isUnderSecrets(r) && !isSecretFile(r)) return allow();
	let content;
	try {
		const real = fs.existsSync(p) ? p : r;
		if (fs.statSync(real).isDirectory()) {
			return deny(
				"That is the secrets directory: do not print secret values. List it with ls/dir; read a file with Read for a redacted view.",
			);
		}
		content = fs.readFileSync(real, "utf8");
	} catch {
		return deny("Secrets file not found or unreadable (do not print secret values): " + p);
	}
	return deny(
		"Reading the secrets dir is blocked (do not print secret values); here is the redacted view of " + p
			+ " (values hidden: <set> / <empty>):\n"
			+ redact(content),
	);
}

function guardGrep(ti, cwd) {
	if (ti.output_mode !== "content") return allow();
	const p = ti.path || cwd;
	if (p) {
		const r = resolvePath(p, cwd);
		if (isUnderSecrets(r) || secretsDirs().some((d) => isAncestor(r, d))) {
			return deny(
				"Grep in content mode would print lines from the secrets dir: do not print secret values. Use files_with_matches/count, or narrow path to your project directory.",
			);
		}
	}
	const glob = String(ti.glob ?? "").replace(SOURCE_NAME, "");
	if (
		isSecretFile(String(ti.path ?? ""))
		|| (!glob.startsWith("!")
			&& /\.env(?:rc)?\b(?!\.(?:example|sample|template))|\{[^{}]*\benv(?:rc)?\b|\.git-credentials/i.test(glob))
	) {
		return deny("Grep in content mode would print lines from an env file: do not print secret values.");
	}
	return allow();
}

// ---------- shell checks ----------

const NOT_ALLOWED = (name) =>
	deny(
		"Reading env var \"" + name
			+ "\" is blocked: its name looks like a secret, key or credential (KEY, TOKEN, SECRET, PASSWORD, PASS, CREDENTIAL, AUTH, COOKIE, PAT, e.g. MY_API_KEY, GITHUB_TOKEN, DB_PASSWORD): do not print secret values. Other vars may be read by name; setting, deleting and true/false existence checks are allowed. Ask the owner.",
	);
const DUMP = deny(
	"Dumping the environment is blocked because it would print secret values: do not print secret values. List names only, as its own command with nothing else in the call, e.g. `Get-ChildItem env: | Select-Object -ExpandProperty Name`, `Get-ChildItem env: | ? Name -match 'proxy' | % Name`, `[Environment]::GetEnvironmentVariables().Keys`, `env | cut -d= -f1`, `compgen -e`; or read one non-secret var by name (PATH, PSModulePath, USERNAME).",
);
const REG_ENV = deny(
	"Reading the user environment from the registry is blocked: do not print secret values. List names with (Get-Item HKCU:\\Environment).Property; delete or set with reg delete / SetEnvironmentVariable.",
);
const HK_ENV = String
	.raw`(?:HK(?:CU|EY_CURRENT_USER):?[\\/]*|HK(?:LM|EY_LOCAL_MACHINE)\b[^;&|\n]*?Session Manager[\\/]+)Environment\b`;
const REG_ENV_READ = [
	new RegExp(String.raw`\breg(?:\.exe)?\s+(?:query|export|save)\b[^;&|\n]*\b${HK_ENV}`, "i"),
	new RegExp(String.raw`\b(?:get-itemproperty(?:value)?|gp|gpv)\b[^;&|\n]*\b${HK_ENV}`, "i"),
	new RegExp(
		String.raw`\b(?:get-item|gi)\b[^;\n]*\b${HK_ENV}[^;\n]*\|\s*(?:get-itemproperty(?:value)?|gp|gpv)\b`,
		"i",
	),
	new RegExp(String.raw`Registry\]::GetValue\s*\([^)]*?\b${HK_ENV}`, "i"),
	new RegExp(String.raw`\b${HK_ENV}[\s\S]*\.\s*GetValue\s*\(`, "i"),
	new RegExp(String.raw`OpenSubKey\s*\(\s*['"]Environment\b[\s\S]*\bGetValue\s*\(`, "i"),
];
const GEV_CALL = String
	.raw`(?:\[(?:System\.)?Environment\]::)?GetEnvironmentVariable\s*\(\s*(?:'[^']*'|"[^"]*")\s*(?:,\s*[^()]*)?\)`;
// A newline starts a new statement only when the previous line does not continue (trailing backtick, comma or operator).
const NL_STMT = String.raw`(?<![\`,|+*/=&-][ \t]*)\n`;
// Existence checks whose result is a boolean: the value cannot reach output. Removed before the named-read scan.
// The "call -ne $null" form needs a statement/paren/logical-operator boundary on its left (a comma list would make it an array).
// [bool]<call> must end the expression (no pipe or member access after it), and stays on one line.
const GEV_BOOL = [
	new RegExp(
		String
			.raw`(?<=^|[;({!]|${NL_STMT}|\b-(?:not|and|or|xor))\s*(?:\\?\$null\s+-(?:ne|eq)\s+${GEV_CALL}|${GEV_CALL}\s+-(?:ne|eq)\s+\\?\$null\b)`,
		"gi",
	),
	new RegExp(
		String.raw`\[bool\][ \t]*\(?[ \t]*${GEV_CALL}(?=[ \t]*\)?[ \t]*(?:$|[;\n)}{]|-(?:and|or|xor|eq|ne)\b))`,
		"gi",
	),
	new RegExp(String.raw`\[(?:System\.)?string\]::IsNullOr(?:Empty|WhiteSpace)\s*\(\s*${GEV_CALL}\s*\)`, "gi"),
];
const stripBoolChecks = (s) => GEV_BOOL.reduce((t, re) => t.replace(re, " "), s);

// state of index idx of s: inside an open '...' or "..." string; inside an @{ ... } hashtable (a key there is printed)
function scanTo(s, idx) {
	let q = null;
	const braces = [];
	for (let i = 0; i < idx; i++) {
		const c = s[i];
		if (q) {
			if (q === "\"" && (c === "`" || c === "\\")) i++;
			else if (c === q) q = null;
		} else if (c === "\"" || c === "'") q = c;
		else if (c === "{") braces.push(s[i - 1] === "@");
		else if (c === "}") braces.pop();
	}
	return { quoted: q !== null, hash: braces.includes(true) };
}

function statementsView(cmd) {
	return cmd
		.replace(/<<-?\s*['"]?(\w+)['"]?[^\n]*\n[\s\S]*?\n\s*\1(?=\s|$)/g, "")
		.replace(/"[^"]*"|'[^']*'/g, "Q");
}

function bashView(cmd) {
	const s = cmd.replace(/<<-?\s*(['"])(\w+)\1[^\n]*\n[\s\S]*?\n\s*\2(?=\s|$)/g, "");
	let out = "";
	let q = null;
	for (let i = 0; i < s.length; i++) {
		const c = s[i];
		if (q === "'") {
			if (c === "'") q = null;
			continue;
		}
		if (q === "\"") {
			if (c === "\\") {
				out += c + (s[i + 1] ?? "");
				i++;
				continue;
			}
			if (c === "\"") q = null;
			out += c;
			continue;
		}
		if (c === "\\") {
			out += c + (s[i + 1] ?? "");
			i++;
			continue;
		}
		if (c === "'") {
			q = "'";
			continue;
		}
		if (c === "\"") q = "\"";
		out += c;
	}
	return out;
}

const WRAPPER =
	/^(?:(?:\S*[\\/])?(?:sudo|doas|command(?!\s+-[vV])|builtin|exec|nohup|setsid|time|nice|ionice|stdbuf|timeout|chronic|unbuffer|env)(?:\.exe)?\s+(?:(?:-\S+|\d+[smhd]?|[A-Za-z_]\w*=\S*)\s+)*)+(?=[^\s\d<>&-])/i;
const POSIX_SHELL = /^(?:\S*[\\/])?(?:bash|sh|zsh|dash)(?:\.exe)?$/i;
const STRING_SHELL = /^(?:\S*[\\/])?(?:bash|sh|zsh|dash|cmd|pwsh|powershell)(?:\.exe)?$/i;
function withInner(cmd, shells = STRING_SHELL, depth = 0) {
	if (depth > 2) return [cmd];
	const inner = splitSegments(cmd).flatMap((seg) => {
		const toks = tokenize(seg.replace(WRAPPER, ""));
		if (!shells.test(toks[0] ?? "")) return [];
		const k = toks.findIndex((t) => /^(?:-[a-z]*c|-command|\/{1,2}c)$/i.test(t));
		return k > 0 && toks[k + 1] ? withInner(toks.slice(k + 1).join(" "), shells, depth + 1) : [];
	});
	return [cmd, ...inner];
}

function envCheck(cmd, tool) {
	if (NAMES_ONLY.some((re) => re.test(cmd.trim()))) return null;
	// (a) dump forms
	for (const raw of withInner(cmd).flatMap((c) => statementsView(c).split(/[;&|\n(){}`]+/))) {
		const s = raw.trim().replace(/^(?:(?:then|do|else|elif|if|while|until|time|sudo|!)\s+)+/i, "").replace(
			WRAPPER,
			"",
		);
		if (/^(?:\S*[\\/])?(?:env|printenv)(?:\.exe)?(?:\s+-\S+)*(?:\s*(?:\d?>>?|&>)\s*\S+)*$/i.test(s)) return DUMP;
		if (
			/^set$/i.test(s) || /^export(?:\s+-p)?$/i.test(s) || /^(?:declare|typeset)(?:\s+-(?:x|xp|px|p))?$/i.test(s)
		) return DUMP;
		const pe = s.match(/^(?:\S*[\\/])?printenv(?:\.exe)?\s+(.+)$/i);
		if (pe) {
			for (const a of pe[1].split(/\s+/)) {
				if (a.startsWith("-")) continue;
				if (isSecretName(a.replace(/^["']|["']$/g, ""))) return NOT_ALLOWED(a);
			}
		}
	}
	if (/(?:^|[;&|\n]\s*)jq(?:\.exe)?(?:\s+-\S+)*\s+["']?(?:env|\$ENV)(?![\w.[]|\s*\|\s*keys)/.test(cmd)) return DUMP;
	if (/GetEnvironmentVariables\s*\(/i.test(cmd)) return DUMP;
	if (/process\.env(?!\s*\.\s*[A-Za-z_]|\s*\[\s*['"`])/.test(cmd)) return DUMP;
	if (/os\.environ(?!\s*\[\s*['"]|\s*\.get\s*\(\s*['"])/.test(cmd)) return DUMP;
	if (/os\.getenv\s*\(\s*(?!['"])/.test(cmd)) return DUMP;
	if (/GetEnvironmentVariable\s*\(\s*(?!['"])/i.test(cmd)) return DUMP;
	if (/\$\{!/.test(cmd)) return DUMP;
	if (/\$\{?env:[*?]/i.test(cmd)) return DUMP;

	// PowerShell env: provider paths
	for (
		const m of cmd.matchAll(
			/\b(?:get-childitem|gci|ls|dir|get-item|gi|get-content|gc|cat|type|cd|set-location|sl|push-location|pushd)\s+(?:-(?:path|literalpath)\s+)?['"]?env:[\\/]?([\w*?]*)/gi,
		)
	) {
		if (!m[1] || /[*?]/.test(m[1])) return DUMP;
		if (isSecretName(m[1])) return NOT_ALLOWED(m[1]);
	}

	// registry reads of the user environment
	if (REG_ENV_READ.some((re) => re.test(cmd))) return REG_ENV;

	// (b) named access. Writes ($env:X = ...) and true/false existence checks are not reads.
	const named = [];
	// an assignment only counts when `$env:X =` starts a statement outside any string; `echo $env:X = 1` and "$env:X=1" print X
	const assignAt = new Set();
	for (
		const m of cmd.matchAll(
			new RegExp(String.raw`(?:^|[;{(]|${NL_STMT})\s*\$\{?env:[A-Za-z_]\w*\}?\s*=(?!=)`, "gi"),
		)
	) assignAt.add(m.index + m[0].indexOf("$"));
	for (const m of cmd.matchAll(/\$\{?env:([A-Za-z_]\w*)\}?/gi)) {
		if (!assignAt.has(m.index)) {
			named.push(m[1]);
			continue;
		}
		const st = scanTo(cmd, m.index);
		if (st.quoted || st.hash) named.push(m[1]);
	}
	for (const m of cmd.matchAll(/%([A-Za-z_][A-Za-z0-9_]{2,})%/g)) named.push(m[1]);
	for (const m of stripBoolChecks(cmd).matchAll(/GetEnvironmentVariable\s*\(\s*['"]([^'"]+)['"]/gi)) named.push(m[1]);
	for (const m of cmd.matchAll(/process\.env\s*\.\s*([A-Za-z_]\w*)/g)) named.push(m[1]);
	for (const m of cmd.matchAll(/process\.env\s*\[\s*['"`]([^'"`]+)['"`]/g)) named.push(m[1]);
	for (const m of cmd.matchAll(/os\.environ\s*\[\s*['"]([^'"]+)['"]/g)) named.push(m[1]);
	for (const m of cmd.matchAll(/os\.environ\s*\.get\s*\(\s*['"]([^'"]+)['"]/g)) named.push(m[1]);
	for (const m of cmd.matchAll(/os\.getenv\s*\(\s*['"]([^'"]+)['"]/g)) named.push(m[1]);
	if (/(?<![\w.-])jq(?![\w.-])/.test(cmd)) {
		for (const m of cmd.matchAll(/(?<![\w.])(?:env|\$ENV)(?:\.|\[\s*["'])([A-Za-z_]\w*)/g)) named.push(m[1]);
	}
	for (const n of named) if (isSecretName(n)) return NOT_ALLOWED(n);

	const inner = withInner(cmd, POSIX_SHELL).slice(1);
	const script = (tool === "Bash" ? [cmd, ...inner] : inner).join("\n");
	if (script) {
		const assigned = new Set();
		for (
			const m of script.matchAll(
				/(?:^|[\s;&|({])(?:(?:export|local|readonly|declare|typeset)\s+(?:-\S+\s+)?)?([A-Za-z_]\w*)\+?=/g,
			)
		) assigned.add(m[1].toLowerCase());
		for (const m of script.matchAll(/\bfor\s+([A-Za-z_]\w*)\s+in\b/g)) assigned.add(m[1].toLowerCase());
		// code of powershell/pwsh -Command "..." is PowerShell: its own foreach/assigned vars are locals, not Bash vars
		if (/\b(?:powershell|pwsh)(?:\.exe)?\b/i.test(script)) {
			for (const m of script.matchAll(/\bforeach\s*\(\s*\$([A-Za-z_]\w*)\s+in\b/gi)) {
				assigned.add(m[1].toLowerCase());
			}
			for (const m of script.matchAll(/(?<![\w$\\])\$([A-Za-z_]\w*)\s*=(?!=)/g)) assigned.add(m[1].toLowerCase());
		}
		for (const m of script.matchAll(/\b(?:read|select|getopts)\b([^;|&\n]*)/g)) {
			for (const w of m[1].split(/\s+/)) if (/^[A-Za-z_]\w*$/.test(w)) assigned.add(w.toLowerCase());
		}
		for (const m of bashView(script).matchAll(/(?<!\\)\$\{?([A-Za-z_]\w*)/g)) {
			const n = m[1].toLowerCase();
			if (isSecretName(m[1]) && !assigned.has(n)) return NOT_ALLOWED(m[1]);
		}
	}
	return null;
}

const SECRETS_DENY = (why) =>
	deny(
		"Blocked: " + why
			+ " would print secret values; do not print secret values. Use Read on the file for a redacted view (key names, <set>/<empty>).",
	);

function splitSegments(cmd) {
	const segs = [];
	let cur = "";
	let q = null;
	for (let i = 0; i < cmd.length; i++) {
		const c = cmd[i];
		if (q) {
			cur += c;
			if (c === q) q = null;
			continue;
		}
		if (c === "\"" || c === "'") {
			q = c;
			cur += c;
			continue;
		}
		if (c === ";" || c === "&" || c === "|" || c === "\n") {
			segs.push(cur);
			cur = "";
			continue;
		}
		cur += c;
	}
	segs.push(cur);
	return segs.map((x) => x.trim()).filter(Boolean);
}

function tokenize(seg) {
	const toks = [];
	for (const m of seg.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)) toks.push(m[1] ?? m[2] ?? m[3]);
	return toks;
}

const READERS = new Set([
	"cat",
	"type",
	"more",
	"less",
	"head",
	"tail",
	"get-content",
	"gc",
	"base64",
	"xxd",
	"od",
	"format-hex",
	"strings",
	"grep",
	"egrep",
	"fgrep",
	"rg",
	"findstr",
	"select-string",
	"sls",
]);
for (const w of ["nl", "tac", "bat", "cut", "sort", "uniq", "diff", "paste", "rev", "jq"]) READERS.add(w);
const COPIERS = new Set(["cp", "copy", "copy-item", "cpi", "mv", "move", "move-item", "mi", "robocopy", "xcopy"]);
const ENGINES = new Set([
	"python",
	"python3",
	"py",
	"node",
	"deno",
	"bun",
	"pwsh",
	"powershell",
	"ruby",
	"perl",
	"uv",
	"uvx",
]);
const SHELLS = new Set(["bash", "sh", "zsh"]);
const PRINTERS = /^(?:echo|printf|print|write-output|write-host|env|printenv|set|declare|export|cat|type)\b/i;
const CODE_READS =
	/open\(|\.read|readFileSync|readFile|createReadStream|get-content|\bgc\b|ReadAllText|ReadAllLines|ReadLines/i;

function jqFiles(args) {
	const files = [];
	let filtered = args.some((a) => a === "-f" || a === "--from-file");
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === "--arg" || a === "--argjson") i += 2;
		else if (a === "--slurpfile" || a === "--rawfile") files.push(args[i += 2] ?? "");
		else if (a === "--indent" || a === "-L") i++;
		else if (a.startsWith("-")) continue;
		else if (filtered) files.push(a);
		else filtered = true;
	}
	return files;
}

function secretsCheck(cmd, cwd, depth = 0) {
	const segs = splitSegments(cmd);
	for (const seg of segs) {
		const toks = tokenize(seg);
		while (toks.length && /^(?:sudo|command|builtin|nohup)$/i.test(toks[0])) toks.shift();
		if (!toks.length) continue;
		const word = toks[0].replace(/^.*[\\/]/, "").replace(/\.exe$/i, "").toLowerCase();
		const args = word === "jq" ? jqFiles(toks.slice(1)) : toks.slice(1);
		const hit = args.some((a) => mentions(a));
		if (READERS.has(word) && hit) return SECRETS_DENY(word + " on the secrets dir");
		if ((word === "sed" || word === "awk" || word === "gawk") && hit) {
			const inPlace = args.some((a) => /^-[A-Za-z]*i/.test(a) || /^--in-place/.test(a))
				|| (word !== "sed" && args.includes("inplace"));
			if (!inPlace) return SECRETS_DENY(word + " without in-place on the secrets dir");
		}
		if ((word === "source" || word === ".") && hit && segs.some((o) => o !== seg && PRINTERS.test(o))) {
			return SECRETS_DENY("sourcing the secrets file and printing");
		}
		if (ENGINES.has(word) && mentions(seg) && CODE_READS.test(seg)) {
			return SECRETS_DENY(word + " reading the secrets dir");
		}
		if (SHELLS.has(word) && depth < 3) {
			const k = args.indexOf("-c");
			if (k >= 0 && args[k + 1]) {
				const r = secretsCheck(args[k + 1], cwd, depth + 1);
				if (r) return r;
			}
		}
		if (COPIERS.has(word) && hit) {
			const pos = args.filter((a) => !a.startsWith("-") && !a.startsWith("/"));
			const isRobo = word === "robocopy" || word === "xcopy";
			const srcs = isRobo ? pos.slice(0, 1) : pos.slice(0, -1);
			const dest = isRobo ? pos[1] : pos[pos.length - 1];
			const srcSecret = pos.length < 2 ? pos.some((a) => mentions(a)) : srcs.some((a) => mentions(a));
			if (srcSecret && !(pos.length >= 2 && dest && mentions(dest))) {
				return SECRETS_DENY(word + " out of the secrets dir");
			}
		}
	}
	return null;
}

const FED =
	/(?:[|{=(]|\bxargs(?:\s+-\S+){0,20})\s*(?:get-content|gc|cat|type|head|tail|select-string|sls|format-hex)(?![-\w])|ReadAll(?:Text|Lines|Bytes)|ReadLines/i;
function fedCheck(cmd, tool) {
	if (tool !== "PowerShell" && !/\b(?:powershell|pwsh|xargs)\b/i.test(cmd)) return null;
	const joined = cmd.replace(/([|`])\s*\n/g, "$1 ").replace(/\{[^{}]*\}/g, (b) => b.replace(/[;\n]/g, "{"));
	return joined.split(/[;\n]|&&|\|\|/).some((s) => mentions(s) && FED.test(s))
		? SECRETS_DENY("reading files piped from the secrets dir")
		: null;
}

const WORD = String.raw`(?:"[^"]*"|'[^']*'|[^\s"'|;&])+`;
const WORDS = new RegExp(WORD, "g");
const SEARCH = new RegExp(
	String.raw`(?<![\w.-])(grep|egrep|fgrep|rg|findstr|select-string|sls)(?![\w.-])((?:[ \t]+${WORD})*)`,
	"gi",
);
const VALUED = {
	grep:
		/^(?:-[A-Za-z]*[ABCmdD]|--(?:include|exclude|exclude-dir|max-count|context|after-context|before-context|label))$/,
	rg: /^(?:-[A-Za-z]*[ABCEMTdgjmrt]|--(?:type|type-not|type-add|i?glob|context|after-context|before-context|max-count|max-depth|replace|sort|encoding|color|colors|threads|ignore-file))$/,
	sls: /^-(?:path|literalpath|include|exclude|context|encoding)$/i,
};
function maskSearch(_, name, rest) {
	const lower = name.toLowerCase();
	const kind = lower.endsWith("grep") ? "grep" : lower === "select-string" ? "sls" : lower;
	const isPattern = kind === "sls" ? /^-patt\w*$/i : /^(?:-[A-Za-z]*e|--regexp)$/;
	const words = rest.match(WORDS) ?? [];
	const supplied = kind === "sls" ? /^-patt/i : /^(?:-[A-Za-z]*[ef]|--(?:file|files|regexp)\b|\/c:)/;
	let given = words.some((w) => supplied.test(w));
	let flag = "";
	const out = words.map((w) => {
		const before = flag;
		flag = "";
		if (before) {
			const masked = isPattern.test(before) || /exclude/i.test(before)
				|| (/^(?:-g|--i?glob)$/.test(before) && /^["']?!/.test(w));
			return masked ? "-x" : w;
		}
		if (/^(?:--exclude(?:-dir)?=|(?:-g|--i?glob=)["']?!|--regexp=|\/c:)/i.test(w)) return "-x";
		if (w.startsWith("-") || (kind === "findstr" && w.startsWith("/"))) {
			if (isPattern.test(w) || VALUED[kind]?.test(w)) flag = w;
			return w;
		}
		if (given) return w;
		given = true;
		return "-x";
	});
	return [name, ...out].join(" ");
}

const SINK =
	/(?:^|[;&|({])[ \t]*(?:(?:cat|tee|git|gh)(?![\w-])[^;&|]{0,500}(?<!<)<<-?[ \t]*\\?(["']?)([A-Za-z_][\w-]*)\1[^|(\\]{0,300}$|(?:git|gh)(?![\w-])[^;&|]{0,500}@'[ \t\r]*$)/;
const FEEDS = /(?<![\w.-])(?:bash|sh|zsh|dash|pwsh|powershell|eval|iex|source|ssh|xargs)(?![\w.-])/i;
function dropHeredocs(cmd) {
	const lines = cmd.split("\n");
	const key = (l) => (l.startsWith("'@") ? "'@" : l.trim());
	const last = new Map(lines.map((l, i) => [key(l), i]));
	let end = null;
	let literal = false;
	for (const [i, line] of lines.entries()) {
		if (end !== null && key(line) !== end) {
			lines[i] = literal ? "" : (line.match(/\$\([^\n]*\)|`[^`]*`/g) ?? []).join(" ");
			continue;
		}
		end = null;
		const m = !FEEDS.test(line) && line.match(SINK);
		if (m && last.get(m[2] ?? "'@") > i) {
			end = m[2] ?? "'@";
			literal = m[2] === undefined || m[1] !== "";
		}
	}
	return lines.join("\n");
}

function inlineVars(view) {
	const names = new Set();
	const fill = (s) => s.replace(/\$\{?(\w+)\}?/g, (v, n) => (names.has(n.toLowerCase()) ? ".secrets/env" : v));
	return view
		.split(/(?<=[;\n])/)
		.map((s) => {
			const loop = s.match(/\bforeach\s*\(\s*\$(\w+)\s+in\b/i)?.[1];
			const set = loop ?? s.match(/^\s*\$(\w+)\s*=(?!=)/)?.[1];
			const out = fill(s);
			if (!set) return out;
			names[mentions(out) ? "add" : "delete"](set.toLowerCase());
			return loop ? fill(out) : out;
		})
		.join("");
}

const RUNS = [...READERS, ...COPIERS, ...ENGINES, ...SHELLS, "sed", "awk", "gawk", "git"].join("|");
const WRAPPED = new RegExp(
	String
		.raw`(^|[;&|\n({][ \t]*)(?:[^\s;&|({]*\/)?(?:timeout|nice|ionice|stdbuf|env|sudo|doas|setsid|nohup|chronic|unbuffer|exec|command|time)(?:[ \t]+(?!(?:[^\s;&|]*\/)?(?:${RUNS})(?![\w.-]))[^\s;&|]+){0,12}[ \t]+(?=(?:[^\s;&|]*\/)?(?:${RUNS})(?![\w.-]))`,
	"g",
);

function fileViews(cmd, tool) {
	let view = dropHeredocs(cmd)
		.replace(
			new RegExp(String.raw`(?<![\w.-])git(?![\w.-])(?:[ \t]+${WORD})*`, "g"),
			(git) => git.replace(new RegExp(String.raw`([ \t](?:-[SG]|--grep)(?:=|[ \t]*))${WORD}`, "g"), "$1x"),
		)
		.replace(SEARCH, maskSearch)
		.replace(WRAPPED, "$1")
		.replace(/(^|[;&|\n][ \t]*)grep(?=\s+-(?=[A-Za-z]*[cqlL])[A-Za-z]*\s)/g, "$1true")
		.replace(
			/(^|[;&|\n][ \t]*)git(?:\s+-[Cc]\s+\S+|\s+--[\w-]+(?:=\S+)?)*\s+(?:show|diff|blame|annotate|cat-file|grep|(?:log|add|stash)\b[^;&|\n]*?\s(?:-p|--patch))(?=\s|$)/g,
			"$1cat",
		)
		.replace(
			/(^|[;&|\n][ \t]*)(?:pwsh|powershell|cmd)(?:\.exe)?\s+(?:[-/]\w+\s+)*?(?:-c|-command|\/{1,2}c)\s+(["']?)([^\n]*)\2/gi,
			"$1$3",
		)
		.replace(SOURCE_NAME, ".src")
		.replace(ENV_NAME, ".secrets/env")
		.replace(/(?<![=-])>>?[ \t]*["']?[^\s"';&|<>()]*\.secrets\/env[\w./-]*["']?/g, "")
		.replace(/(^|[;&|\n][ \t]*)(?:[({!]\s*|(?:if|then|else|elif|do|while|time)\s+)+/g, "$1");
	if (tool === "PowerShell" || /\b(?:powershell|pwsh)\b/i.test(cmd)) view = inlineVars(view);
	const subs = [...view.matchAll(/\$\(([^()]*)\)|`([^`\n]*)`/g)].map((m) => (m[1] ?? m[2]).replace(/^\s*</, "cat "));
	const prints = view.split(/[;&|\n]/).some((s) => {
		const m = s.match(/\b(?:echo|printf|write-output|write-host)\b/i);
		return m && s.includes("$", m.index);
	}) || /\bprintenv\b|\bdeclare\s+-p/i.test(view);
	const loads = /(^|[;&|\n][ \t]*)(?:source|\.)\s+["']?[^\s"';&|]*\.secrets\/env[\w.-]*["']?/g;
	return [prints ? view : view.replace(loads, "$1true"), ...subs];
}

const LOGIN = new RegExp(
	[
		String
			.raw`(?:^|[;&|\n({\x60]|\$\(|\$[\w:]+[ \t]*=|(?:\s-c(?:ommand)?|\beval)\s+["']|\/c\s+["']?)[ \t]*(?:(?:sudo|command|time|nohup|then|do|else|exec|!|[a-z_]\w*=\S{0,300})\s+){0,8}`,
		String
			.raw`(?:[^\s;&|"']{0,260}[\\/])?(?:gh(?:\.exe)?\s+auth\s+(?:token\b|status\b[^;&|\n]{0,300}\s(?:-t\b|--show-token))`,
		String
			.raw`|gcloud(?:\.cmd)?\s+(?:[\w=.-]+\s+){0,20}?auth\s+(?:application-default\s+)?print-(?:access|identity)-token`,
		String
			.raw`|az(?:\.cmd)?\s+account\s+get-access-token|dotnet\s+user-secrets\s+list\b|git\s+credential(?:-\w+)?\s+(?:fill|get)\b`,
		String
			.raw`|aws(?:\.exe)?\s+(?:configure\s+(?:export-credentials\b|get\s+[\w.]*(?:secret|token|key))|ecr\s+get-login-password|sts\s+get-session-token))`,
	].join(""),
	"i",
);

const RUNNER = String
	.raw`((?:\s-\w*c(?:ommand)?|\beval|\/c|\biex|\binvoke-expression|\bssh[ \t]+[\w.@-]+|\b(?:pwsh|powershell)(?:\.exe)?)[ \t]+)?`;
const COMMENT = String.raw`(?<![^\s;&|])#[^\n]*`;
const QUOTED_BASH = new RegExp(
	String.raw`(\\[\s\S]|${COMMENT})|${RUNNER}("[^"\\]*(?:\\[\s\S][^"\\]*)*"|'[^']*')`,
	"gi",
);
const QUOTED_PS = new RegExp(
	String.raw`(\x60[\s\S]|${COMMENT})|${RUNNER}("[^"\x60]*(?:\x60[\s\S][^"\x60]*)*"|'[^']*')`,
	"gi",
);
function blankQuoted(cmd, tool) {
	return cmd.replace(tool === "Bash" ? QUOTED_BASH : QUOTED_PS, (m, skip, runs, q) => {
		if (skip || runs) return m;
		if (q[0] === "'") return "''";
		return `"${(q.match(tool === "Bash" ? /\$\([\s\S]*|`[^`]*`/g : /\$\([\s\S]*/g) ?? []).join(" ")}"`;
	});
}

const CHDIR = /^(?:cd|chdir|sl|set-location|pushd|push-location|popd|pop-location)$/;
const PS_READERS = new Set(["get-content", "gc", "cat", "type", "select-string", "sls"]);
function cwdCheck(view, cwd, tool, depth = 0) {
	let dir = resolvePath(String(cwd ?? "").replace(/^.*[\\/]~(?=[\\/]|$)/, "~"));
	const back = [];
	const segs = splitSegments(
		view
			.replace(/"([^"]*(?:\$\(|`)[^"]*)"/g, "$1")
			.replace(/\$\(\s*<(?!<)/g, ";cat ")
			.replace(/\$\(|(?<!\$)\{|[()`]/g, ";")
			.replace(/(?<!\|)\|(?!\|)/g, "|\0"),
	);
	for (const seg of segs) {
		const toks = tokenize(
			seg
				.replace(/\0/g, " ")
				.replace(/\d?>>?&?\s*(?:"[^"]*"|'[^']*'|[^\s<>]+)|<<-?\s*\S+/g, " ")
				.replace(/^\s*(?:\$[\w:]+\s*=\s*|(?:sudo|command|builtin|nohup|then|do|else|exec)\s+|!\s*)+/i, ""),
		);
		const word = (toks[0] ?? "").replace(/^.*[\\/]/, "").replace(/\.exe$/i, "").toLowerCase();
		const args = toks.slice(1).filter((a) => !/^(?:-.*|\d+)$/.test(a)).map((a) => a.replace(/^</, "")).filter(
			Boolean,
		);
		if (CHDIR.test(word)) {
			if (word.startsWith("pop") || toks[1] === "-") dir = back.pop() ?? dir;
			else {
				back.push(dir);
				dir = resolvePath(args.at(-1) ?? "~", dir);
			}
			continue;
		}
		if (!isUnderSecrets(dir)) continue;
		const inside = (a) => isUnderSecrets(resolvePath(a, dir));
		const edits = /^(?:sed|awk|gawk)$/.test(word);
		if (edits && toks.some((a) => /^(?:-[A-Za-z]*i|--in-place|inplace$)/.test(a))) continue;
		const files = edits ? args.slice(1) : args;
		const unnamed = !files.length && (
			(tool === "PowerShell" && PS_READERS.has(word))
			|| (word === "rg" && !seg.startsWith("\0") && !toks.includes("--files"))
			|| (word.endsWith("grep") && toks.some((a) => /^(?:-[A-Za-z]*[rR]|--recursive$)/.test(a)))
		);
		if (
			((READERS.has(word) || edits) && (unnamed || files.some(inside)))
			|| ((word === "source" || word === ".") && files.some(inside) && segs.some((o) => PRINTERS.test(o.trim())))
			|| (ENGINES.has(word) && CODE_READS.test(seg))
			|| ((word === "xargs" || toks.includes("-exec")) && toks.slice(1).some((a) => READERS.has(a.toLowerCase())))
			|| (/^(?:while\s+)?(?:IFS=\S*\s+)?(?:done|read|mapfile|readarray)\b/.test(seg)
				&& /(?<!<)<(?![<(])/.test(seg))
		) return SECRETS_DENY(word + " inside the secrets dir");
		const k = toks.findIndex((a) => /^-[a-z]*c$/.test(a));
		if (SHELLS.has(word) && k > 0 && depth < 3) {
			const r = cwdCheck(toks[k + 1] ?? "", dir, tool, depth + 1);
			if (r) return r;
		}
	}
	return null;
}

function guardShell(cmd, tool, cwd) {
	if (!cmd) return allow();
	const e = envCheck(cmd, tool);
	if (e) return e;
	if (mentions(cmd)) {
		const r = secretsCheck(cmd, cwd);
		if (r) return r;
	}
	const views = fileViews(cmd, tool);
	for (const view of views) {
		const r = mentions(view) && (secretsCheck(view, cwd) || fedCheck(view, tool));
		if (r) return deny(r.reason.replace("the secrets dir", "a secrets or env file"));
	}
	if (LOGIN.test(blankQuoted(dropHeredocs(cmd), tool))) {
		return deny("This would print a stored login: do not print secret values.");
	}
	return cwdCheck(views[0], cwd, tool) ?? allow();
}

export function decide(input) {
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
