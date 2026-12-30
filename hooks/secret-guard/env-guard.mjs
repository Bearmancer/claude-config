// Refuses commands that print the environment or a secret variable.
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

import { expand } from "./secret-paths.mjs";
import { bashView, POSIX_SHELL, statementsView, withInner, WRAPPER } from "./shell-text.mjs";
import { deny } from "./verdict.mjs";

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

export function envCheck(cmd, tool) {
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
