#!/usr/bin/env bun
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const SECRETS = path.join(os.homedir(), ".secrets");
const END = String.raw`(?=$|[\\/\s"';|&)*,}\x60>])`;
const SECRET_FILE = new RegExp(
	String
		.raw`\.secrets\b|\.sec\w*\*|(?<!process|meta|\bbun|\bdeno)\.env(?:rc|(?!\.(?:example|sample|template))(?:\.[\w-]+)*)${END}`,
	"i",
);
const META =
	/^(?:ls|dir|gci|get-childitem|test-path|test|\[|stat|file|du|mkdir|chmod|rm|remove-item|new-item|echo|printf|write-output|write-host|cd|set-location|pushd|git (?:add|commit|check-ignore|status|rm|mv|ls-files)|get-item|wc|grep -c|(?:cp|copy|copy-item)(?= (?![^\s]*(?:\.secrets|\.env(?!\.(?:example|sample|template))))))(?=\s|$)/i;
const FILTERS = /^(?:wc|sort|measure-object|out-null|select-object|format-table)(?=\s|$)/i;
const LOADS = /(--env-file[= ]|\bssh -i |(?:^|[;&|\n])\s*(?:source|\.) )["']?[^\s"';&|]+["']?/gi;
const harmless = (command) =>
	command.replace(LOADS, "$1").replace(/\d?>&\d/g, "").split(/&&|[;&|\n({<\x60]|\$\(/).map((part) => part.trim())
		.every(
			(part) => !part || META.test(part) || (FILTERS.test(part) && !SECRET_FILE.test(part)),
		);

const WORDS =
	"KEY(?!BOARD)|TOKEN(?!IZ|S)|SECRET|PASS(?!ED|ING)|CREDENTIAL|CREDS|COOKIE|AUTH(?!OR)|(?<![A-Z])PAT(?![A-Z])|DATABASE_URL|WEBHOOK|JWT";
const NAMED = [
	new RegExp(
		String
			.raw`(?:\$\{?env:|%(?=\w+%)|env:[\\/]?|(?:process|bun)\.env(?:\.|\[\s*\W)|\bENV(?:\[\s*\W|\{)|env\.get\(\W|environ\W{1,3}(?:get\(\W)?|getenv(?:ironmentvariable)?\(\s*["']|(?:printenv|declare -p)(?:\s+["']?\w+["']?)*?\s+["']?)\w*(?:${WORDS})\w*`,
		"i",
	),
	new RegExp(String.raw`\$\{?[A-Z0-9_]*(?:${WORDS})[A-Z0-9_]*\b`),
	/\$\{?\w+_(?:key|token|secret|password|pass|pat)\b/i,
];
const DUMPS = [
	/(?:^|[;&|\n({]|-c\s+["']|cmd\s+\/c\s+["']?|\bssh\s+[\w.@-]+\s+["']?)\s*(?:(?:sudo|command|time|nohup|then|do)\s+|(?:\/usr)?\/bin\/)*(?:env(?: -0)?|printenv(?: -0)?|set|export(?: -p)?|(?:declare|typeset)(?: -[px]+)?)\s*(?:$|\d?>|[;&|\n)}#'"])/i,
	/\b(?:gci|ls|dir|get-childitem|get-item|gi|get-content|gc|cat|type|cd|sl|set-location|pushd)\s+(?:-\S+\s+)*["']?env:[\\/]?(?:$|[\s;|&)*"'$])/i,
	/getenvironmentvariables\(|getenvironmentvariable\(\s*\$|process\.env(?![.\[])|os\.environ(?!\[|\.get\()|\/proc\/[\w$]+\/environ|\$\{!|env:\$|\benv:[\\/]?\w*\*|win32_environment|wmic\s+environment|opensubkey\(\s*["']Environment|docker[ -]compose\b[^;|&\n]*\sconfig\b/i,
	/(?:HK(?:CU|LM)|HKEY_\w+):?[\\/][^;|\n]*Environment\b/i,
];
const FILTER = String
	.raw`(?: \| (?:\?|where|where-object) name -(?:(?:match|eq) ["']?[\w-]+["']?|like ["']?\*?[\w-]+\*?["']?))?`;
const NAMES_ONLY = new RegExp(
	String
		.raw`^(?:(?:gci|get-childitem|ls|dir) env:[\\/]?${FILTER} \| (?:%|foreach-object|select(?:-object)? -expandproperty) name|(?:gci|get-childitem) env: -name|\((?:gci|get-childitem) env:\)\.name|\[environment\]::getenvironmentvariables\(\)\.keys|compgen -e|(?:env|printenv) \| cut -d= -f1)(?: \| sort(?:-object)?)?$`,
	"i",
);

const ALLOW = { decision: "allow" };
const deny = (why) => ({ decision: "deny", reason: `${why}: do not print secret values.` });

function redact(text) {
	if (text.includes("-----BEGIN")) return "<holds a private key>";
	return text.split(/\r?\n/).map((line) => {
		const pair = line.match(/^\s*(?:export\s+)?([A-Z_][A-Z0-9_]{0,63}|[a-z_][a-z0-9_]{0,63})\s*=(?!=)\s*(.*)$/);
		if (!pair) return line.trim() ? "<redacted line>" : "";
		return `${pair[1]}=${pair[2].replace(/^(["'])(.*)\1$/, "$2").trim() ? "<set>" : "<empty>"}`;
	}).join("\n");
}

export function decide(call) {
	const { tool_name: tool, cwd } = call ?? {};
	const input = call?.tool_input ?? {};
	const home = /^(?:~|\$\{?home\}?|\$env:userprofile|%userprofile%)(?=[\\/]|$)/i;
	const resolve = (p) =>
		path.resolve(
			cwd ?? ".",
			p.replace(home, () => os.homedir()).replace(/^\/([a-z])\//i, process.platform === "win32" ? "$1:/" : "$&"),
		);
	if (tool === "Read") {
		const file = resolve(String(input.file_path ?? input.path ?? ""));
		if (!SECRET_FILE.test(file)) return ALLOW;
		try {
			return deny(
				`Redacted view of ${file}:\n${redact(fs.readFileSync(file, "utf8"))}\nThe file itself stays unread`,
			);
		} catch {
			return deny(`Cannot read ${file}`);
		}
	}
	if (tool === "Grep") {
		if (input.output_mode !== "content") return ALLOW;
		const root = resolve(String(input.path || "."));
		const holdsSecrets = path.join(SECRETS, path.sep).toLowerCase().startsWith(
			path.join(root, path.sep).toLowerCase(),
		);
		return holdsSecrets || SECRET_FILE.test(root) || SECRET_FILE.test(` ${input.glob ?? ""}`)
			? deny("This search would show lines of a secrets file")
			: ALLOW;
	}
	if (tool !== "Bash" && tool !== "PowerShell") return ALLOW;
	const command = String(input.command ?? "").trim();
	if (NAMES_ONLY.test(command)) return ALLOW;
	if (SECRET_FILE.test(command.replace(LOADS, "$1")) && !harmless(command)) {
		return deny("This would show or copy a secrets file. Use Read for a redacted view");
	}
	const rest = command.replace(
		/\b(?:test-path|remove-item)\s+env:[^\s;|&]+|(^|[;&|\n({]\s*)\$env:\w+\s*=(?!=)/gi,
		"$1",
	);
	return [...NAMED, ...DUMPS].some((pattern) => pattern.test(rest))
		? deny("This would show a secret variable. List names only with (gci env:).Name or compgen -e")
		: ALLOW;
}

if (import.meta.main) {
	const emit = ({ reason }) =>
		process.stdout.write(JSON.stringify({
			hookSpecificOutput: {
				hookEventName: "PreToolUse",
				permissionDecision: "deny",
				permissionDecisionReason: reason,
			},
		}));
	let raw = "";
	try {
		raw = fs.readFileSync(0, "utf8");
		const verdict = decide(JSON.parse(raw));
		if (verdict.decision === "deny") emit(verdict);
	} catch {
		if (/\.secrets|\.env|environ|printenv|env:/i.test(raw)) emit(deny("The guard could not check this call"));
	}
}
