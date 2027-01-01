// Refuses shell commands that print a secrets file.
//
//  - Bash/PowerShell (block-only; anything else that merely mentions .secrets is allowed):
//      * readers on a secrets path: cat type more less head tail Get-Content gc grep egrep fgrep rg
//        findstr Select-String sls base64 xxd od Format-Hex strings; sed/awk without in-place (-i);
//        a search may name the folder in its pattern, but if the search contains a command, such as $(...),
//        its pattern is checked like a path;
//        source or "." of the file when another statement prints (echo printf env set ...).
//      * script engines (python node deno bun pwsh powershell ruby perl) whose code has the secrets
//        path together with open/read/readFileSync/Get-Content/ReadAllText; bash/sh -c is re-checked.
//      * copy/move OUT: cp copy Copy-Item cpi mv move Move-Item mi robocopy xcopy whose source is in
//        the secrets dir and destination is outside it (copies inside the dir are allowed).

import { ENV_NAME, isUnderSecrets, mentions, resolvePath, secretsDirs, SOURCE_NAME } from "./secret-paths.mjs";
import { dropHeredocs, splitSegments, tokenize, WORD, WORDS } from "./shell-text.mjs";
import { deny } from "./verdict.mjs";

const SECRETS_DENY = (why) =>
	deny(
		"Blocked: " + why
			+ " would print secret values; do not print secret values. Use Read on the file for a redacted view (key names, <set>/<empty>).",
	);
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

const SEARCH = new RegExp(
	String.raw`(?<![\w.-])(grep|egrep|fgrep|rg|findstr|select-string|sls)(?![\w.-])((?:[ \t]+${WORD})*)`,
	"gi",
);
const VALUED = {
	grep:
		/^(?:-[A-Za-z]*[ABCmdD]|--(?:include|exclude|exclude-dir|max-count|context|after-context|before-context|label))$/,
	rg: /^(?:-[A-Za-z]*[ABCEMTdgjmrt]|--(?:type|type-not|type-add|i?glob|context|after-context|before-context|max-count|max-depth|replace|sort|encoding|color|colors|threads|ignore-file))$/,
	sls: /^-(?:path|lit\w*|lp|pspath|include|exclude|context|encoding)$/i,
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

const LEADING_SEARCH = new RegExp("^" + SEARCH.source, "i");
function maskLeadingSearches(cmd, cwd) {
	const dirs = secretsDirs();
	const unquoted = (s) => s.replace(/"[^"]*"|'[^']*'/g, "");
	return splitSegments(cmd).map((seg) => {
		const runsCode = /[\r\n`]|\$\(|[<>]\(|\\["']/.test(seg) || /[({<]/.test(unquoted(seg));
		const readsFile = /\s--\s(?:.*\s)?["']?-/.test(seg)
			|| (seg.match(WORDS) ?? []).some((w) =>
				mentions(w) && (/[$*?[]/.test(unquoted(w)) || /^(?:"[^"]*"|'[^']*')./.test(w))
			)
			|| tokenize(seg).some((w) =>
				/^(?:-[A-Za-z]*f|--file)/.test(w) || dirs.some((d) => resolvePath(w, cwd).startsWith(d + "/"))
			);
		return runsCode || readsFile ? seg : seg.replace(LEADING_SEARCH, maskSearch);
	}).join("\n");
}

export function fileCheck(cmd, tool, cwd) {
	if (mentions(cmd)) {
		const r = secretsCheck(maskLeadingSearches(cmd, cwd), cwd);
		if (r) return r;
	}
	const views = fileViews(cmd, tool);
	for (const view of views) {
		const r = mentions(view) && (secretsCheck(view, cwd) || fedCheck(view, tool));
		if (r) return deny(r.reason.replace("the secrets dir", "a secrets or env file"));
	}
	return cwdCheck(views[0], cwd, tool);
}
