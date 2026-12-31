// Takes shell text apart.

export function statementsView(cmd) {
	return cmd
		.replace(/<<-?\s*['"]?(\w+)['"]?[^\n]*\n[\s\S]*?\n\s*\1(?=\s|$)/g, "")
		.replace(/"[^"]*"|'[^']*'/g, "Q");
}

export function bashView(cmd) {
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

export const WRAPPER =
	/^(?:(?:\S*[\\/])?(?:sudo|doas|command(?!\s+-[vV])|builtin|exec|nohup|setsid|time|nice|ionice|stdbuf|timeout|chronic|unbuffer|env)(?:\.exe)?\s+(?:(?:-\S+|\d+[smhd]?|[A-Za-z_]\w*=\S*)\s+)*)+(?=[^\s\d<>&-])/i;
export const POSIX_SHELL = /^(?:\S*[\\/])?(?:bash|sh|zsh|dash)(?:\.exe)?$/i;
const STRING_SHELL = /^(?:\S*[\\/])?(?:bash|sh|zsh|dash|cmd|pwsh|powershell)(?:\.exe)?$/i;
export function withInner(cmd, shells = STRING_SHELL, depth = 0) {
	if (depth > 2) return [cmd];
	const inner = splitSegments(cmd).flatMap((seg) => {
		const toks = tokenize(seg.replace(WRAPPER, ""));
		if (!shells.test(toks[0] ?? "")) return [];
		const k = toks.findIndex((t) => /^(?:-[a-z]*c|-command|\/{1,2}c)$/i.test(t));
		return k > 0 && toks[k + 1] ? withInner(toks.slice(k + 1).join(" "), shells, depth + 1) : [];
	});
	return [cmd, ...inner];
}

export function splitSegments(cmd) {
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

export function tokenize(seg) {
	const toks = [];
	for (const m of seg.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)) toks.push(m[1] ?? m[2] ?? m[3]);
	return toks;
}

export const WORD = String.raw`(?:"[^"]*"|'[^']*'|[^\s"'|;&])+`;
export const WORDS = new RegExp(WORD, "g");
const SINK =
	/(?:^|[;&|({])[ \t]*(?:(?:cat|tee|git|gh)(?![\w-])[^;&|]{0,500}(?<!<)<<-?[ \t]*\\?(["']?)([A-Za-z_][\w-]*)\1[^|(\\]{0,300}$|(?:git|gh)(?![\w-])[^;&|]{0,500}@'[ \t\r]*$)/;
const FEEDS = /(?<![\w.-])(?:bash|sh|zsh|dash|pwsh|powershell|eval|iex|source|ssh|xargs)(?![\w.-])/i;
export function dropHeredocs(cmd) {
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
export function blankQuoted(cmd, tool) {
	return cmd.replace(tool === "Bash" ? QUOTED_BASH : QUOTED_PS, (m, skip, runs, q) => {
		if (skip || runs) return m;
		if (q[0] === "'") return "''";
		return `"${(q.match(tool === "Bash" ? /\$\([\s\S]*|`[^`]*`/g : /\$\([\s\S]*/g) ?? []).join(" ")}"`;
	});
}
