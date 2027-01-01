// Says which paths hold secrets.
//
// Claude's own login file, .credentials.json, is a secret file like .env.
// Test-only override: SECRET_GUARD_DIR replaces the secrets dir.

import os from "node:os";
import path from "node:path";

const HOME = os.homedir().replace(/\\/g, "/").toLowerCase();
const normSlash = (s) => String(s).replace(/\\/g, "/").toLowerCase();
export function expand(text) {
	let s = normSlash(text);
	s = s.replace(/\$\{?env:(?:userprofile|home)\}?|%userprofile%|\$\{home\}|\$home(?![\w])/g, HOME);
	s = s.replace(/(^|[^a-z0-9])\/(?:mnt\/)?c\/users\//g, "$1c:/users/");
	s = s.replace(/(^|[\s"'=(:])~(?=\/|$|[\s"'])/g, "$1" + HOME);
	return s;
}

export function secretsDirs() {
	const o = process.env.SECRET_GUARD_DIR;
	if (o) return [normSlash(o).replace(/\/+$/, "")];
	return [HOME + "/.secrets"];
}

export function resolvePath(p, cwd) {
	let s = expand(p || "");
	if (!/^[a-z]:\//.test(s) && !s.startsWith("/") && cwd) s = expand(cwd) + "/" + s;
	return path.posix.normalize(s).replace(/\/+$/, "");
}

const under = (p, d) => p === d || p.startsWith(d + "/");
export const isUnderSecrets = (p) => secretsDirs().some((d) => under(p, d));
export const isAncestor = (p, d) => d.startsWith(p + "/");
export function mentions(text) {
	const s = expand(text);
	return s.includes(".secrets") || secretsDirs().some((d) => s.includes(d));
}

export const ENV_NAME =
	/(?<!process|meta|\bbun|\bdeno)\.env(?:rc)?(?![\w.-]{0,100}\.(?:example|sample|template)\b)(?![\w\\/-])|\.(?:git-credentials|credentials\.json)(?![\w\\/-])/gi;
export const SOURCE_NAME =
	/(?<=[\w*-])\.env(?:\.[\w-]{1,40}){0,4}\.(?:[cm]?[jt]sx?|py|go|rs|rb|java|kt|cs)(?![\w.:-])/gi;
export const isLoginFile = (p) => /\.credentials\.json(?:[.:]|$)/.test(path.posix.basename(normSlash(p)));
export function isSecretFile(p) {
	const name = path.posix.basename(normSlash(p)).replace(SOURCE_NAME, "");
	if (isLoginFile(name) || /\.git-credentials(?:[.:]|$)/.test(name)) return true;
	return /\.env(?:rc)?(?:[.:]|$)/.test(name) && !/\.(?:example|sample|template)$/.test(name);
}
