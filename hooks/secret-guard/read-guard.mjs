// Refuses the Read and Grep tools on secrets.
//
//  - Read of a file under ~/.secrets: denied; the reason carries a redacted view (key names, <set>/<empty>).
//  - Grep: denied only when the search reaches that dir (path inside it, or an ancestor) AND
//    output_mode is "content". files_with_matches and count print no values and are allowed.

import fs from "node:fs";
import { redact } from "./redact.mjs";
import { isAncestor, isSecretFile, isUnderSecrets, resolvePath, secretsDirs, SOURCE_NAME } from "./secret-paths.mjs";
import { allow, deny } from "./verdict.mjs";

export function guardRead(p, cwd) {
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

export function guardGrep(ti, cwd) {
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
			&& /\.env(?:rc)?\b(?!\.(?:example|sample|template))|\{[^{}]*\benv(?:rc)?\b|\.(?:git-credentials|credentials(?:\.json|\*))/i
				.test(glob))
	) {
		return deny("Grep in content mode would print lines from a secret file: do not print secret values.");
	}
	return allow();
}
