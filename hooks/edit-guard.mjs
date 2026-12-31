import { existsSync } from "node:fs";
import { dirname } from "node:path";
import { isLoginFile } from "./secret-guard/secret-paths.mjs";

const { tool_input } = await Bun.stdin.json();
const file = (tool_input.file_path ?? tool_input.notebook_path).replaceAll("\\", "/");
if (isLoginFile(file)) {
	console.error("Writing the login file is blocked: do not print secret values.");
	process.exit(2);
}
let dir = dirname(file);
while (!existsSync(`${dir}/.`) && dir !== dirname(dir)) dir = dirname(dir);
const git = (...args) => Bun.spawnSync(["git", "-C", dir, ...args]);
const branch = git("symbolic-ref", "--short", "-q", "HEAD").stdout.toString().trim();
if (["main", "master"].includes(branch) && !git("check-ignore", "-q", file).success) {
	console.error("Edit on main blocked. Switch to a branch.");
	process.exit(2);
}
