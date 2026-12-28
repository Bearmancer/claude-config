import { existsSync } from "node:fs";
import { dirname } from "node:path";

const { tool_input } = await Bun.stdin.json();
const file = (tool_input.file_path ?? tool_input.notebook_path).replaceAll("\\", "/");
let dir = dirname(file);
while (!existsSync(`${dir}/.`) && dir !== dirname(dir)) dir = dirname(dir);
const git = (...args) => Bun.spawnSync(["git", "-C", dir, ...args]);
const branch = git("symbolic-ref", "--short", "-q", "HEAD").stdout.toString().trim();
if (["main", "master"].includes(branch) && !git("check-ignore", "-q", file).success) {
	console.error("Edit on main blocked. Switch to a branch.");
	process.exit(2);
}
