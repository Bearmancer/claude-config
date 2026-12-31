// Refuses commands that print a stored login.

import { blankQuoted, dropHeredocs } from "./shell-text.mjs";
import { deny } from "./verdict.mjs";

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
export function loginCheck(cmd, tool) {
	return LOGIN.test(blankQuoted(dropHeredocs(cmd), tool))
		? deny("This would print a stored login: do not print secret values.")
		: null;
}
