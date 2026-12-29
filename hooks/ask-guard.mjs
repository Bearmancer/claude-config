const { stop_hook_active, last_assistant_message = "" } = await Bun.stdin.json();
const said = last_assistant_message.replace(/```[\s\S]*?```|`[^`]*`/g, "");
if (!stop_hook_active && said.includes("\u2753")) {
	console.log(
		JSON.stringify({
			decision: "block",
			reason:
				"Do not ask questions as text. Ask them again with the AskUserQuestion tool (load it with ToolSearch if deferred): at most 4 questions per call with 2-4 options each, recommended option first and labelled (Recommended). Use further calls for the rest.",
		}),
	);
}
