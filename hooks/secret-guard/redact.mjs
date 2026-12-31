// Hides the values in a secrets file.

export function redact(text) {
	return String(text)
		.split(/\r?\n/)
		.map((line) => {
			const bare = /^[^=]*=(?:=|\s*$)/.test(line)
				&& !/^\s*(?:export\s+)?[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+=\s*$/.test(line);
			if (bare || /^\s*#/.test(line)) return "<redacted line>";
			if (/^\s*$/.test(line) || /^\s*#/.test(line) || /^\s*\[[^\]]*\]\s*$/.test(line)) return line;
			const m = line.match(/^(\s*(?:export\s+)?[A-Za-z0-9_.-]+\s*=)(.*)$/);
			if (m) {
				const v = m[2].trim().replace(/^(['"])(.*)\1$/, "$2").trim();
				return m[1] + (v === "" || v === "<>" ? "<empty>" : "<set>");
			}
			return "<redacted line>";
		})
		.join("\n");
}
