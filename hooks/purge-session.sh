#!/bin/sh
find "${CLAUDE_CONFIG_DIR:-$HOME/.claude}" -maxdepth 1 -type f \( -name '*.backup.?*' -o -name '*.tmp.?*' \) -delete
