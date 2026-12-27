#!/bin/sh
f=$(jq -r '.tool_input | .file_path // .notebook_path' | tr '\\' '/' | tr -d '\r')
d=$(dirname "$f")
while [ ! -d "$d" ] && [ "$d" != "$(dirname "$d")" ]; do d=$(dirname "$d"); done
case $(git -C "$d" symbolic-ref --short -q HEAD 2>/dev/null) in
  main | master)
    git -C "$d" check-ignore -q "$f" || { echo "Edit on main blocked. Switch to a branch." >&2; exit 2; } ;;
esac
