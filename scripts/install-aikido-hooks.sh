#!/usr/bin/env bash
# Install the shared Aikido git hooks for THIS repository (all of its worktrees inherit them).
#   scripts/install-aikido-hooks.sh            install / update
#   scripts/install-aikido-hooks.sh --status   show tooling + install state
#   scripts/install-aikido-hooks.sh --remove   unset core.hooksPath for this repository
# The hooks are copied to ${XDG_DATA_HOME:-~/.local/share}/aikido-git-hooks and core.hooksPath (repo-local
# config, shared by `git worktree` checkouts) points at that directory, so even a worktree on an old branch
# gets them on its next commit. See docs/aikido-local-scans.md.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(git -C "$here" rev-parse --show-toplevel)"
src_hooks="$root/.githooks"
src_py="$root/scripts/aikido/aikido_hook.py"
dest="${XDG_DATA_HOME:-$HOME/.local/share}/aikido-git-hooks"

case "${1:-}" in
  --status)
    echo "core.hooksPath = $(git -C "$root" config --get core.hooksPath || echo '(unset)')"
    echo "installed dir  = $dest ($(grep -m1 '^VERSION' "$dest/aikido_hook.py" 2>/dev/null || echo 'not installed'))"
    exec python3 "$src_py" status ;;
  --remove)
    git -C "$root" config --unset core.hooksPath || true
    echo "core.hooksPath unset for $root (hook files left in $dest)"; exit 0 ;;
  "" ) ;;
  *) echo "usage: $0 [--status|--remove]" >&2; exit 2 ;;
esac

current="$(git -C "$root" config --get core.hooksPath || true)"
if [ -n "$current" ] && [ "$current" != "$dest" ]; then
  echo "core.hooksPath is already set to '$current' for this repository; refusing to override it." >&2
  echo "Chain the Aikido hooks from there or unset it first." >&2
  exit 1
fi

ver() { sed -n 's/^VERSION = "\(.*\)"/\1/p' "$1" 2>/dev/null | head -1; }
new="$(ver "$src_py")"; old="$(ver "$dest/aikido_hook.py" || true)"
mkdir -p "$dest"
if [ -z "$old" ] || [ "$(printf '%s\n%s\n' "$old" "$new" | sort -V | tail -1)" = "$new" ]; then
  tmp="$(mktemp -d "$dest.XXXXXX")"
  cp "$src_hooks"/pre-commit "$src_hooks"/pre-push "$src_hooks"/post-commit "$src_py" "$tmp"/
  chmod +x "$tmp"/*
  for f in "$tmp"/*; do mv -f "$f" "$dest/$(basename "$f")"; done
  rmdir "$tmp"
  echo "installed hooks v$new into $dest"
else
  echo "kept newer installed hooks v$old in $dest (this checkout has v$new)"
fi
git -C "$root" config core.hooksPath "$dest"
echo "core.hooksPath -> $dest (applies to every worktree of this repository)"
python3 "$dest/aikido_hook.py" status || echo "NOTE: scanners missing. Run: python3 $dest/aikido_hook.py prime  (needs the Aikido MCP login/token)"
