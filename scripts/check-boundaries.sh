#!/usr/bin/env bash
set -euo pipefail

# Validates architectural crate boundaries, forbids unsafe code, and checks ASCII punctuation rules.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "1. Checking crate dependency boundaries..."
if grep -E "^ykg-" "$ROOT_DIR/crates/ykg-core/Cargo.toml" >/dev/null 2>&1; then
  echo "FAIL: ykg-core must not depend on any other ykg-* workspace crate."
  exit 1
fi

for crate in ykg-crypto ykg-platform; do
  if grep -E "^ykg-(device|policies|advisories|profiles|reporting|provisioning)" "$ROOT_DIR/crates/$crate/Cargo.toml" >/dev/null 2>&1; then
    echo "FAIL: $crate violated one-way dependency DAG."
    exit 1
  fi
done

echo "2. Checking for forbidden unsafe blocks in workspace source..."
if grep -rn "unsafe " "$ROOT_DIR/crates" "$ROOT_DIR/apps" >/dev/null 2>&1; then
  echo "FAIL: unsafe code detected in workspace crates or desktop app."
  exit 1
fi

echo "3. Checking ASCII hyphen-minus and zero-emoji style policy in docs and Rust code..."
python3 - "$ROOT_DIR" <<'PY'
import pathlib, sys

root = pathlib.Path(sys.argv[1])
targets = list(root.glob("crates/**/*.rs")) + list(root.glob("apps/**/*.rs")) + list(root.glob("docs/**/*.md"))
for top in ["README.md", "ROADMAP.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md", "AGENTS.md", "MEMORY.md"]:
    p = root / top
    if p.exists():
        targets.append(p)

issues = []
for path in targets:
    text = path.read_text(encoding="utf-8")
    for lineno, line in enumerate(text.splitlines(), 1):
        for ch in line:
            code = ord(ch)
            if code in (0x2013, 0x2014) or code >= 0x2600:
                issues.append(f"{path.relative_to(root)}:{lineno}: disallowed char U+{code:04X}")

if issues:
    print("\n".join(issues[:20]))
    sys.exit(1)
print(f"Style check passed across {len(targets)} files.")
PY

echo "4. Checking production repository hygiene (no .gitignore, local agent files, internal docs, or demo-mode)..."
FORBIDDEN_PATHS=(
  ".gitignore"
  ".agents"
  ".claude"
  ".gskills-lock.json"
  "AGENTS.md"
  "CLAUDE.md"
  "MEMORY.md"
  "ROADMAP.md"
  "docs/PRD.md"
  "docs/adr"
  "docs/architecture"
  "docs/developer-guide"
  "docs/diagrams"
  "docs/research"
  "docs/ui-ux"
  "docs/security"
)
for rel in "${FORBIDDEN_PATHS[@]}"; do
  if [ -e "$ROOT_DIR/$rel" ]; then
    echo "FAIL: forbidden local/dev-only path present in production repo: $rel"
    exit 1
  fi
done
if grep -rn "demo-mode\|--demo" "$ROOT_DIR/apps" "$ROOT_DIR/crates" "$ROOT_DIR/docs" "$ROOT_DIR/README.md" >/dev/null 2>&1; then
  echo "FAIL: demo-mode references must not exist in the production repository."
  exit 1
fi
echo "Production hygiene check passed."

echo "All boundary and style checks passed."
