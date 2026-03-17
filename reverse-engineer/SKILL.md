---
name: reverse-engineer
description: Reverse engineering workflow for native binaries, shared libraries, firmware blobs, and exploit-oriented analysis. Use when the user asks to triage a binary, inspect ELF/PE/Mach-O behavior, trace syscalls or library calls, debug with pwndbg, script Ghidra or radare2, solve constraints with angr or Z3, emulate code with Unicorn or Triton, patch binaries with Keystone or LIEF, or check exploitation primitives with pwntools and one_gadget.
argument-hint: "[target-path] [goal]"
disable-model-invocation: true
metadata:
  author: Star Unity
  category: reverse-engineering
  environment: local-linux-re
---

# Reverse Engineer

Manual reverse-engineering skill for this Kali Linux environment.

## Toolchain available

Python packages: `pyghidra`, `r2pipe`, `pwntools`, `z3-solver`, `capstone`, `keystone-engine`, `unicorn`, `angr`, `lief`, `triton` (source-installed).
Native tools: `gdb` + `pwndbg`, `strace`, `ltrace`, `radare2`, `one_gadget`.

## Interaction policy

1. Confirm target path, architecture, file format, and objective before doing anything.
2. Confirm the work is authorized: CTF, own binary, defensive research, interoperability, or educational.
3. Start with the lightest check that can answer the question.
4. Prefer reproducible commands and short scripts over theory.
5. Maintain a running note: findings → hypotheses → evidence → next action.

## Default workflow

### Step 1 — Triage
Identify type, architecture, linkage, protections, strings, imports/exports, and obvious packer hints.
Full commands: `references/re-workflows.md` § "Native binary triage".

### Step 2 — Validate installed tooling
Before using any package API or CLI flag, run checks from `references/version-checks.md`.
Choose the toolchain only after confirming what is actually present.

### Step 3 — Pick one lane

| Goal | Preferred tools |
|------|-----------------|
| Deep static analysis | pyghidra, r2pipe, Capstone, LIEF |
| Runtime behavior | strace, ltrace, pwndbg |
| Symbolic / constraint | angr, Z3, Triton |
| Patch / emulate | Keystone, Unicorn, LIEF |
| Exploit triage | pwntools, one_gadget, pwndbg |

### Step 4 — Load only what you need

- `references/index.md` — navigation map
- `references/version-checks.md` — local version validation
- `references/tool-recipes.md` — starter commands per tool
- `references/re-workflows.md` — end-to-end playbooks
- `scripts/validate_tools.py` — run via Bash to verify all tools are functional
- `assets/requirements.txt` — pip install list for this environment

## Required output

Every analysis session must return:

1. **Target summary** — format, arch, linkage, protections.
2. **Evidence** — commands run, key offsets/functions, observations.
3. **Toolchain decision** — which tools and why.
4. **Next step** — smallest useful follow-up action.

## Safety constraints

Do not assist with:
- Unauthorized intrusion or persistence.
- Malware creation, payload delivery, or C2 development without clear authorized context.
- Illegitimate license bypass or credential theft.
- Detection evasion for offensive use.

For dual-use requests keep help focused on authorized analysis, detection, hardening, documentation, or CTF-style learning.
