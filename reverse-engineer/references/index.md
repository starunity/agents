# Reverse Engineer — Resource Index

Load only the file that matches the current task. Do not load all files at once.

## Files

| File | When to open |
|------|-------------|
| `version-checks.md` | Before assuming any package API or CLI flag works. Open first whenever the task depends on tool-specific behavior. |
| `tool-recipes.md` | After confirming installed tooling. Contains minimal starter commands and scripts per tool. |
| `re-workflows.md` | When the task needs a full multi-step sequence: triage, debug session, symbolic execution, patch-and-verify, or exploit-oriented review. |

## Navigation rules

1. Always open `version-checks.md` first if you are unsure what is installed.
2. Then open only the relevant section of `tool-recipes.md` for the chosen tool.
3. Open `re-workflows.md` only for multi-step investigations or when a playbook is more useful than a single command.
4. Do not preload all files — load on demand.
