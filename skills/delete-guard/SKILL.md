---
name: delete-guard
description: Inspect, toggle, or self-test the Delete Guard (Powertools Mod) destructive command fuse and Codex delete reviewer plugin.
---

# Delete Guard (Powertools Mod)

Use this skill when the user asks to check status, toggle switches, inspect recent interceptions, or self-test the `agy-powertools-mods-delete-guard` companion plugin.

## Commands

Run from `C:\Users\Lee\.gemini\config\plugins\agy-powertools-mods-delete-guard` (or with its full path):

- View status, settings, and recent audit logs:
  `node scripts/toggle.mjs status`
- Check `~/.codex` reviewer authentication (zero token cost):
  `node scripts/toggle.mjs check-auth`
- Toggle switches or model settings:
  `node scripts/toggle.mjs set --fuse <true|false> --review-delete <true|false> --unattended <true|false> --model <id> --effort <low|medium|high|xhigh|max>`
- Dry-run a command against Layer 1 & Layer 2 rules (does not execute):
  `node scripts/toggle.mjs test "<command>"`
- Clear audit logs:
  `node scripts/toggle.mjs clear-logs`

## Safety Behavior

- Non-delete commands return plain `{"decision":"allow"}` with no `permissionOverrides` so Antigravity's native `ask` / `deny` rules are never overridden.
- Layer 1 (`enableDestructiveFuse`) hard-blocks `cmd /c rd|del /s`, dynamic-variable recursive deletes, and root/UNC/home recursive deletes locally.
- Layer 2 (`reviewOnAnyDelete`) sends any other delete command to the bundled Codex Native Guardian reviewer (`ag-guardian-host.exe`). When the model denies (or is unavailable):
  - `unattendedMode = false`: returns `force_ask` to prompt human confirmation.
  - `unattendedMode = true`: returns `deny` directly without prompting human confirmation.
