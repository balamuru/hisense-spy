# hisense-spy Workspace Rules

These rules apply to all coding-agent sessions operating in the `hisense-spy` repository.

## 1. Always Load the Project Skill First

Before running ADB commands, probing the TV, or building/modifying collectors and dashboards, read and follow:
- `.agents/skills/hisense-tv-spy/SKILL.md`
- `.agents/skills/hisense-tv-spy/references/learnings.md` (when troubleshooting commands, interpreting packages, or adding new telemetry parsers)

## 2. Passive-First Safety Invariant

- **Default mode is strictly read-only.** Do **not** mutate TV state (`pm disable-user`, `pm uninstall`, `settings put`, `cmd appops set`, `cmd netpolicy`, `am force-stop`, `input keyevent`, rebooting, or installing APKs) unless the user explicitly asks for that specific change in the current turn.
- Always prefer non-destructive inspection (`dumpsys`, `pm list`, `settings list`, `/proc/net/*`, `logcat -d`).

## 3. Privacy & PII Hygiene

- Telemetry dumps from the TV (especially `dumpsys jobscheduler`, `dumpsys account`, `logcat`, `dumpsys connectivity`, and Google Play Services output) can contain personal email addresses, Google account identifiers, Wi-Fi SSIDs/credentials, ISP IPv6 prefixes, hardware MAC addresses, or viewing history.
- **Never commit personal or LAN-identifying data** (emails, account IDs, tokens, hardware MAC addresses, ISP IPv6 prefixes, Wi-Fi SSIDs, or exact watch history) into `README.md`, `SKILL.md`, `references/learnings.md`, or committed source/test fixtures.
- Store real local device identifiers (`TV_HOST`, `TV_MAC`, `TV_NAME`, `TV_ADB_PORT`) exclusively in the gitignored `.env` file.

## 4. Recursive Self-Improvement Protocol (Mandatory)

This repository maintains a living skill that must improve with every coding-agent session.

**Trigger:** Before ending any session (or immediately after a meaningful discovery) in which you:
1. Verified a new ADB command, `dumpsys` flag, `/proc` file, or local TV API endpoint (or found one that breaks/changes on this firmware);
2. Identified the behavior, domain, or risk category of a Hisense / VIDAA / MediaTek / Google TV package;
3. Fixed a parsing edge case, reconnection bug, IPv6/UID mapping quirk, or ADB timeout issue;
4. Changed the TV's IP, ADB port, firmware build, or project architecture;

**Required Actions:**
1. **Update `.agents/skills/hisense-tv-spy/references/learnings.md`** with a dated entry (`YYYY-MM-DD`) capturing the exact command, observed behavior, and takeaway (no PII).
2. **Promote durable rules/commands into `.agents/skills/hisense-tv-spy/SKILL.md`** — add newly verified commands to the working table, move broken ones to the "Avoid / Restricted" section, and prune outdated or duplicate advice so `SKILL.md` stays concise (< 300 lines).
3. **Sync `README.md`** if setup instructions, architecture, or user-facing commands changed.
4. **Report the skill update** in one short line in your final response to the user (e.g., *"Updated `hisense-tv-spy` skill with X."*). If nothing new was learned during a trivial turn, skip editing to avoid noise.
