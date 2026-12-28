# Retired: Module X (Phone Automation) and Xposed Backend

> Non-authoritative historical snapshot. Product boundaries are governed by `REQUIREMENTS.md` / `FEATURE_STATUS.md` / `CLAUDE.md`.
> Extracted from `docs/PROGRESS.md` so that a successor Agent does not treat retired capabilities as to-dos.

## Module X (Android UI Automation)

- **Decision**: Retired. AI interaction with the phone uses `adb`, not Manager Accessibility / `phone_*` MCP.
- **Removed**: Manager AccessibilityService / notification listener, Device Daemon input/power/volume/clipboard bridge, Host `automation.ts`, `phone_*` MCP, related Web entries and acceptance scripts.
- **Kept**: injection scope, module status, target process start/stop, Host HTTP/WS/MCP analysis surface.

## Xposed Backend (2026-10-11)

- **Decision**: No built-in Xposed loader; users can install LSPosed themselves if needed. The entire section is removed, leaving no experimental-backend wording.
- **Removed**: `injector/xposed/`, related build/install/verify scripts, the Device/Manager Xposed control surface and AIDL, the xposed key in `/api/backends`, and Xposed load paths in agent comments.
- **Kept**: Zygisk (official injection), Frida Gadget / eCapture (experimental scripts, not shipped), LSPlant (Java hook engine).

For a more detailed removal list and gate-count changes, see the 2026-10-11 / 2026-09-23 entries for `PROGRESS.md` in git history.
