---
name: hermes-issue-42-harden-pkce-cookie
description: Autonomous Hermes skill distilled from Issue #42 (Harden PKCE cookie).
---
# Hermes Distilled Skill: Harden PKCE cookie
## Trigger & Context
* **Repository**: `org/repo` (Issue `#42`)
* **Modified Targets**: `app/auth/pkce.py`
* **Judge Verdict**: `PASS` (score `1.0`) · **Test Triage**: All tests passed.
## Verified Remediation Pattern
```python
IDLE_TTL = 900
```
