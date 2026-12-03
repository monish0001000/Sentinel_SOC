# Sentinel NEX — Architecture & Policy Specification

**Baseline:** Sentinel SOC `v1.3.0` (`backup/pre-nex-v1.3.0` @ `371b8c4`)  
**Development Branch:** `feature/sentinel-nex-managed-environment`  
**Platforms:** Windows 10/11 (x64, .NET 8) · Android 8.0–15+ (`minSdk 26`, `targetSdk 35`)  
**Cloud Tier:** Firebase Spark (Free Tier Only)

---

## 1. Repository & Baseline Audit (Stage 1 Findings)

- **Webapp (`c2_core/UI/`):** React 18, TypeScript, Vite, Tailwind, ShadCN UI, Firebase Auth + Firestore client SDK. Existing SOC views (`Overview`, `Detection & FIM`, `Incidents`, `Threats`, `Live Logs`, `Analytics`, `Live Traffic`, `AI Analyst`, `Firewall Control`, `Policy Engine`, `Forensics`, `Endpoints`, `Endpoint Manager`, `Connect Endpoint`, `Settings`) live cleanly under `/dashboard/*`.
- **Windows Agent (`windows_agent/`):** `.NET 8` (`net8.0-windows10.0.19041.0`) solution with `Sentinel.Agent.Core`, `Sentinel.Agent.Service` (Session 0 Windows Service + SQLite durable queue + DPAPI identity store), `Sentinel.Agent.Installer` (embedded single-file setup EXE), and `Sentinel.Agent.Tests` (`27` passing unit tests).
- **Android Agent (`android_agent/`):** Kotlin foreground service (`SentinelAgentService`), `IdentityStore`, SQLite queue (`DurableQueueDb`), `SentinelDeviceAdminReceiver` (`DevicePolicyManager`), `FirebaseRestClient`, and unit tests (`AgentCoreUnitTest`).
- **Firestore Rules (`firestore.rules`):** Strict owner isolation (`isOwner(uid)`) and bound agent checks (`isEnrolledAgent(uid, endpointId)`).

---

## 2. Operating Modes & Honest Capability Boundaries

| Mode | Windows Behaviour | Android Behaviour |
|---|---|---|
| **Mode A — Normal Mode** | Standard Windows desktop (`explorer.exe`), AppLocker/RestrictRun/IFEO NEX locks removed, Explorer restrictions restored from DPAPI backup snapshot, EDR telemetry/detection continues running. | `SentinelNexLauncherActivity` component disabled; persistent Home restored cleanly; `stopLockTask()` exited; blocked non-system packages unsuspended; UserManager restrictions cleared; EDR continues running. |
| **Mode B — Protected Mode** | Launches `Sentinel.Nex.Workspace.exe` in active console desktop (`winsta0\default`), applies edition-aware AppLocker XML (Pro/Enterprise/Education where `AppIDSvc` supported) **and** Explorer `DisallowRun`/`RestrictRun` + `NexExecutionGuard` real-time process terminator for blocked EXEs, applies reversible Explorer/Settings/USB restrictions, honors app schedules, exposes DPAPI Recovery PIN unlock. | On **Device Owner** devices: enables `SentinelNexLauncherActivity`, binds `addPersistentPreferredActivity` Home, sets `setLockTaskPackages`, calls `startLockTask()`, suspends/blocks unauthorized packages (`setPackagesSuspended`), enforces `UserManager` restrictions (`no USB`, `no unknown sources`, etc.). On **Personal (non-DO)** devices: launches Workspace in soft kiosk preview mode and reports `partial` capability honestly without faking OS lockdown. |

---

## 3. Visibility vs. Enforcement Matrix

1. **Visible + Allowed:** Shown in Sentinel Workspace (`Windows` / `Android`) and permitted to execute (subject to active time schedule).
2. **Hidden + Allowed:** Hidden from Workspace tile grid (e.g., background helper tools/dependencies), still allowed to run by OS policy.
3. **Hidden + Blocked:** Excluded from Workspace **and** actively denied execution at OS layer (AppLocker / DisallowRun / Process Guard on Windows; `setPackagesSuspended` + LockTask exclusion on Android).
4. **Never Auto-Uninstalled:** Excluding or blocking an app never uninstalls software.

---

## 4. Signed Policy Lifecycle, Security & Data Model

```
Webapp Admin (Confirmed Action)
  -> Canonical Policy Payload (v, targetEndpointId, mode, apps, restrictions, schedules, nonce, expiresAt)
  -> SHA-256 Digest + HMAC-SHA256 Signature (using per-endpoint/owner NEX Signing Key)
  -> Firestore: /users/{uid}/endpoints/{endpointId}/nexDeployments/{deploymentId}
  -> Endpoint Poll / Offline Cache (SQLite + DPAPI / Private Prefs)
  -> Verify: (1) targetEndpointId, (2) expiry, (3) nonce replay check, (4) version >= activeVersion (unless rollbackAuthorized), (5) payloadSha256 & HMAC signature
  -> Apply OS Enforcement + Persist Pre-Change Snapshot
  -> Write Honest Compliance Ack: /users/{uid}/endpoints/{endpointId}/nexAcks/{ackId} (enforced | partial | rejected | expired | failed | rolled_back)
  -> Immutable Audit Record: /users/{uid}/audit/{auditId}
```

### Firestore Collections Added on Feature Branch
- `/users/{uid}/nexPolicies/{policyId}` (owner-only template library & policy version history)
- `/users/{uid}/endpoints/{endpointId}` additions: `installedApps`, `nexState` (mode, policyId, policyVersion, enforcementStatus, capabilities, lastTransitionAt)
- `/users/{uid}/endpoints/{endpointId}/nexDeployments/{deploymentId}` (owner write, enrolled agent read)
- `/users/{uid}/endpoints/{endpointId}/nexAcks/{ackId}` (enrolled agent create-only, owner read/manage)
