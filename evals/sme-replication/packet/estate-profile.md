# Synthetic Estate Profile: `est-a1b2c3d4`

This document is a human-readable mirror of `estate-facts.json` (`avd-current-state-facts/v1`). It describes only observed synthetic configuration and telemetry -- no assessment verdicts are included.

## Snapshot metadata

- **Estate pseudonym:** `est-a1b2c3d4`
- **Cloud environment:** `commercial`
- **Region:** `centralus`
- **Collected UTC:** `2026-12-29T11:55:00Z`
- **Subscription:** `sub-11223344` (2 host pools, 6 session hosts, 1 storage account)

## Plane collection status

| Plane | Status | Reason / note |
|---|---|---|
| Azure | `collected` | Complete snapshot |
| Entra ID | `collected` | Complete snapshot |
| Intune | `collected` | Complete snapshot |
| Microsoft 365 | `partial` | `teams-ps-unavailable` (`teamsMediaOptimizationState` was not collected) |
| Power Platform | `skipped` | `not-applicable-intake` (out of scope for this estate) |

## Host pools

| Property | `hp-10000001` | `hp-20000002` |
|---|---|---|
| Host placement | `azure` | `azure` |
| Type | `Pooled` | `Personal` |
| Load balancer | `BreadthFirst` | `Persistent` |
| Max session limit | `12` | `1` |
| Session hosts total / available | `4` / `4` (`allowNewSession: 4`) | `2` / `2` (`allowNewSession: 2`) |
| VM size | `Standard_D8as_v6` (4 hosts) | `Standard_D4as_v6` (2 hosts) |
| Join & Intune | 4 Entra-joined, 4 managed, 4 compliant | 2 Entra-joined, 2 managed, 2 compliant |
| Availability zones | `2` distinct zones, `0` unpinned | `2` distinct zones, `0` unpinned |
| Trusted launch (Secure Boot + vTPM) | `4` of `4` | `2` of `2` |
| Encryption at host | `2` on, `2` off | `2` on, `0` off |
| Accelerated networking | `4` of `4` | `2` of `2` |
| OS disk tier | `0` non-Premium | `0` non-Premium |
| Hibernation enabled | not reported | `0` of `2` |
| Azure Site Recovery | not reported | `0` replicated, `2` not replicated |
| Azure Backup on session host VMs | `0` of `4` | `0` of `2` |
| Start VM on Connect | `false` | `false` |
| Scaling plan method | `dynamic` | `none` |
| Diagnostics setting | `required` | `required` |
| AMA + AVD Insights DCR | `4` of `4` | `2` of `2` |
| Scheduled agent updates | `false` | `false` |
| Cost allocation tag present | `true` (`0` untagged hosts) | `true` (`0` untagged hosts) |
| Direct user app group assignments | `0` | `0` |
| Intune orphaned devices | `0` | `0` |
| Redirection: drives | `off` | `off` |
| Redirection: clipboard | `off` | `off` |
| Redirection: printers | `off` | `off` |
| Redirection: USB | `default` (not explicitly set) | `off` |
| Defender EDR missing / vuln findings | `0` / `0` | `0` / `0` |
| Insights RTT p50 / p95 (ms) | `38` / `62` | `31` / `48` |
| Insights input delay p95 (ms) | `118` | `64` |
| Insights time to connect p95 (s) | `22` | `19` |
| Insights connection failure rate (%) | `1.8` | `1.2` |

## Profile storage account (`st-30000003`)

| Property | Value |
|---|---|
| Kind | `FileStorage` |
| SKU | `Premium_LRS` |
| Region | `centralus` |
| HTTPS only / min TLS | `true` / `TLS1_2` |
| Blob public access | `false` |
| Network default action | `Deny` |
| Private endpoint | `true` |
| Shared key access | `false` |
| Identity source | `AADKERB` |
| SMB channel encryption | `aes256-gcm-only` (AES-128-GCM not enabled) |
| SMB Multichannel | `false` |
| Azure Backup protected | `true` |
| Backup tier | `snapshot` |
| Most recent backup job | `succeeded` |

## Subscription posture (`sub-11223344`)

- **Network:** 1 VNet, 2 subnets (both with NSGs), `0` public IPs, `0` public RDP (`3389`) rules, `1` `file` private endpoint.
- **Key Vault:** 1 vault with soft delete and purge protection enabled; `0` service principal privileged roles at Tenant Root.
- **Log Analytics:** 1 workspace with 90-day retention.
- **Azure Policy:** `4` policy assignments in scope; `1` assignment in `DoNotEnforce` mode.
- **Role assignments:** `2` group assignments of `Desktop Virtualization User`.
- **Defender for Cloud:** `VirtualMachines` plan on `Standard`.
- **Budgets:** `1` budget total; `1` budget wired to an action group.
- **Advisor cost recommendations:** `2` unattached disks, `0` right-size VMs, `0` commitment recommendations.

## Entra ID (`entra`)

- `userGroupsAssigned`: `2`
- `caAvdRequiresMfa`: `enforced`
- `caAvdBreakGlassExcluded`: `false`
- `kerberosStoragePrincipalsReady`: `1`

## Intune (`intune`)

- `noPolicyMeansNoncompliant`: `true`
- `fslogixProfileConfigured`: `true`
- `multiSessionFilterPresent`: `true`
- `cloudPcFilterPresent`: `false`
- `unfilteredAllDevicesPolicies`: `1`

## Microsoft 365 (`m365`, partial collection)

- `oneDriveSilentConfigEnabled`: `true`
- `oneDriveKfmState`: `enforced`
- `m365AppsSharedComputerActivation`: `true`
- `teamsMediaOptimizationState`: **missing** (Teams PowerShell unavailable during collection; `planesCollected.m365.status` is `partial`)
