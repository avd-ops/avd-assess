# Gap: migration readiness and profile transition paths

**Searched (2026-10-27; updated 2026-12-24):** Microsoft Learn (Entra Kerberos for Azure Files, FSLogix storage options, Cloud Adoption Framework AVD migration scenario, OneDrive VDI support, Windows 365 Migration API, ARM subscription directory transfer), the AVD review checklist, and the Well-Architected Framework reliability checklist. **Not found:** a single deterministic decision table that joins Active Directory to Entra ID readiness, brownfield pool disposition across in-place, control-plane overlay, hybrid-bridge, and clean-greenfield paths, and the selection rule across the five user profile transition paths.

**What we write.** Three deterministic classifications for brownfield AVD, managed or brokered AVD, Windows 365, Remote Desktop Services (RDS), other-cloud VDI, physical endpoints, and third-party VDI source pools before wave planning.

## 1. AD-to-Entra readiness gate

Each user group or source pool is classified into one of three readiness outcomes from its discovered application dependencies, user identity sync state, and profile container format:

| Outcome | When it applies | Citations |
|---|---|---|
| `Ready (EntraOnly)` | Session hosts and user profiles can operate on Entra ID join with Entra Kerberos (`AADKERB`) or OneDrive Known Folder Move (KFM) without remediation. | `ref:avd-security-guide#trust-boundary`, `ref:files-entra-kerberos#cloud-only-and-hybrid`, `ref:files-entra-kerberos#clients-entra-joined` |
| `Remediate First` | Pool can move to `EntraOnly` after converting host join mode, transforming legacy profile containers, or retiring blocked applications. | `ref:caf-avd-deploy#app-remediation-blocks`, `ref:avd-fslogix-storage#tier-by-workload` |
| `Blocked (Requires AD DS)` | Pool requires Active Directory Domain Services join due to explicit identity constraints, US Government cloud-only Azure Files Entra Kerberos limits, or unsynced SIDs on existing FSLogix containers without KFM. | `ref:files-entra-kerberos#hybrid-acl-line-of-sight`, `ref:fslogix-entra-profile#cloud-only-commercial-only`, `ref:caf-avd-assess#application-questions`, `gap:intake` |

## 2. Brownfield pool disposition

| Disposition | When it applies | Action | Citations |
|---|---|---|---|
| `in-place-upgrade` | Source pool is already on native AVD, matches the target `EntraOnly` identity lane, sits in an allowed target region, and has a compatible landing-zone structure. | Update landing-zone parameters and perform blue/green session host rotation. | `ref:waf-reliability-checklist#RE:05`, `gap:migration-readiness` |
| `control-plane-overlay-decouple` | Source pool is native AVD managed by an automation or MSP overlay (no broker agent swap). | Replace autoscale, image pipelines, monitoring, and RBAC delegations before removing only the overlay resource group. | `gap:migration-scenarios`, `gap:migration-delivery` |
| `control-plane-overlay-attach` | Native AVD keeps its ARM host pools and `RDAgent` while attaching a management or partner App Attach overlay. | Disable competing native autoscale, clarify IaC ownership boundaries, and integrate partner RBAC/agents. | `ref:avd-app-attach-partners#control-plane-and-named-pipe-integration`, `gap:migration-scenarios` |
| `side-by-side-migrate` | Source pool is on RDS, a third-party VDI platform, brokered AVD, AD-joined legacy AVD, Windows 365, other-cloud VDI, or outside target regions. | Deploy target subscription stamp and transition users and profiles in waves. | `ref:caf-avd-deploy#persona-iterations`, `ref:avd-move-resources#no-arm-resource-move`, `gap:migration-readiness` |
| `hybrid-bridge-phased` | Latency-sensitive or data-residency workloads cannot move compute to Azure in wave 1. | Bridge onto AVD Hybrid (Arc) or AVD on Azure Local to standardize Windows App first, then shift eligible pools to Azure. | `ref:avd-hybrid-overview#arc-enabled-hosts`, `ref:avd-azure-local#no-mixed-pools`, `gap:hybrid-scope` |
| `clean-greenfield-rebuild` | Migration crosses a Microsoft Entra tenant boundary or sovereign cloud boundary (Commercial to US Government or air-gapped enclave). | Rebuild tenant, identity, networking, control plane, images, and session hosts cleanly in the target boundary; transfer sanitized data only. | `ref:azure-sub-tenant-transfer#rbac-and-mi-break`, `ref:azure-government-avd#usgov-portal-and-arm`, `gap:migration-scenarios` |

## 3. Five profile transition paths

Per persona and wave (`avd-wave-plan/v1`, Contract C29), one of five profile transition paths is selected (aligning `migration-readiness.md` with `contracts/schemas/wave-plan.schema.json`):

| Path ID | Title | When it applies | Citations |
|---|---|---|---|
| `path-1-fresh-kfm` | Fresh FSLogix profile + OneDrive Known Folder Move (KFM) | OneDrive KFM is active or local profile state is under 1 GiB (or clean greenfield / physical-PC / W365-to-AVD reset). | `ref:onedrive-vdi#silent-config-and-kfm`, `ref:onedrive-vdi#files-on-demand-vdi`, `gap:migration-readiness` |
| `path-2-azcopy-sid-guard` | AzCopy pre-stage + cutover delta sync with SID/ACL guard | Source profiles are FSLogix VHD(X) and hybrid Entra ID users retain matching `onPremisesSecurityIdentifier` for `AADKERB` (SMB share AES-SHA1 upgraded). | `ref:files-entra-kerberos#cloud-only-and-hybrid`, `ref:files-entra-kerberos#hybrid-acl-line-of-sight`, `ref:fslogix-entra-profile#kerberos-rc4-to-aes-sha1`, `gap:migration-readiness` |
| `path-3-profile-transform` | Profile transformation bridge | Source profiles are RDS User Profile Disks (UPD), roaming profiles, third-party VDI containers, or cross a SID boundary. | `ref:avd-fslogix-storage#azure-files-default`, `ref:avd-fslogix-storage#tier-by-workload`, `ref:fslogix-entra-profile#kerberos-rc4-to-aes-sha1`, `gap:migration-readiness` |
| `path-4-cross-cloud-smb-sync` | Cross-cloud and on-premises SMB sync | Source profiles or shares reside on AWS FSx, AWS S3 (AppStream), GCP Filestore, or on-premises SAN/NAS SMB shares syncing to Azure Files or Azure Local SMB. | `ref:files-entra-kerberos#cloud-only-and-hybrid`, `ref:fslogix-entra-profile#kerberos-rc4-to-aes-sha1`, `gap:migration-scenarios` |
| `path-5-cloudpc-intune-reset` | Cloud PC / Intune state-reset with OneDrive KFM | Target is Windows 365 Enterprise or Frontline Cloud PCs (or Entra-native personal desktops) using Intune hydration and OneDrive KFM. Personal AVD VMs in Commercial cloud may alternatively use the Windows 365 Migration API when all VHD snapshot constraints pass. | `ref:onedrive-vdi#silent-config-and-kfm`, `ref:win365-migration-api#vhd-snapshot-only-constraints`, `gap:migration-scenarios` |
