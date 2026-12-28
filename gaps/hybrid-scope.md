# Gap: what a hybrid and Azure Local assessment can judge, and where Azure Arc helps on-premises

**Searched (2026-11-09; updated 2026-12-28):** the AVD Hybrid overview and deployment guides (`ref:avd-hybrid-overview`, `ref:avd-hybrid-deploy`), the AVD on Azure Local overview and workload architecture guide (`ref:avd-azure-local`, `ref:avd-azure-local-workload`), the Azure Arc-enabled servers overview and Run command documentation (`ref:arc-servers-overview`, `ref:arc-servers-run-command`), the Azure Local release, billing, OEM licensing, disconnected operations, and baseline architecture docs (`ref:azure-local-releases`, `ref:azure-local-billing`, `ref:azure-local-oem-license`, `ref:azure-local-disconnected`, `ref:azure-local-baseline`), the AVD review checklist (`ref:review-checklists-avd`), the family knowledge bases and the web. **Not found:** any item in the AVD review checklist for AVD Hybrid or AVD on Azure Local, an open decision rule comparing AVD Hybrid against Azure Local when workloads must remain on-premises, or a method stating which parts of an on-premises desktop estate Azure Arc can evidence and operate versus where agentless discovery or broker exports are still required.

## Two on-premises host paths, with different boundaries

When residency, latency to local hardware or legacy back-end dependencies keep session hosts on-premises, Microsoft offers two paths that share the Azure control plane (`ref:avd-hybrid-overview#arc-enabled-hosts`, `ref:avd-azure-local#no-mixed-pools`):

| Dimension | AVD Hybrid (Arc-enabled servers) | AVD on Azure Local |
|---|---|---|
| Underlying host | Existing on-premises hypervisor virtual machines or dedicated headless physical servers (`ref:avd-hybrid-overview#arc-enabled-hosts`) | Registered Azure Local 23H2 or later hyperconverged cluster (`ref:avd-azure-local#multisession-and-shortpath`) |
| Windows 10/11 Enterprise multi-session | Not supported (`ref:avd-hybrid-overview#no-client-multisession`) | Supported (`ref:avd-azure-local#multisession-and-shortpath`) |
| Supported OS | Windows Server 2016-2025 (VM or headless physical) and single-session Windows 10/11 Enterprise (VM or dedicated rack-mounted headless host) (`ref:avd-hybrid-overview#supported-os`) | Windows 10/11 Enterprise multi-session or single-session, Windows Server 2019-2025 (`ref:avd-azure-local#multisession-and-shortpath`) |
| Directory join | Client OS: Entra, AD DS or hybrid join; Windows Server: AD DS or hybrid join only (`ref:avd-hybrid-deploy#join-types-by-os`) | AD DS or hybrid join in the portal; native Entra join via PowerShell or templates (`ref:avd-azure-local#entra-join-outside-portal`) |
| Native AVD autoscale, Start VM on Connect, power management and session host configuration | Not supported; the operator manages provisioning and power (`ref:avd-hybrid-overview#no-platform-lifecycle`) | Managed through Azure and Azure Local (`ref:avd-azure-local#multisession-and-shortpath`) |
| Host registration | Connected Machine agent, host pool managed identity with `Reader` on the Arc resource group, and `Microsoft.AzureVirtualDesktop.CloudDeviceExtension` (`ref:avd-hybrid-deploy#hostpool-identity-reader`, `ref:avd-hybrid-deploy#cloud-device-extension`) | Connected Machine agent installed automatically during portal deployment (`ref:avd-azure-local#connected-machine-agent`) |
| Licensing and fees | OS entitlement plus AVD Hybrid user license (`ref:avd-hybrid-overview#hybrid-licensing`) | User access rights, Azure Local service fee, and per-active-vCPU fee (`ref:avd-azure-local#three-part-pricing`) |

## What Azure Arc gives an on-premises assessment and operation - and what it does not

1. **AVD Hybrid session host registration:** Required for every AVD Hybrid session host (`ref:avd-hybrid-overview#arc-enabled-hosts`, `ref:avd-hybrid-deploy#cloud-device-extension`) and for Azure Local session hosts (`ref:avd-azure-local#connected-machine-agent`).
2. **Resource Graph inventory when Arc is already deployed:** Connected machines appear as `Microsoft.HybridCompute/machines` resources in Azure Resource Graph (`ref:arc-servers-overview#azure-resource-projection`), giving OS, SKU, core and memory counts, domain status and tags with Reader access at no extra cost. Where Arc is not already deployed on an on-premises source estate, rolling out agents solely for a read-only assessment is unnecessary overhead; an agentless discovery export is preferred.
3. **Outbound-only remote script execution (`Run command`):** Built into the Connected Machine agent (`ref:arc-servers-run-command#agent-script-execution`, `ref:arc-servers-run-command#free-control-plane`), allowing an operator to run read-only inventory collectors or approved host diagnostics from Azure CLI, PowerShell or REST over outbound HTTPS without opening inbound RDP, WinRM or VPN paths.
4. **Monitoring and change tracking:** Arc-enabled servers accept the Azure Monitor Agent and data collection rules (`ref:arc-servers-overview#ama-and-extensions`), feeding the same Log Analytics tables as Azure session hosts (`gap:monitoring-scope`).
5. **What Arc cannot see:** Arc inventories the machine OS, not on-premises desktop brokers, session collections, published applications or profile shares. Assessing an existing on-premises RDS or third-party VDI farm still requires a broker and profile inventory alongside machine facts.

## Collector facts for hybrid and Azure Local

All C11 facts emit counts, booleans, or closed enums at host-pool or estate grain so no machine name, resource group name, domain, principal ID, or IP address leaves the collector (`contracts/README.md`):

| Fact | Grain | What it measures | Source |
|---|---|---|---|
| `c11.hostPool.hostPlacement` | `hostPool` | Closed enum `azure`, `azure-local`, `avd-hybrid`, or `mixed` (`ref:avd-azure-local#no-mixed-pools`, `ref:avd-hybrid-overview#arc-enabled-hosts`) | AVD session host resource link and Resource Graph |
| `c11.hostPool.sessionHosts.azureLocalHosts` | `hostPool` | Session hosts in the pool backed by `Microsoft.AzureStackHCI/virtualMachineInstances` | AVD session host resource link and Resource Graph |
| `c11.hostPool.sessionHosts.arcConnected` | `hostPool` | Session hosts in the pool backed by an Arc-enabled server (`Microsoft.HybridCompute/machines`) | AVD session host resource link and Resource Graph |
| `c11.hostPool.sessionHosts.arcAgentDisconnected` | `hostPool` | Arc-backed session hosts whose Connected Machine agent status is not `Connected` | Resource Graph `HybridCompute/machines` |
| `c11.hostPool.sessionHosts.cloudDeviceExtensionFailed` | `hostPool` | Arc-backed session hosts where `Microsoft.AzureVirtualDesktop.CloudDeviceExtension` is not `Succeeded` (`ref:avd-hybrid-deploy#cloud-device-extension`) | Resource Graph `HybridCompute/machines/extensions` |
| `c11.hostPool.arcResourceGroupReaderAssigned` | `hostPool` | Optional boolean indicating whether the host pool managed identity holds `Reader` (or higher) on every resource group holding its Arc-enabled servers (`ref:avd-hybrid-deploy#hostpool-identity-reader`); omitted when RBAC role assignments cannot be read | Host pool identity and ARM role assignments |
| `c11.hostPool.sessionHosts.clientMultisessionOnHybrid` | `hostPool` | Windows 10 or 11 Enterprise multi-session hosts in an `avd-hybrid` pool (unsupported, `ref:avd-hybrid-overview#no-client-multisession`) | Resource Graph `HybridCompute/machines` |
| `c11.hostPool.sessionHosts.windowsServerEntraOnlyOnHybrid` | `hostPool` | Entra-only Windows Server hosts in an `avd-hybrid` pool lacking AD DS or hybrid join (unsupported, `ref:avd-hybrid-deploy#join-types-by-os`) | Resource Graph `HybridCompute/machines` |
| `c11.azureLocal.clusters` | `estate` | Total Azure Local clusters under estate `/azureLocal` (`Microsoft.AzureStackHCI/clusters`) | Resource Graph `AzureStackHCI/clusters` |
| `c11.azureLocal.clustersRegistered23h2Plus` | `estate` | Azure Local clusters registered at 23H2 or newer under estate `/azureLocal` (`ref:avd-azure-local#multisession-and-shortpath`) | Resource Graph `AzureStackHCI/clusters` |
| `c11.azureLocal.customLocations` | `estate` | Custom locations under estate `/azureLocal` (`Microsoft.ExtendedLocation/customLocations`) | Resource Graph `ExtendedLocation/customLocations` |

When RBAC role assignments cannot be read on Arc resource groups, the collector omits `arcResourceGroupReaderAssigned` rather than emitting `false` and records a `planeCollectionState` entry with `status: "partial"` and `reason: "insufficient-scope"`. The assessment engine maps that omission deterministically to `unknown`.

## Promoted checks in `method.json`

All six hybrid and Azure Local checks are promoted into `method.json` (`v12`). Pool-level evaluation follows strict precedence `gap > warn > unknown > pass`, and empty pools (`sessionHosts/total < 1`) evaluate to `not-applicable`:

| Check | Applies when | pass | warn | gap | unknown |
|---|---|---|---|---|---|
| `asm-hybrid-no-mixed-pool` | `sessionHosts/total >= 1` | `hostPlacement != "mixed"` (`ref:avd-azure-local#no-mixed-pools`, `ref:avd-hybrid-overview#arc-enabled-hosts`) | | `hostPlacement == "mixed"` | Placement not read |
| `asm-hybrid-hostpool-identity-reader` | `sessionHosts/total >= 1` and `sessionHosts/arcConnected >= 1` | `arcResourceGroupReaderAssigned == true` (`ref:avd-hybrid-deploy#hostpool-identity-reader`) | | `arcResourceGroupReaderAssigned == false` | `arcResourceGroupReaderAssigned` omitted with `planeCollectionState: insufficient-scope` |
| `asm-hybrid-arc-extension-healthy` | `sessionHosts/total >= 1` and `sessionHosts/arcConnected >= 1` | `cloudDeviceExtensionFailed == 0` and `arcAgentDisconnected == 0` (`ref:avd-hybrid-deploy#cloud-device-extension`) | `arcAgentDisconnected > 0` with `cloudDeviceExtensionFailed == 0` (Wave-2 evaluator rule) | `cloudDeviceExtensionFailed > 0` | Extension or Arc machine status not read |
| `asm-hybrid-no-native-autoscale` | `sessionHosts/total >= 1` and `hostPlacement == "avd-hybrid"` | `scalingPlan/method == "none"` and `startVmOnConnect == false` (`ref:avd-hybrid-overview#no-platform-lifecycle`) | `scalingPlan/method != "none"` or `startVmOnConnect == true` | | Scaling plan or power setting not read |
| `asm-hybrid-supported-os` | `sessionHosts/total >= 1` and `hostPlacement in ["avd-hybrid", "mixed"]` | `clientMultisessionOnHybrid == 0` and `windowsServerEntraOnlyOnHybrid == 0` (`ref:avd-hybrid-overview#supported-os`) | | `clientMultisessionOnHybrid > 0` (`ref:avd-hybrid-overview#no-client-multisession`) or `windowsServerEntraOnlyOnHybrid > 0` (`ref:avd-hybrid-deploy#join-types-by-os`) | OS SKU or join facts not read |
| `asm-azure-local-cluster-readiness` | Estate has any pool with `hostPlacement == "azure-local"` (`not-applicable` otherwise) | `clusters >= 1`, `clustersRegistered23h2Plus >= clusters`, and `customLocations >= 1` (`ref:avd-azure-local#multisession-and-shortpath`) | | `clusters < 1`, `clustersRegistered23h2Plus < clusters`, or `customLocations < 1` (`ref:azure-local-releases#23h2-eos-april-2026`) | `/azureLocal` unread in C11 facts |

### Wave-2 evaluator contracts

Two promoted checks carry explicit Wave-2 evaluator logic in `avd_deployment_validator.ps1` beyond single-condition JSON schema predicates:

- **`asm-hybrid-arc-extension-healthy`:** Because `assess-method.schema.json` permits one `onFail` disposition (`gap` or `warn`) per rule, `method.json` declares `onFail: "gap"` on `sessionHosts/cloudDeviceExtensionFailed > 0` while listing `c11.hostPool.sessionHosts.arcAgentDisconnected` in `facts`. The Wave-2 evaluator evaluates `cloudDeviceExtensionFailed > 0` as `gap` and `arcAgentDisconnected > 0` (without failed extensions) as `warn` under `gap > warn > unknown > pass`, avoiding false `gap` findings for deallocated or maintenance hosts.
- **`asm-azure-local-cluster-readiness`:** Because `assess-method.schema.json` cannot join `/subscriptions/*/hostPools/*` with estate-grain `/azureLocal` or compare `clustersRegistered23h2Plus >= clusters` dynamically, the Wave-2 evaluator gates this check on pools with `hostPlacement == "azure-local"`: it emits `not-applicable` when no `azure-local` host pool exists, `unknown` when `/azureLocal` is unread, `gap` when `clusters < 1`, `clustersRegistered23h2Plus < clusters`, or `customLocations < 1`, and `pass` when all three cluster readiness conditions hold.

## Regional, preview, scale, and lifecycle caveats

- **Azure Government preview boundary:** AVD on Azure Local in Azure Government is preview-only on 23H2 or newer and does not support portal provisioning (`ref:avd-azure-local#usgov-preview-no-portal`).
- **Azure Local 23H2 end of support:** Azure Stack HCI 23H2 OS (`10.0.25398`) reached end of support in April 2026; prefer supported releases within the N-6 release train window (`ref:azure-local-releases#23h2-eos-april-2026`).
- **Azure Arc PrivateLinkScope limit:** Arc-enabled servers and VM extensions have no resource group instance cap, whereas Azure Arc `PrivateLinkScope` resources remain subject to the standard 800-per-resource-group limit (`ref:arc-servers-overview#privatelinkscope-800-per-rg`).
- **Disconnected operations (`L3`) exclusion:** Azure Local disconnected operations exclude Azure Virtual Desktop from supported services (`ref:azure-local-disconnected#supported-services-omit-avd`), because AVD on Azure Local requires the Azure-hosted brokering control plane (`ref:avd-azure-local#requires-azure-broker-not-standalone`).
- **Trial and residual billing:** New Azure Local deployments receive a 60-day free trial after registration (30-day trial when adding external storage to an existing L1 instance), and version 2504+ bills from the Azure Local ARM resource until deleted or disconnected for more than 31 days (`ref:azure-local-billing#60-day-free-trial`, `ref:azure-local-billing#l1-l2-l3-tiers`, `ref:azure-local-billing#residual-billing-31-days`).
- **OEM licensing with external storage:** Prepaid Azure Local OEM licenses cover hyperconverged OS and Windows Server guest VMs for hardware lifetime on uniform nodes (`ref:azure-local-oem-license#oem-hardware-lifetime`), while OEM-licensed deployments using external storage follow separate pricing terms and L2 rates not waived by Azure Hybrid Benefit (`ref:azure-local-baseline#oem-external-storage-terms`).

## Non-Azure clouds and Entra-only profile storage

AVD Hybrid's Arc-enabled server model applies equally to non-Azure public clouds (such as Google Cloud Compute Engine via `avd-gcp`, emitting contract C32 `avd-gcp-outputs/v1`) as well as on-premises hypervisors. Two operational rules carry across every non-Azure platform:

- **Platform owns lifecycle and egress:** The hosting cloud or hypervisor owns VM provisioning, power schedules, and outbound-only TCP `443` / optional UDP `3478` egress (blocking inbound internet RDP `3389`).
- **Entra-only profile storage:** Third-party managed SMB services (such as Google Cloud NetApp Volumes) require Active Directory Domain Services and do not support workgroup mode or native Entra ID / Entra Kerberos authentication. Entra-joined only AVD Hybrid deployments without AD DS must use **local profiles** (for single-session personal desktops) or **Azure Files with Microsoft Entra Kerberos**.

