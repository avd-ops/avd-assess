# avd-assess

Part of [avd-ops](https://avd-ops.dev/), the open toolkit for Azure Virtual Desktop.

An open, curated methodology for assessing Azure Virtual Desktop estates: what to collect, how to judge it, what good looks like, and how to score it. It is a research index. It links to what Microsoft and the community already publish, pinned so a reader can see exactly what each source said on the day we read it. It adds what our own runs observed about those sources, and it writes new method only where nothing exists.

Where it sits in the family: [avd-landing-zone](https://github.com/avd-ops/avd-landing-zone) is how an estate is built and changed from here, [avd-current-state](https://github.com/avd-ops/avd-current-state) is what is there now, and avd-assess is what it should be, and why: the map and the dictionary both engines read, from the standards to the endpoint map. It also serves as the **public community organizational second brain** -- mapping engineers and agents directly to pinned Source-of-Truth (SOT) references wherever they live via [routing.yaml](routing.yaml), composable [recipes/](recipes/README.md), golden [routing evals](evals/routing-golden.json), and [llms.txt](llms.txt) -- and holds the [foundation contracts](contracts/README.md), the formats those three repos exchange, which work the same with or without the layers above them.

> [!WARNING]
> **Community research project. Use at your own risk. No warranty.**
>
> - This is my own personal project, built on my own time **for research and learning**. It is **not affiliated with, endorsed by or supported by my employer or Microsoft**, and it does not represent their views, products or guidance. It is not an official Microsoft methodology.
> - Nothing here is a production-readiness certification, a compliance attestation or a security audit. Check every recommendation against its source and try it in a lab first.
> - It is provided **"as is", without warranty of any kind**, under the [MIT License](LICENSE). You use it at your own risk.
> - **Contributions and forks are welcome and encouraged.** See [Contributing](#contributing).

## How it connects

| Direction | Repo | Relationship |
|---|---|---|
| Front door | [avd-ops](https://github.com/avd-ops/avd-ops#readme) | Overview, [repo page](https://avd-ops.dev/docs/repos/avd-assess.html), [research thesis & pre-registered design](https://github.com/avd-ops/avd-ops/blob/main/docs/thesis/research-design.md), and published standards library |
| Sibling | [avd-current-state](https://github.com/avd-ops/avd-current-state#readme) | Runs `method.json` and `endpoints.json` at a pinned commit to collect & validate |
| Sibling | [avd-landing-zone](https://github.com/avd-ops/avd-landing-zone#readme) | Targets remediation hints and landing zone parameters (`dimensions.yaml`) |
| Downstream | [avd-migrate](https://github.com/avd-ops/avd-migrate#readme) | Consumes `C11`/`C19`/`C27` schemas to emit `C14` target-state manifests |
| Downstream | [avd-benchmark](https://github.com/avd-ops/avd-benchmark#readme) | Implements Tier 1 synthetic profiles and emits `C25` evidence |
| Downstream | [avd-linecheck](https://github.com/avd-ops/avd-linecheck#readme) | Reads `endpoints.json` at a pinned commit for browser network checks |
| Downstream | [avd-remediate](https://github.com/avd-ops/avd-remediate#readme) | Grounds triage in `ref:`/`obs:` claims and `C21`/`C24` schemas |
| Intelligence | [avd-second-brain](https://github.com/avd-ops/avd-second-brain#readme) | Cites pinned claims, baselines, and the security review map |

## Start here: the methods

| Method | Answers |
|---|---|
| [Collection](methods/collection.md) | What to collect about an estate, from where, and how private each fact is |
| [Assessment](methods/assessment.md) | How to judge what was collected against published recommendations |
| [Remediation](methods/remediation.md) | How reviewed findings become an ordered plan of landing zone changes (contract C24) |
| [Targets and benchmarks](methods/targets-benchmarks.md) | What good looks like, as numbers with their sources |
| [AVD deployment landscape](benchmarks/deployment-landscape.md) | Maintained catalog of active, retired, and adjacent AVD deployment options, dev statuses, and `avd-benchmark` eligibility/coverage ([JSON](benchmarks/deployment-landscape.json)) |
| [Scoring](methods/scoring.md) | How outcomes roll up, and which design decisions the evidence can support |
| [Sample check](methods/sample-check.md) | A short, point-in-time health check of measured user experience, built on the four above |
| [Baseline profile](methods/baseline-profile.md) | What good looks like for a host pool of each workload class: experience, utilization, density |
| [Tune and rightsize](methods/tune-rightsize.md) | A repeatable loop to move a running estate toward its profile at the lowest cost that keeps it there |
| [Use cases](methods/use-cases.md) | Who uses the estate for what (personas, apps, performance, security and compliance needs), and what that says it should be |
| [Design tracks](methods/design-tracks.md) | Two-axis Near-Zero vs. E5 (plus optional E7 Frontier) methodology, shelfware and overhead math, and licensing traps ([tracks.yaml](tracks.yaml)) |
| [FinOps](methods/finops.md) | How to judge what an estate costs against Microsoft's and the FinOps Framework's guidance, and which repo holds which part |
| [Security](methods/security.md) | How to judge an estate's security against Microsoft's AVD guidance, and which repo holds which part |
| [Entra ID and identity](methods/entra.md) | How session hosts join, how users sign in with single sign-on and Conditional Access, how Azure Files Kerberos is wired, and how app groups and admin roles are assigned |
| [Remote protocol and session](methods/remote-protocols.md) | How sessions reach their hosts: RDP transport, Shortpath and Multipath, judged against the networks users connect from, plus the session settings that ride on it |
| [Intune and host management](methods/intune.md) | How hosts and client devices are managed: Intune enrollment, settings, baselines, compliance, apps and updates on multi-session, against Group Policy where an estate keeps it |
| [Desktop DevOps (AVD, Windows 365 and Intune)](methods/desktop-devops.md) | How DevOps and GitOps apply across pooled AVD, personal AVD, Windows 365 Cloud PCs and physical endpoints: platform filters, dual FinOps, policy-PR vs. runtime execution, and the six-stage lifecycle ([full writeup](docs/desktop-devops.md)) |
| [Microsoft 365 and collaboration](methods/m365.md) | How Microsoft 365 Apps shared computer activation, OneDrive Known Folder Move and Files On-Demand, Teams media optimization, and multimedia redirection are configured for AVD |
| [Power Platform and low-code governance](methods/power-platform.md) | How Power Platform environments, DLP connector policies, VNet integration, and Power Automate Desktop machine groups are governed when used with AVD |
| [Troubleshooting and diagnostics](methods/diagnostics.md) | Which source answers which symptom, the triage flow per symptom, the error-code map, and the diagnostic facts proposed for the collector |
| [Network](methods/network.md) | How to judge an estate's network, Azure side and client side (AVD Private Link on both), and what can be measured from outside |
| [Reliability](methods/reliability.md) | How to judge zones, backup, continuity and disaster recovery against the workload's own targets, and why only a test proves recovery |

Every step on those pages cites one of three things:

- **`ref:`** a claim from a published source, in [references/](references/). Each source is pinned to a commit or a dated version. We keep a claim ID and one line in our own words, never the source's text.
- **`obs:`** what our own runs showed about a claim, in [observations/](observations/): agrees, disagrees, extends, or not yet tested, with links to the evidence.
- **`gap:`** method we wrote because no source covers it, in [gaps/](gaps/). Each gap says what was searched and not found, and is retired when a source appears.

The [use case library](use-cases.yaml) holds common AVD use cases (task worker, knowledge worker, developer, graphics, contact center, contractor, external customer, plus overlays such as regulated data or an app that can't share a host) as cited starting points for the [use case method](methods/use-cases.md): each says what it usually needs, what usually goes wrong, and what would move a persona elsewhere. How it is built is in [gaps/use-case-library.md](gaps/use-case-library.md).

The [gold-standard registry](gold-standards.yaml) names, for each metric, the claim the methods treat as the reference and its standing (candidate, gold, baseline or demoted). How an entry is promoted or demoted is in [gaps/gold-standards.md](gaps/gold-standards.md).

## The map

Beyond the methods, this repo holds the **map**: one row for every detail an AVD estate is built and assessed by, in [dimensions.yaml](dimensions.yaml), each in one pillar of [pillars.yaml](pillars.yaml). A row says what the detail decides, which pinned upstream claims (or which gap page) say what good is, the facts that measure it, the checks that judge it and the landing zone parameters that set it. It is not a shadow source: where a source exists the row links to it and restates nothing. [map.json](map.json) is the same map as JSON (contract C20, `avd-assess-map/v1`) with the [baselines](baselines.yaml), the [use case library](use-cases.yaml) and the [gold-standard registry](gold-standards.yaml), for readers such as the standards library. The [security review map](security-review.yaml) (`security-review.json`, `avd-assess-security-review/v1`) indexes what a security reviewer needs to approve deploying AVD with the family: what each repo does, the pinned file that does or proves it, how strong that evidence is, what the operator still owns and the gaps ([how it is read](methods/security.md#reviewing-a-deployment)). A pillar's status in `pillars.yaml` says whether its rows exist yet; the weekly [pins workflow](.github/workflows/pins.yml) reports which checklist items and landing zone parameters still have no row, and which pins have moved.

## The endpoint map

[endpoints.yaml](endpoints.yaml) lists the AVD endpoints the family's tools probe or report as not tested: one row per endpoint, each citing the pinned Learn claim that lists it, with where a probe of it means something (a browser on the user's device, a native tool on the device, or a session host), whether a failure moves a tool's verdict, and the service tag in place of any address. [endpoints.json](endpoints.json) is the same map as JSON (contract C20, `avd-assess-endpoints/v1`) with a view per vantage: the rows it may probe and the rows it must report as not tested. avd-current-state's endpoint check and avd-linecheck's AVD pack read it at a pinned commit. Microsoft's page stays the source of truth; why the map exists and how readers use it is in [gaps/endpoint-map.md](gaps/endpoint-map.md).

## What this repo is not

- **No tools.** Nothing here touches Azure or runs a probe; the [endpoint map](#the-endpoint-map) is data that tools read. [avd-current-state](https://github.com/avd-ops/avd-current-state) implements the collection and assessment methods, and [avd-second-brain](https://github.com/avd-ops/avd-second-brain) cites them. Both read a pinned copy.
- **No copied guidance.** Microsoft's pages, checklists and tools stay the source of truth. When our observation disagrees with a source, we record it here and offer it back upstream.
- **No estate data.** Observations link to public lessons, run records and knowledge base pages. No tenant, customer, user or machine data goes into this repo.

## Releases

The map ships as a versioned bundle: the JSON documents, their schemas, the method and gap pages, a [Data Package](https://datapackage.org/) manifest (`datapackage.json`) with a SHA-256 per file, and two small verifiers (`tools/avd_assess_bundle.py`, standard library Python; `tools/AvdAssessBundle.psm1`, Windows PowerShell 5.1 and PowerShell 7). The bundle also ships pure-stdlib offline SOT verification helpers (`tools/ingest_pin_status.py` and `tools/verify_sot_claims.py`); see [docs/validation-math.md](docs/validation-math.md) for what the deductive and empirical checks guarantee and cannot prove. Releases are immutable and attested; every file is byte-identical to git at the tagged commit. Check a download with `gh attestation verify <file> -R avd-ops/avd-assess`, then pin the SHA-256 of `datapackage.json`. How it works, and how versions are numbered: [docs/distribution-spec.md](docs/distribution-spec.md).

## How to cite

Cite a claim as `avd-assess@<commit>:references/<file>.yaml#<claim>`, an observation as `avd-assess@<commit>:observations/<file>.yaml`, a gap as `avd-assess@<commit>:gaps/<file>.md`, and a check as `avd-assess@<commit>:method.json#<check id>`.

[method.json](method.json) is the part a tool runs: where each fact comes from, the checks, what each design decision needs, the scoring, and a remediation hint per check (the landing zone parameter or setting that fixes it). [avd-current-state](https://github.com/avd-ops/avd-current-state) runs a pinned copy. The design is in [docs/assess-spec.md](docs/assess-spec.md).

## Checks

```bash
pip install pyyaml jsonschema
python3 scripts/build_index.py --check
python3 tests/check_method.py
python3 tests/check_contracts.py
python3 tests/check_baselines.py
python3 tests/check_use_cases.py
python3 scripts/check_evidence.py
python3 tests/check_wording.py
python3 tests/check_security_review.py
python3 tests/check_routing.py
```

`index.json`, `map.json` and `security-review.json` are generated: after changing a reference, an observation, a gap, a pillar, a dimension, a baseline, a use case, a registry entry or the security review map, run `python3 scripts/build_index.py` and commit the result. They are the same content as JSON (contract C20, `avd-assess-index/v1`, `avd-assess-map/v1` and `avd-assess-security-review/v1`, in [contracts/](contracts/README.md)), so the brain, avd-current-state and the standards library read them without a YAML parser.

The check verifies that every reference has a pin, a read date and claims; every observation and method step cites something that exists; every registry entry cites a claim that exists and has the evidence its standing needs; `index.json` and `method.json` match their schemas in [contracts/](contracts/README.md); every check in `method.json` cites real claims and built facts; and no file holds a GUID, email address or IP address. `tests/check_contracts.py` checks the foundation contracts themselves. `tests/check_wording.py` refuses third-party product names: products appear as categories, with their public documentation pinned as a reference ([tests/wording.json](tests/wording.json)).

Pins: a GitHub source is pinned to a commit. A Learn page is pinned by its own `git_commit_id` and `updated_at`, which identify the version but, because the source repository behind most Learn pages is private, can't be opened by a reader; a reference may therefore also carry `archive:`, an archived snapshot of the page taken on the read date, which is the copy a reader opens. The weekly [pins workflow](.github/workflows/pins.yml) compares every pin with its live source and opens one issue naming the claims to re-read; a pin moves only by a reviewed pull request.

## Contributing

Contributions and forks are welcome and encouraged. Fork it and make it your own, or send back what you learn: open an issue or a pull request with a new source, a better pin, or an observation from a real run that agrees or disagrees with a source. Measured results go through the [evidence intake](evidence/README.md): one checked file per submission, aggregates only. We use the same path for our own runs. Small pull requests are easiest to review.

Independent AVD practitioners can also help validate the public methodology in 30-45 minutes with `$0` Azure spend via the [SME scoring replication packet](evals/sme-replication/packet/README.md), and submit results or volunteer through the [SME scoring replication issue form](https://github.com/avd-ops/avd-assess/issues/new?template=sme-replication.yml).

Before you open one, run `python3 scripts/build_index.py`, `python3 tests/check_method.py`, `python3 tests/check_contracts.py`, `python3 tests/check_dimensions.py`, `python3 tests/check_baselines.py`, `python3 tests/check_use_cases.py` and `python3 tests/check_wording.py` as the [check workflow](.github/workflows/check.yml) does. Keep tenant data, IDs and secrets out of the repo, issues and pull requests. By contributing, you agree your contributions are licensed under the repo's [MIT License](LICENSE).

## License

[MIT](LICENSE).
