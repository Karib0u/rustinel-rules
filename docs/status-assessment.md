# Sigma status assessment

The corpus on the [Rustinel 1.12.0 pin](../compatibility/engine.json) contains 221 production
Sigma rules. Counts use each rule's lowest resolved pack tier so inherited rules are counted once.

| Lowest pack tier | Experimental | Test | Stable | Total |
| --- | ---: | ---: | ---: | ---: |
| Essential | 0 | 9 | 22 | 31 |
| Advanced | 55 | 114 | 0 | 169 |
| Hunting | 21 | 0 | 0 | 21 |
| **Total** | **76** | **123** | **22** | **221** |

## Status rationale

- **`stable` (22 Essential rules: 14 Windows, 5 Linux, 3 macOS).** High-signal, inherently
  unambiguous attacker TTPs (LSASS dumps via `comsvcs.dll` / Procdump, shadow-copy / boot-recovery /
  USN journal deletion, SAM/SYSTEM/NTDS.dit extraction, WDigest/Defender registry tamper, Squiblydoo,
  remote `mshta`, UAC autoelevate, `wevtutil` log clear, encoded PowerShell, Linux `/etc/ld.so.preload`,
  duplicate UID-0 accounts, `/dev/tcp` and `nc`/`socat` reverse shells, suspicious-path kernel
  module loads, macOS `/dev/tcp` reverse shells, global Gatekeeper disablement, and `osascript`
  hidden-answer password phishing). Each has a gating positive atomic, replay positives, inline
  tuning guidance, and at least two replayed benign near misses in `rustinel.negatives`.
- **`test` (123 rules: 9 Essential, 114 Advanced).** Every rule here has a passing, gating live
  Sigma atomic on every supported pack platform, inline `rustinel.tuning`, and replayed benign
  near misses (`tests/replay/advanced_negatives.py`), and has shipped prior to the `v1.12.0` wave.
  - The 9 `test` Essential rules (Windows Office→shell, IFEO Debugger, WMI subscription; Linux
    `authorized_keys`, `sudoers`, `sshd_config`, webserver→shell; macOS browser credential store
    targeting and `security` keychain dump) remain at `test` pending real-world workload baselines
    for legitimate corporate macros, developer debuggers, SCCM, configuration management, web
    helpers, endpoint backup tools, and developer keychain utilities.
  - The 114 `test` Advanced rules are sensor-verified and ready to deploy with standard
    environment tuning, but have not yet been baselined across diverse production fleets.
- **`experimental` (76 rules: 55 Advanced, 21 Hunting).**
  - **16 new `v1.12.0` Advanced rules** (`process_access`, `create_remote_thread`, `auth_log`,
    `GrandparentImage`/`AncestorImages`, and agent self-protection from `#161` and `#165`) remain
    `experimental` for one release cycle (`v0.8.0`) to gather burn-in evidence.
  - **39 manual-only Advanced rules** (primarily AD/domain-controller Security, Defender
    Operational, and Application channel rules without live hosted-runner atomics) remain
    `experimental` because [rule-lifecycle.md](rule-lifecycle.md) requires a gating live atomic
    for `test`.
  - **21 Hunting rules** remain `experimental` as broad analyst triage leads.

## Pack status

- `windows-essential`, `linux-essential`, and `macos-essential` carry `status: test` and
  `default: true` (all member rules are `test` or `stable`, with 14/17 Windows, 5/9 Linux, and
  3/5 macOS rules at `stable`).
- All Advanced and Hunting packs remain `status: experimental` because they include manual-only,
  newly introduced `v1.12.0`, or broad hunting content.
