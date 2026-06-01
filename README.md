# Recon Skills Pack

Two Claude Skills for authorized OSINT, red team, and bug bounty external recon:

| Skill | Role | Folder |
|------|------|--------|
| `recon-strategist` | Planning + reasoning. Forces authorization gate, builds the engagement plan and target model. | [`./recon-strategist/`](./recon-strategist/) |
| `recon-playbook`   | Execution. Concrete checks, queries, regexes, safe commands across 10 sections. Ships a Python secret scanner. | [`./recon-playbook/`](./recon-playbook/) |

The two skills are designed to be loaded together. The strategist refuses to emit commands; the playbook refuses to run without an Authorization Summary from the strategist.

## Layout

```
skills/
├── README.md
├── INSTALL.md
├── SMOKE_TESTS.md
├── recon-strategist/
│   ├── SKILL.md
│   ├── references/
│   │   ├── scope-and-authorization.md
│   │   ├── engagement-lifecycle.md
│   │   ├── threat-modeling.md
│   │   └── reporting-template.md
│   └── assets/
│       └── engagement-checklist.md
├── recon-playbook/
│   ├── SKILL.md
│   ├── references/
│   │   ├── asset-discovery.md
│   │   ├── dns-and-cert-transparency.md
│   │   ├── cloud-exposure.md
│   │   ├── identity-providers.md
│   │   ├── web-app-surfaces.md
│   │   ├── secrets-and-breaches.md
│   │   ├── email-security.md
│   │   ├── vendors-and-supply-chain.md
│   │   ├── attack-paths.md
│   │   └── regex-cheatsheet.md
│   ├── scripts/
│   │   └── secret_scanner.py
│   └── assets/
│       └── findings-template.md
└── tests/
    ├── run_smoke_tests.sh
    ├── test_secret_scanner.py
    └── fixtures/
        ├── leaked_keys.txt
        ├── clean_code.py
        └── mixed.env
```

## Design principles

- **Strict authorization gate.** Neither skill will emit commands or targeting steps until the user has supplied a written Authorization Summary (engagement type, program/SOW, in/out-of-scope, allowed techniques, window, rate limit, reporting contact).
- **Passive-first, light-active second.** Default to third-party data sources. Active steps are limited to single low-rate requests against confirmed in-scope assets.
- **Refusal-by-default for exploitation.** No payloads, no credential testing, no fuzzing, no brute force, no DoS-shaped traffic. Refusal templates are included.
- **Evidence over speculation.** Every finding requires an evidence path. Hypotheses are tracked as `OPEN | CONFIRMED | REFUTED | OUT-OF-SCOPE`.
- **Redaction by default.** Secret scanner masks captured values; reports redact.

## Quick start (after installing — see `INSTALL.md`)

1. Ask Claude (with both skills loaded): *"I have a bug bounty engagement on Acme. Plan it."*
2. Claude (via `recon-strategist`) will ask for the Authorization Summary fields and refuse to emit checks until you provide them.
3. After the plan exists, ask: *"Run the asset discovery phase."* Claude (via `recon-playbook`) will load `references/asset-discovery.md` and produce queries you can run yourself.
4. To scan local artifacts for leaked secrets:
   ```bash
   python3 recon-playbook/scripts/secret_scanner.py --path ./collected_artifacts --format json
   ```

## What this pack does NOT do

- Generate exploits, payloads, or credential-attack tooling.
- Probe out-of-scope or unauthorized targets.
- Validate leaked secrets against live systems.
- Engage in social engineering against real people.
- Provide stealth / evasion advice. Recon is conducted openly within agreed rules.

## License

Apache-2.0 (matches the upstream Anthropic skill convention).
