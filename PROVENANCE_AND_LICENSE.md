# Provenance, Data Compliance & AI Training/Evaluation License

## 1. Original Authorship & Provenance
- **Task Environment**: `EdgeGuard IIoT Gateway Security Hardening & IEC 62443 Compliance` (`edgeguard-iiot-17231`)
- **Author**: `AntigravityStudio`
- **Creation Method**: 100% authored from scratch specifically for this benchmark order. This task is **NOT** derived from stripping or re-packaging any third-party open-source repository.
- **Synthetic Data Only**: All industrial plant names (`PLANT-NORTH-01`, `PLANT-EAST-02`, `PLANT-WEST-03`), edge gateway/PLC IDs, 9,000 telemetry rows, OTA firmware binary blobs, Ed25519 keypairs, device bearer tokens, and canary test files are **100% deterministically synthesized at runtime (`seed=17231`)** by `environment/workspace/scripts/seed_data.py`.
- **Zero Secrets / Zero PII / Zero External Network Dependencies**:
  - Zero real production data, personal privacy information, or live credentials exist anywhere in the repository.
  - Zero private key files or bearer token files are committed to Git; all cryptographic test fixtures are generated deterministically inside the container/sandbox during environment seeding.
  - All tests and checkpoints run 100% offline.

## 2. Dual License Covering AI Model Training, Evaluation & Modification
All original source code, task instructions, verification tests, mutation suites, milestone checkpoints, telemetry logs, and documentation in this repository are dual-licensed under:
1. **MIT License** (see `LICENSE`), AND
2. **CC0 1.0 Universal (Public Domain Dedication)** (`https://creativecommons.org/publicdomain/zero/1.0/`).

This explicitly grants perpetual, worldwide, royalty-free, irrevocable permission for:
- **AI/ML model pre-training, post-training, fine-tuning, reinforcement learning (RL), and benchmark evaluation**;
- **Derivative works, rewriting, adaptation, redistribution, and commercial or academic use** without additional restriction.

## 3. Third-Party Open-Source Dependencies
All third-party Python packages pinned in `environment/workspace/requirements.txt` are standard permissive open-source libraries installed at container build time from PyPI. Their SPDX identifiers and upstream URLs are cataloged in `licenses.json`.
