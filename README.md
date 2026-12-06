# 🛡️ AI Data Center & Edge Robotics Zero-Trust Guard (`ztguard`)

**Zero-dependency deterministic safety control layer built by [DevOps Invent Private Limited](https://devopsinvent.org/marketplace) · [@DevopsInventai](https://www.youtube.com/@DevopsInventai)**

When autonomous AI agents manage GPU clusters, liquid-cooled racks, or robotics pipelines, **one bad sensor frame or one leaked credential causes catastrophic cascading failure**.

`ztguard` implements the **Detect → Isolate → Recover** engineering safety loop in <1ms per batch:

```mermaid
flowchart LR
  S["Edge / Data Center Telemetry"] --> D{"1. Detect Safety Expectations"}
  D -- "Within Bounds" --> A["Accepted Clean Stream"]
  D -- "Thermal / Velocity / Egress Fault" --> I["2. Isolate into Quarantine Lane"]
  I --> CB{"Quarantine Ratio > 25%?"}
  CB -- "Yes" --> R["3. Trip Circuit Breaker & Protect Hardware"]
  CB -- "No" --> OK["Alert Ops + Keep Valid Stream Alive"]
```

---

## ⚡ Quick Start (Python 3.11+, Zero External Dependencies)

```bash
git clone https://github.com/poojadraut55/ai-datacenter-zerotrust-guard.git
cd ai-datacenter-zerotrust-guard

# 1. Scan workspace or repo for secret leaks
python3 -m zerotrust_guard.cli scan-secrets .

# 2. Audit & lock all .env files strictly to 0600
python3 -m zerotrust_guard.cli lock-env . --fix

# 3. Validate AI GPU rack + robotics edge telemetry against safety gates
python3 -m zerotrust_guard.cli quarantine examples/sample_telemetry.jsonl
```

---

## 🔍 What `ztguard` Stops Before Damage Hits Production

| Threat / Failure | Detection Rule | Automated Action |
|---|---|---|
| Overheated AI GPU Cluster | `gpu_temp_c` outside `10–88°C` or `coolant_flow_lpm < 1.2` | Quarantine rack telemetry + trigger throttle/isolate |
| Rogue Edge Robot Telemetry | `robot_velocity_mps` outside `±3.5` or torque spike | Emergency brake quarantine before actuator dispatch |
| Agent Credential Exfiltration | OpenAI/Anthropic/GitHub/AWS keys + permissive `.env` (`!= 0600`) | Block publish + lock `.env` strictly to `0600` |

---

## 🔗 Companion DevOpsInvent Open-Source & Media Series

- **SylvaWatt AI** (Green Distributed GPU Mesh saving Earth's fresh water): [github.com/poojadraut55/sylvawatt-ai](https://github.com/poojadraut55/sylvawatt-ai)
- **DevOpsInvent YouTube Channel** (Visual Cloud, AI Infrastructure, Security & Earth-to-Mars Series): [youtube.com/@DevopsInventai](https://www.youtube.com/@DevopsInventai)

*License: MIT — Open for builders, researchers, and DevSecOps teams everywhere.*
