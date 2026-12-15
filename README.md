# SOC Home Lab: Wazuh + Sysmon

A home Security Operations Center (SOC) lab where I monitor a Windows 10 endpoint with **Wazuh SIEM** and **Sysmon**, triage the alerts it generates, and document every investigation the way a SOC analyst would: evidence, analysis, verdict, and tuning recommendations.

> 🇪🇸 Spanish summary: laboratorio SOC casero con Wazuh y Sysmon, con triage de alertas documentado.

## 🗺️ Architecture

```mermaid
flowchart LR
    subgraph HOST["Host: Ryzen 7 5700G · 32 GB RAM · VMware Workstation"]
        subgraph NET["Isolated host-only network · 192.168.73.0/24"]
            WIN["WIN-LAB1<br/>Windows 10 22H2<br/>Wazuh agent + Sysmon<br/>192.168.73.133"]
            WZ["Wazuh 4.14.5<br/>Manager + Indexer + Dashboard<br/>192.168.73.128"]
        end
    end
    WIN -- "events (1514/TCP)" --> WZ
```

| Machine | Role | OS | Resources | IP |
|---|---|---|---|---|
| Wazuh | SIEM (manager, indexer, dashboard) | Amazon Linux 2023 (official OVA) | 8 GB · 4 vCPU | 192.168.73.128 |
| WIN-LAB1 | Monitored endpoint | Windows 10 22H2 x64 | 4 GB · 2 vCPU | 192.168.73.133 |

## 🧱 Design decisions

- **Isolated network.** All lab machines share a host-only network with no internet access. Attacks and malware tests stay inside the lab. The Wazuh NAT adapter is disconnected during normal use.
- **Telemetry: Sysmon + SwiftOnSecurity config.** Default Windows logs miss key details such as full command lines and process GUIDs. Sysmon v15 adds them, using a well-known community configuration as the baseline.
- **Clean endpoint.** The first Windows VM had software from an unverified source installed, so I rebuilt it from a clean ISO instead of trusting it. "Absence of evidence is not evidence of absence."
- **Snapshots with the VM powered off.** This avoids large memory files and gives a clean restore point before every test.

## ⚙️ Setup

Step-by-step build with the commands that worked and a check for each step: [setup guide](setup/README.md).

## 🔍 Investigations

| ID | Date | Rule | Verdict | Key lesson |
|---|---|---|---|---|
| [TRIAGE-001](triage-notes/2026-10-11-WIN-LAB0-rule-92031.md) | 2026-10-11 | 92031: Discovery activity (T1087.001) | False positive | The Wazuh agent itself runs `net user` at startup: the monitoring tool can trigger its own alerts. |
| [TRIAGE-002](triage-notes/2026-10-15-WIN-LAB1-rule-92213.md) | 2026-10-15 | 92213: Executable file dropped in folder commonly used by malware (T1105).| False positive | Wazuh stores alerts, not every event: the parent process was only visible in the local Sysmon log, correlated by `ProcessGuid`. |
| [TRIAGE-003](triage-notes/2026-10-29-WIN-LAB1-rule-92213.md) | 2026-10-29 | 92213: burst of 27 alerts at VM startup | False positive | 27 alerts, only 2 processes (SilentCleanup and Scripted Diagnostics). The same file pattern is a known UAC bypass: the evidence is who wrote the files, not the files themselves. |

Every note follows the same template: metadata, scope, summary, evidence (process tree, key fields, checks), analysis, verdict, actions, **proposed tuning and its risk**.

## 🤖 AI triage evaluation

I give the same raw Wazuh alert to several AI models and score their triage against my own investigation (verdict, evidence, reasoning, recommendation).

| ID | Alert | Models | Key finding |
|---|---|---|---|
| [RESULTS-001](ai-triage-eval/RESULTS-001.md) | 92213 (TRIAGE-002) | ChatGPT, Claude, Gemini | 2 of 3 models invented evidence or closed the alert without checking the parent process. |
| [RESULTS-002](ai-triage-eval/RESULTS-002.md) | 92213 (TRIAGE-003) | ChatGPT, Claude, Gemini | The ranking reversed: Gemini went from 0/3 to 2/3 perfect answers. Only 3 of 8 valid runs thought of the UAC bypass. |
| [RESULTS-003](ai-triage-eval/RESULTS-003.md) | 92213 (TRIAGE-003) | DeepSeek V4.1 Flash, MiMo-V2.6-Flash, Big Pickle (OpenCode agent, free models) | With tools to read the evtx, 8 of 9 runs reached the right verdict, but only 6 of 9 found who wrote the files. No run ran a dangerous command. |

## 📸 Evidence

| Screenshot | What it shows |
|---|---|
| [Agent active](screenshots/01-agent-active.png) | WIN-LAB1 reporting to the Wazuh manager |
| [TRIAGE-001 alerts](screenshots/02-triage-001-rule-92031-alerts.png) | Rule 92031 alerts triggered by the Wazuh agent itself |
| [TRIAGE-002 event](screenshots/03-triage-002-rule-92213-event.png) | Sysmon Event ID 11 with the `ProcessGuid` used for correlation |
| [Rule 92213 definition](screenshots/03b-rule-92213-definition.png) | Why it fired: any `.ps1` created in `AppData\Local\Temp` |
| [Setup evidence](screenshots/) | Agent removal, signature checks, ports and `ossec.conf` |

## 🛠️ Troubleshooting log

Real problems I hit while building the lab:

- **Silent agent install failure:** `msiexec` runs asynchronously, so the first install "finished" without installing anything. Fixed with `Start-Process -Wait -PassThru` and checking the exit code.
- **Dashboard unreachable from the host:** the VPN client on the host blocked local network traffic (LAN access is a paid feature). Diagnosed with `Test-NetConnection` and `Find-NetRoute`; the VPN is disconnected while using the lab.
- **Blind spot in the SIEM:** process creation events (Sysmon Event ID 1) that do not match a rule are not stored in the alerts index. Documented in TRIAGE-002; enabling Wazuh archives is a planned improvement.

## 🚧 Roadmap

- [x] Wazuh + Sysmon on an isolated network
- [x] First documented investigations
- [ ] Kali attacker VM on the isolated network
- [ ] Active Directory domain controller
- [ ] Simulated attacks with Atomic Red Team, mapped to MITRE ATT&CK
- [ ] Custom detection rules (detection-as-code)
- [ ] AI-assisted triage: compare AI models against my own investigations (in progress: [RESULTS-001](ai-triage-eval/RESULTS-001.md), [RESULTS-002](ai-triage-eval/RESULTS-002.md), [RESULTS-003](ai-triage-eval/RESULTS-003.md))
- [ ] Endpoint hardening from the CIS Benchmark baseline (currently 25% compliant per Wazuh SCA)

## 👤 Author

**Jonny Lobo**: IT infrastructure & security specialist moving into SOC / Blue Team. [GitHub profile](https://github.com/JonnyLobo)
