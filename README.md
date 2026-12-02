# Cyberion ThreatShield: Detection Engineering & Threat Hunting Platform

**Author:** Samuel Roy X

A detection engineering, MITRE ATT&CK coverage assessment, threat hunting, rule tuning, IOC tracking, and incident investigation portfolio built for the **Cyberion Defense Labs** engagement. Rather than operating as a live SIEM or automated response platform, this repository focuses on evidence-backed detection content, analytical rigor, reproducible validation notebooks, and a local read-only Streamlit review layer over static project artifacts.

---

## Architecture & Workflow

![Cyberion ThreatShield Architecture Diagram](Architecture%20Diagram.png)

---

## Executive Summary & Key Outputs

* **Detection Rules:** 17 Sigma rules authored across Windows host/auth/file-share telemetry and correlation logic, with **17/17** passing automated validation checks and **15/17** producing telemetry matches.
* **MITRE ATT&CK Coverage (21 Assessed Techniques):** **1 Covered** (`4.76%`), **12 Partially Covered** (`57.14%`), and **8 Not Covered** (`38.10%`), highlighting clear visibility gaps across several attacker behaviors.
* **Threat Hunting:** **2 structured hunts** (`HUNT-001` and `HUNT-002`)—confirming lateral remote service execution between `WORKSTATION5` and `WORKSTATION6`, while documenting `HUNT-002` (web-protocol C2 from encoded PowerShell) as *inconclusive* where telemetry was incomplete.
* **Incident Investigations:** **2 confirmed True Positive cases** (`INC-001` on `WORKSTATION6` covering service-installed concealed PowerShell and discovery; `INC-002` on `WORKSTATION5` covering script-host spawning interactive PowerShell and security/service discovery).
* **Rule Tuning & Precision:** **3 documented tuning passes** (`CT-012`, `CT-013`, `CT-014`) evaluating before-and-after benign vs. attack matches alongside explicit trade-off notes.
* **IOC Inventory:** **22 IOC records** across **10 indicator types** (`ipv4`, `hostname`, `url_path`, `account`, `network_endpoint`, `http_cookie`, `rc4_key`, `user_agent`, `service_name`, `service_image_path`) and **4 confidence labels**.

---

## Visual Walkthrough of Project Outputs

### 1. Workspace Overview & Detection Validation Snapshot
Provides a high-level view of rule validation health, telemetry match counts, MITRE ATT&CK coverage posture, and summary counts for hunts, incident reports, tuning cases, and IOCs.

![Cyberion ThreatShield Overview](01-overview.png)

### 2. MITRE ATT&CK Coverage Matrix
Maps **21 assessed ATT&CK techniques** (`coverage/matrix-v2.md`) by coverage status (`Covered`, `Partially Covered`, `Not Covered`), associated tactics, supporting rule IDs, and severity levels—clearly distinguishing between a passing rule check and full technique coverage.

![MITRE ATT&CK Coverage Matrix](02-attack-coverage.png)

### 3. Detection Rule Test Results
Documents rule-level validation and test outcomes across correlation rules (`CT-C01`, `CT-C02`, `CT-C03`) and single-event Windows rules (`CT-001` through `CT-014`), mapped to ATT&CK techniques and severity ratings (`critical`, `high`, `medium`).

![Detection Rule Test Results](03-detection-rules.png)

### 4. Threat Hunts & Incident Investigations
Captures hypothesis-driven hunting outcomes (`HUNT-001` and `HUNT-002`) and confirmed **True Positive** incident investigations (`INC-001` and `INC-002`) with mapped ATT&CK techniques such as `T1543.003`, `T1569.002`, `T1059.001`, `T1059.003`, `T1218.005`, `T1059.005`, `T1518.001`, and `T1033`.

![Threat Hunts and Incident Cases](04-hunts-incidents.png)

### 5. Rule Tuning & IOC Inventory
Compares `before_matches`, `before_benign`, and `before_attack` against post-tuning counts (`after_matches`, `after_benign`, `after_attack`) for `CT-012`, `CT-013`, and `CT-014`, and breaks down the **22 IOC records** by indicator type.

![Rule Tuning and IOC Inventory](05-tuning-iocs.png)

### 6. Dashboard Scope, Limitations & Launch Workflow
Outlines the read-only artifact sources (`detections/test-results.csv`, `detections/tuning-results.csv`, `coverage/matrix-v2.md`, `hunts/HUNT-*.md`, `incidents/INC-*.md`, and `ioc/watchlist.csv`), analytical boundaries, and local startup steps.

![About This Dashboard and Limitations](06-about-limitations.png)

---

## Repository Contents

* `01_data_familiarization.ipynb` — Telemetry schema inspection and log field profiling
* `02_dataset_profiling.ipynb` — Baseline statistical and behavioral profiling across log sources
* `03_detection_validation.ipynb` — Sigma rule syntax verification and positive/benign match validation
* `04_threat_hunting_analysis.ipynb` — Hypothesis-driven threat hunting queries and anomaly analysis
* `05_incident_reconstruction.ipynb` — Timeline reconstruction and root-cause analysis for confirmed cases
* `app.py` — Local, read-only Streamlit dashboard for inspecting static detection and hunting artifacts
* `PROJECT_REQUIREMENTS.csv` — Engagement scope, deliverables, and evaluation tracking checklist

---

## Running the Local Read-Only Dashboard

From the project root directory in your virtual environment:

```powershell
.\.venv\Scripts\python.exe -m streamlit run app.py
