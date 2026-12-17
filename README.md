
# PHANTOM - Distributed Cyber Defence System

A Python-based prototype exploring decentralised cyber defence through cooperative security agents, distributed threat intelligence, trust-weighted evidence aggregation and dynamic threat confidence scoring.

PHANTOM models autonomous security agents, called cells, that exchange and evaluate threat reports without relying on a central decision-making authority.

## Key Features

- Independent security cells with individual threat knowledge.
- Multi-hop threat report propagation with hop limits.
- Duplicate report suppression.
- Cross-cell threat corroboration.
- Trust-weighted confidence scoring.
- Time-based confidence decay and report archiving.
- Peer trust rewards and escalating reputation penalties.
- Trust recovery through corroborated reports.
- Historical peer reputation tracking.
- Threat profile aggregation.
- Automated threat severity and status classification.

## System Architecture

```text
Simulated Threat Evidence
         |
         v
Local Security Cell
         |
         v
Threat Report Generation
         |
         v
Peer-to-Peer Report Propagation
         |
         v
Duplicate Suppression & Hop Limits
         |
         v
Cross-Cell Evidence Corroboration
         |
         v
Trust-Weighted Confidence Scoring
         |
         v
Threat Profile & Severity Classification
```

## Core Concepts

### Decentralised Intelligence

Each cell maintains its own collection of threat reports, peer relationships, trust scores and reputation history.

Threat information is exchanged between neighbouring cells rather than processed by a central authority.

### Threat Corroboration

Reports are evaluated using their threat type, source or target, reporting cell and timestamps.

Matching reports from different cells within a 60-second window can reinforce threat confidence.

Multiple reports from the same cell do not independently corroborate one another.

### Trust and Reputation

PHANTOM maintains trust scores and reliability statistics for individual cells.

Corroborated reports can increase peer trust, while unsupported reports may result in reputation penalties.

Reputation scores are classified into five categories:

- Highly trusted
- Trusted
- Neutral
- Suspicious
- Untrusted

### Confidence Decay

Unsupported threat reports lose confidence through the decay mechanism.

Reports falling below the configured confidence threshold can be archived.

### Threat Classification

Threat profiles aggregate evidence and classify threat severity into four levels:

| Severity | Classification |
|---|---|
| Low | Limited evidence |
| Medium | Moderate confidence |
| High | Strong confidence |
| Critical | High confidence with multiple reporting cells |

Threats are additionally classified as unverified, suspected or confirmed.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core architecture and simulation |
| Object-oriented programming | Independent security cell modelling |
| Python datetime | Report timestamps and confidence decay |
| Graph-based topology | Neighbour relationships and propagation |
| Trust-weighted scoring | Threat evaluation and reputation tracking |

## Quick Start

### Requirements

- Python 3

No external Python packages are required.

### Clone the repository

```powershell
git clone https://github.com/SahishnuCB/phantom.git
cd phantom
```

### Run the simulation

```powershell
py src/cell.py
```

Alternatively:

```bash
python src/cell.py
```

## Testing and Validation

The built-in demonstration creates three independent security cells and evaluates whether threat confidence is correctly reinforced by reports from different cells.

| Test Scenario | Result |
|---|---|
| Reports originating from the same cell | Passed |
| Reports originating from different cells | Passed |

### Verified Demonstration Output

```text
Cell_A is online.
Cell_B is online.
Cell_C is online.

--- TEST 1: Same Cell ---
R001 confidence: 0.8

--- TEST 2: Different Cells ---
Corroborating reports found: R001 and R003
Corroborating reports found: R002 and R003
R001 confidence: 0.89

All tests passed!
```

In this demonstration, corroboration from a separate reporting cell increases the original threat confidence from 0.80 to 0.89.

These results demonstrate the corroboration mechanism and do not represent real-world threat detection accuracy.

## Project Structure

```text
phantom/
├── src/
│   └── cell.py
├── .gitignore
└── README.md
```

## Current Status

Functional proof of concept for decentralised threat intelligence, peer reputation and cooperative threat evaluation.

The current implementation simulates security cells within a single Python process.

## Limitations

- Threat reports currently use simulated evidence.
- Cells communicate through in-process method calls rather than physical network connections.
- Peer identities are not cryptographically authenticated.
- Propagation latency and large-scale performance have not been formally benchmarked.
- Real-world detection accuracy has not been measured.

## Future Development

- Distributed communication across independent processes and machines.
- Mutual TLS for authenticated and encrypted peer communication.
- Ed25519 signatures for threat report integrity.
- Real-time system telemetry collection.
- Adaptive and machine learning-based anomaly detection.
- Fault tolerance and peer state recovery.
- Improved confidence aggregation and resistance to malicious reporting.
- Interactive network visualisation dashboard.
- Automated testing and scalability benchmarks.

## Ethical Scope

PHANTOM is intended exclusively for defensive cybersecurity research, experimentation and education.

The current prototype uses simulated threat evidence and does not perform offensive operations or exploitation.

## Author

**Sahishnu Chandra Bheemaraju**

B.Tech Electronics and Communication Engineering  
Vellore Institute of Technology, Vellore

[GitHub](https://github.com/SahishnuCB) |
[LinkedIn](https://www.linkedin.com/in/sahishnu-chandra-bheemaraju-bb960b375/)
