# Red Team vs Blue Team — Azure Security Lab

University group project developed for **Advanced Programming (CY-302)** at Universidad Fidélitas. The lab combines controlled offensive testing with Linux hardening, network monitoring, active defense, and a lightweight SOC-style dashboard in Microsoft Azure.

> **Scope:** All offensive activity was executed only against explicitly authorized lab targets. The project includes an authorization control that validates the allowed target before Red Team tools can run.

## Team & Authorship

Module-level ownership is preserved to keep the technical contributions clear.

| Contributor | Documented contribution |
|---|---|
| **Andy Vega Araya** | **Red Team** — reconnaissance, controlled SSH authentication testing, ARP testing, authorization controls, and structured reporting |
| **Gabriel Mauricio Villalobos Alpízar** | **Blue Team** — defensive monitoring, Linux hardening, IDS/IPS-style controls, system auditing, and SOC dashboard components |

The Red Team and Blue Team modules were developed as parts of the same academic project and integrated for controlled validation in Azure.

## Architecture

The environment used a local administration workstation and two Azure virtual machines inside a virtual network: one for Red Team activity and one for Blue Team defense and monitoring.

<p align="center">
  <img src="docs/evidence/architecture.png" alt="Azure lab architecture" width="760">
</p>

```text
Local Workstation
       |
       v
Microsoft Azure VNet
   |             |
   v             v
Red Team VM   Blue Team VM
   |             |
   +---- controlled testing ---->
                 |
                 v
        Monitoring / Defense
```

## Red Team

The offensive module was designed to generate controlled activity that the defensive side could observe and respond to.

### Reconnaissance

`scanner.py` combines **Nmap** and **Scapy TCP SYN probes** to identify open ports and services. It supports multiple scan profiles and flags services considered higher risk for review.

During validation, SSH was reachable while the remaining tested ports were filtered or returned no response after defensive controls were applied.

<p align="center">
  <img src="docs/evidence/red-team-recon-scan.png" alt="Red Team reconnaissance test" width="850">
</p>

### Controlled SSH authentication testing

`ssh_brute.py` uses **Paramiko** to perform a small dictionary-based authentication test against the authorized SSH service. The script includes configurable delays and stops after repeated connection refusals to avoid continuing against an actively rate-limited target.

In the recorded test, the first authentication attempts failed normally and subsequent connections were refused after the Blue Team protections activated.

<p align="center">
  <img src="docs/evidence/red-team-ssh-dictionary-test.png" alt="Controlled SSH authentication test" width="850">
</p>

### ARP spoofing validation

`packet_attack.py` was used to test ARP spoofing behavior inside the Azure environment. The attempt could not resolve the required MAC addresses and aborted safely. This demonstrated an important limitation of the technique in this environment: Azure VNet abstracts Layer 2 behavior and prevented the expected ARP workflow from operating between the instances.

<p align="center">
  <img src="docs/evidence/red-team-arp-vnet-test.png" alt="ARP spoofing test in Azure VNet" width="850">
</p>

### Safety controls

The Red Team tooling includes:

- an explicit authorized-target allowlist;
- manual confirmation before testing;
- controlled delays for authentication attempts;
- automatic reporting in JSON;
- safe termination and ARP restoration logic where applicable.

<p align="center">
  <img src="docs/evidence/red-team-authorized-target.png" alt="Authorized target validation before Red Team execution" width="780">
</p>

## Blue Team

The defensive module combines preventive hardening, system auditing, log monitoring, and automated blocking.

### System security audit

`system_auditor.py` performs a read-only review of Linux security controls, including privileged accounts, SSH configuration, firewall state, sensitive permissions, Fail2ban, listening services, and pending updates. Results are exported as structured JSON with a risk score and recommendations.

<p align="center">
  <img src="docs/evidence/blue-team-system-audit.png" alt="Linux system security audit result" width="800">
</p>

### Firewall hardening

`firewall_hardening.sh` configures **UFW** with a deny-by-default inbound policy, allows required web services, applies SSH rate limiting, enables logging, and preserves previous firewall rules before making changes.

<p align="center">
  <img src="docs/evidence/blue-team-firewall-hardening.png" alt="UFW firewall hardening" width="760">
</p>

### SSH brute-force defense

`ssh_defender.py` monitors SSH authentication events through `journalctl`, tracks repeated failures within a defined time window, and can apply an `iptables` block after the configured threshold is reached.

<p align="center">
  <img src="docs/evidence/blue-team-ssh-defender-2.png" alt="SSH defender detecting failed authentication attempts" width="760">
</p>

### Network IDS/IPS and SOC dashboard

The Blue Team also includes:

- `sniffer_defense.py` — Scapy-based monitoring for SYN scan, SYN flood, and ARP spoofing patterns, with `iptables` response logic;
- `web_app/app.py` — Flask backend and REST API for receiving alerts, reviewing audit information, triggering defensive tools, and sending Microsoft Teams notifications;
- `web_app/templates/index.html` — SOC-style dashboard for recent alerts, defensive status, audit results, and response actions.

Sensitive configuration such as dashboard credentials and webhook information is kept outside source code through environment variables.

## Test Summary

| Test | Result |
|---|---|
| Linux security audit | Completed and exported to JSON |
| UFW hardening | Restrictive inbound policy and SSH rate limiting applied |
| SSH monitoring | Failed authentication attempts detected in real time |
| Network reconnaissance | SSH identified as reachable; other tested ports filtered/no response |
| SSH dictionary test | Defensive rate limiting/blocking interrupted repeated connection attempts |
| ARP spoofing test | Aborted because Azure VNet did not expose the Layer 2 behavior required by the technique |

## Technology Stack

**Cloud / Infrastructure:** Microsoft Azure, Azure VNet, Linux VMs  
**Red Team:** Python, Nmap, Scapy, Paramiko  
**Blue Team:** Python, Bash, Scapy, UFW, iptables, journalctl  
**Application:** Flask, REST API, HTML/Jinja2, JavaScript, CSS  
**Alerting / Reporting:** Microsoft Teams, JSON reports  

## What This Project Demonstrates

- collaboration between offensive and defensive roles;
- controlled attack simulation in an authorized environment;
- network reconnaissance and SSH authentication testing;
- Linux security auditing and hardening;
- real-time authentication monitoring and automated response;
- practical limitations of Layer 2 attacks in Azure virtual networking;
- structured reporting and evidence collection;
- integration of Python security tooling with operating-system controls and a web-based monitoring interface.

## Academic Context

Developed as a university group project for **Advanced Programming (CY-302), Universidad Fidélitas**, 2026. The repository is presented as a portfolio version of the completed academic work, with authorship preserved by module and evidence retained from the final project validation.
