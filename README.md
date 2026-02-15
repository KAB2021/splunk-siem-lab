# Splunk SIEM Lab — Attack Simulation & Detection

## Overview
Built a home SIEM lab using Splunk Enterprise with a Windows 10 VM (Sysmon) and Kali Linux attacker VM. Simulated three real-world attacks and wrote custom SPL detection queries for each.

## Lab Architecture

```
┌─────────────────────────────────────────────────────┐
│              Host-Only Network (192.168.56.0/24)    │
│                                                     │
│  ┌──────────────┐  ┌──────────┐  ┌──────────────┐  │
│  │   Kali Linux │  │ Mac Host │  │  Windows 10  │  │
│  │   (Attacker) │  │ (Splunk) │  │   (Victim)   │  │
│  │ 192.168.56.20│  │  .56.101 │  │ 192.168.56.10│  │
│  └──────┬───────┘  └────┬─────┘  └──────┬───────┘  │
│         │               │               │          │
│         └───────────────┴───────────────┘          │
│              VirtualBox Host-Only Network           │
└─────────────────────────────────────────────────────┘
```

**Data Flow:** Windows activity → Sysmon logs it → Universal Forwarder ships to Splunk → SPL queries detect threats

## Tools Used
- **Splunk Enterprise 9.2.12** — SIEM, log ingestion and search
- **Sysmon v15** — Advanced Windows system monitoring (SwiftOnSecurity config + network logging)
- **Splunk Universal Forwarder 9.2.12** — Log shipping agent
- **Nmap 7.95** — Network port scanner
- **Netexec** — SMB authentication brute-force tool
- **Metasploit Framework** — Penetration testing framework (msfvenom + meterpreter)
- **VirtualBox** — Virtualization platform

## Attacks & Detections

### 1. Nmap SYN Port Scan
**Attack:** `sudo nmap -sS 192.168.56.10`
**What it does:** Scans ports to discover running services — this is reconnaissance, the first thing a real attacker does.
**Logs generated:** Sysmon Event ID 3 (network connections)

**SPL Detection Query:**
```spl
index=homelab "<EventID>3</EventID>"
| rex "<Data Name='DestinationPort'>(?<dest_port>\d+)</Data>"
| rex "<Data Name='SourceIp'>(?<src_ip>[^<]+)</Data>"
| bin _time span=5m
| stats dc(dest_port) as unique_ports, count as total_connections by src_ip, _time
| where unique_ports > 2
| sort -_time
```

**How it works:** Extracts destination ports and source IPs from raw Sysmon XML events, groups by 5-minute windows, and flags any source IP contacting multiple ports — a clear indicator of port scanning.

**Result:** Successfully detected Kali (192.168.56.20) scanning 3 open ports (135, 139, 445) on the Windows VM.

![Nmap Scan Results](screenshots/01-nmap-scan-results.png)
![Port Scan Detection](screenshots/02-port-scan-detection.png)

### 2. SMB Brute-Force (Netexec)
**Attack:** `netexec smb 192.168.56.10 -u labuser -p passwords.txt`
**What it does:** Tries many passwords against SMB to guess credentials — simulates credential stuffing attacks.
**Logs generated:** Windows Security Event ID 4625 (failed logons)

**SPL Detection Query:**
```spl
index=homelab "<EventID>4625</EventID>"
| rex "<Data Name='TargetUserName'>(?<TargetUserName>[^<]+)</Data>"
| rex "<Data Name='IpAddress'>(?<IpAddress>[^<]+)</Data>"
| stats count as failed_attempts, values(TargetUserName) as usernames by IpAddress
| where failed_attempts > 5
| sort -failed_attempts
```

**How it works:** Searches failed logon events, extracts the target username and source IP from raw XML, then flags IPs with more than 5 failures — normal users don't fail that many times.

**Result:** Detected 10 failed login attempts from Kali (192.168.56.20) targeting the `labuser` account.

![SMB Brute-Force Attack](screenshots/03-smb-bruteforce-attack.png)
![Brute-Force Detection](screenshots/04-bruteforce-detection.png)

### 3. Reverse Shell (Metasploit)
**Attack:** msfvenom payload → meterpreter session
**What it does:** Victim runs a malicious executable that calls back to the attacker, giving full remote control. This simulates real-world malware behavior.
**Logs generated:** Sysmon Event ID 1 (process creation) + Event ID 3 (network connection)

**SPL Detection Query 1 — Suspicious Outbound Connection:**
```spl
index=homelab "<EventID>3</EventID>" "4444"
| rex "<Data Name='Image'>(?<Image>[^<]+)</Data>"
| rex "<Data Name='SourceIp'>(?<src_ip>[^<]+)</Data>"
| rex "<Data Name='DestinationIp'>(?<dest_ip>[^<]+)</Data>"
| rex "<Data Name='DestinationPort'>(?<dest_port>[^<]+)</Data>"
| table _time, Image, src_ip, dest_ip, dest_port
| sort -_time
```

**SPL Detection Query 2 — Suspicious Process Chain:**
```spl
index=homelab "<EventID>1</EventID>" "payload"
| rex "<Data Name='Image'>(?<Image>[^<]+)</Data>"
| rex "<Data Name='ParentImage'>(?<ParentImage>[^<]+)</Data>"
| rex "<Data Name='CommandLine'>(?<CommandLine>[^<]+)</Data>"
| rex "<Data Name='User'>(?<User>[^<]+)</Data>"
| table _time, Image, CommandLine, ParentImage, User
| sort _time
```

**How it works:** Query 1 detects outbound connections to known C2 ports (4444). Query 2 detects suspicious process chains — `cmd.exe` spawned by `payload.exe` is a massive red flag since legitimate programs don't spawn command shells.

**Result:** Detected `payload.exe` connecting outbound to 192.168.56.20:4444 and spawning child processes.

![Meterpreter Session](screenshots/05-meterpreter-session.png)
![Reverse Shell Detection](screenshots/06-reverse-shell-detection.png)

## Dashboard
Built a unified security dashboard in Splunk with 5 panels:
1. Port Scan Detection
2. SMB Brute-Force Attempts
3. Suspicious Outbound Connections (Reverse Shell)
4. Suspicious Process Chains
5. Log Volume Over Time

![Security Dashboard](screenshots/07-security-dashboard.png)

## Key Takeaways
- **SIEM log analysis:** Learned how to ingest, search, and correlate Windows event logs using Splunk's SPL query language with regex field extraction from raw XML events
- **Attack patterns:** Each attack type generates distinct log signatures — port scans create bursts of network events, brute-force creates failed logon events, and reverse shells create suspicious process chains with outbound connections to unusual ports
- **Detection engineering:** Writing effective detection rules requires understanding both the attack methodology and the telemetry sources — Sysmon provides deep visibility into process and network activity that native Windows logging misses
