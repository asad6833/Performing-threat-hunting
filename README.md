# Performing-threat-hunting
Hands-on CySA+ lab focused on threat hunting, port scan detection, HTTPS resource exhaustion analysis, and DNS beaconing identification across multi-host environments.
# 📘 Assisted Lab – Performing Threat Hunting
**CompTIA CySA+ | Structureality Inc. | Indicators of Compromise (IoCs)**  
**Author:** Asad Khan  

---

## 📑 Table of Contents
- Overview  
- Scenario  
- Lab Objectives  
- Lab Environment  
- Part 1 — Threat Hunting Network Events  
- Part 2 — Tracking Abnormal HTTPS Connections  
- Part 3 — Investigating Strange DNS Activity  
- IoC Analysis  
- Key Takeaways  
- Screenshot Placeholders  

---

## Overview
This lab demonstrates how to investigate and track Indicators of Compromise (IoCs) by analyzing network logs, HTTPS sessions, and DNS client events across a multi-host lab environment. Activities include:

- Port scan detection  
- HTTPS resource exhaustion identification  
- DNS beaconing detection  
- Process-to-PID correlation  

---

## Scenario
You are a Cybersecurity Analyst at Structureality Inc. Several suspicious activities have been reported:

- Port scanning from the screened subnet  
- Repeated HTTPS resource exhaustion attacks against DC10  
- Suspicious DNS queries leaving the private network  

Your role is to perform a structured threat-hunting investigation.

---

## Lab Objectives
Aligned with CompTIA CySA+:

- **1.2** Analyze indicators of malicious activity  
- **1.3** Use tools to validate malicious behavior  
- **1.4** Compare threat intelligence vs. threat hunting  
- **3.2** Perform incident response activities  

---

## Lab Environment
| Host | Function | IP |
|------|----------|----|
| LAMP | Ubuntu server (firewall logging) | 172.16.0.201 |
| Kali | Pen-testing Linux | 172.16.0.100 |
| DC10 | Windows Server 2019 (secure website) | 10.1.16.1 |
| MS10 | Windows Server 2016 | 10.1.16.2 |
| PC10 | Windows Server 2019 client | 10.1.24.101 |
| Wazuh | SIEM | 10.1.16.242 |

---

# 🧭 Part 1 — Threat Hunting Network Events (LAMP + Kali)

### Enable logging on LAMP
```bash
sudo su
iptables -A INPUT -j LOG
iptables -S > /home/lamp/filter-list.txt
tail -f /var/log/kern.log
```

### Generate suspicious traffic from Kali
```bash
./lab04demo1.sh
ip a s eth0
```

Script analysis:
```bash
nmap 172.16.0.201 -p 1-100 -r -T2 >/dev/null
```

✔ **Finding:** Traffic from Kali shows a **port scan** (DPT=1-100).  
✔ **Answer:** *port scanning*

---

# 🔍 Part 2 — Tracking Abnormal HTTPS Connections

## Investigation on DC10
```cmd
netstat -nop tcp
```

Connections observed:

- HTTPS connections from **MS10**
- HTTPS connections from **Kali**

✔ **DC10 HTTPS PID = 4**  
```cmd
tasklist /FI "PID eq 4"
```

Result:  
**System**

---

## Investigation on MS10
```cmd
netstat -nop tcp
```

✔ **MS10 HTTPS PID = 4748**

```cmd
tasklist /FI "PID eq 4748"
```

Result:  
**powershell.exe**

Identify script:
```powershell
Get-WmiObject win32_process -filter 'processid=4748' > outfile.txt
type outfile.txt
```

CommandLine shows:
```
C:\Users\jaime\lab04demo3.ps1
```

Scheduled task check:
```powershell
Get-ScheduledTask -TaskPath "\" | Where-Object {$_.State -eq "Running" -and $_.Principal.UserID -eq "SYSTEM"}
```

✔ **Result:** lab04demo3.ps1 is a valid SYSTEM task.  
✔ **MS10 is NOT malicious.**

---

## Investigation on Kali
```bash
netstat -np --protocol=inet
```

Observed:
```
PID 26739/nc
PID 27226/nc
```

✔ Program name: **nc**  
✔ Many repeated HTTPS sessions to DC10  
✔ Traffic matches IoC for **resource exhaustion**

Script:
```bash
cat /root/lab04demo4.sh
```

Findings:

- Infinite loop  
- netcat connections every 10 seconds  
- Suppressed output  
- Adds entry to /etc/hosts  

✔ **Kali is the malicious host.**

✔ Correct IoC answers:
- The offending process will not present as a standard web client  
- The attack can originate from any system  
- Secure websites are being targeted in a resource exhaustion attack  

---

# 🌐 Part 3 — Investigating Strange DNS Activity (PC10)

## Enable DNS Client Event Logging
Event Viewer →  
Applications and Services Logs → Microsoft → Windows → DNS Client Events → **Operational**  
→ Right-click → **Enable Logging**

---

## Run suspicious DNS generator
```powershell
.\lab04demo2.ps1
```

---

## Filter DNS log (Event ID 3010)
Event Viewer → Filter Log → Event ID **3010**

Find suspicious domain lookups.  
✔ Internal domains: `*.ad.structureality.com` (ignore)  
✔ External suspicious domain found:

### **badsite.ru**

---

## Determine frequency
Use “Find…” to search for:  
```
badsite.ru
```

Compare timestamps.

✔ **Type 1 (A record) queries appear every 5 seconds**  
✔ Correct answer: **5 seconds**

---

## Classify malicious behavior
Repeated DNS requests at regular intervals = **beaconing**

✔ Correct answer: **beaconing**

---

# 🧩 IoC Analysis Summary

| IoC | Finding |
|-----|---------|
| Port scanning | Kali → LAMP via nmap |
| HTTPS resource exhaustion | Kali → DC10 via nc |
| DNS beaconing | PC10 repeatedly querying badsite.ru |
| False positive elimination | MS10 legitimate scheduled script |

---

# 📝 Key Takeaways
- IoCs must be validated before action (avoid false positives)  
- Always trace to: **host → PID → process → script/binary**  
- Port scans show clear DPT patterns in firewall logs  
- Resource exhaustion often uses simple tools (e.g., `nc`)  
- DNS beaconing is highly detectable using Event ID 3010  
- Scheduled tasks may simulate legitimate repetitive behavior  

---

# 📸 Screenshot Placeholders

https://imgur.com/a/vjZmCvA 


---

# ✔ End of Lab – Performing Threat Hunting
