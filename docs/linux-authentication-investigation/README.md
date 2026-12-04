# SOC Analyst L1 – Linux SSH Authentication Investigation

## Project Overview

This project demonstrates a basic SOC Analyst Level 1 investigation using Linux authentication logs. The objective was to identify successful and failed SSH login attempts, analyze source IP addresses, and document the findings.

## Environment

- Operating System: Ubuntu 24.04.5 LTS
- Virtualization: UTM on macOS
- Architecture: x86_64
- Log File: `/var/log/auth.log`
- Service: OpenSSH

## Tools and Commands

- Linux Terminal
- OpenSSH
- grep
- awk
- sort
- uniq
- wc

## Investigation Tasks

1. Checked Ubuntu system information.
2. Examined Linux authentication logs.
3. Generated controlled failed SSH login attempts using an invalid username.
4. Identified failed authentication events.
5. Grouped failed login attempts by source IP.
6. Identified successful SSH authentication events.

## Findings

### Successful Login

- Username: `freey`
- Source IP: `192.168.64.1`
- Service: SSH
- Result: Successful

### Failed Login

- Username: `wronguser`
- Source IP: `127.0.0.1`
- Attempts identified: 3
- Service: SSH
- Result: Failed

## Security Analysis

Three failed SSH authentication attempts were identified for an invalid username from localhost (`127.0.0.1`). One successful SSH login was identified from `192.168.64.1`.

The failed attempts were intentionally generated for this controlled lab exercise. They do not indicate a confirmed external attack.

## Screenshots and Evidence

### 1. Ubuntu Version

![Ubuntu Version](screenshots/01-ubuntu-version.png)

### 2. Failed SSH Login Events

![Failed Login](screenshots/02-failed-login.png)

### 3. Failed Attempts by Source IP

![Source IP Analysis](screenshots/03-source-ip-analysis.png)

### 4. Successful and Failed SSH Events

![SSH Investigation](screenshots/04-ssh-investigation.png)

## Conclusion

Successfully performed a basic Linux SSH authentication investigation, identified successful and failed login events, analyzed source IP addresses, and documented the findings.

## Skills Demonstrated

- Linux fundamentals
- Authentication log analysis
- SSH monitoring
- Failed login investigation
- Source IP analysis
- Basic SOC investigation and documentation

## Note

This project currently demonstrates Linux authentication log analysis. Wazuh SIEM integration is a planned next stage and has not yet been completed.