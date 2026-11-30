"""
Module 8: Curated MITRE ATT&CK Enterprise Technique Catalog
============================================================
Provides structured technique metadata, tactics, and beginner-SOC-friendly
explanations of detected adversary behaviors.
"""

from typing import Dict


ATTACK_TECHNIQUES: Dict[str, Dict[str, str]] = {
    "T1110": {
        "name": "Brute Force",
        "tactic": "Credential Access",
        "plain_explanation": (
            "An attacker or automated script is repeatedly guessing passwords or keys "
            "to break into an account."
        ),
        "analyst_focus": "Check source IP, targeted usernames, and whether any login eventually succeeded.",
    },
    "T1110.001": {
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "plain_explanation": (
            "Multiple failed authentication attempts from the same source IP indicate "
            "automated password guessing against SSH or Windows login services."
        ),
        "analyst_focus": "Confirm failed vs. successful logins (Event 4624/4625 or sshd) and verify source IP reputation.",
    },
    "T1059.001": {
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "plain_explanation": (
            "PowerShell was invoked with suspicious flags (such as hidden windows, "
            "bypassed execution policy, or download commands) often used to run payloads."
        ),
        "analyst_focus": "Inspect full ScriptBlockText (Event ID 4104), parent process, and any contacted URLs.",
    },
    "T1027": {
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "plain_explanation": (
            "Commands or payloads were encoded (for example Base64 -EncodedCommand) to "
            "hide their true intent from users and basic signature tools."
        ),
        "analyst_focus": "Decode the Base64 or obfuscated payload safely in a read-only viewer before taking action.",
    },
    "T1105": {
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "plain_explanation": (
            "A file or secondary script appears to have been downloaded or dropped onto "
            "an endpoint from an external source."
        ),
        "analyst_focus": "Verify file path, SHA-256 hash against MISP, and network connections around the file write.",
    },
    "T1548.001": {
        "name": "Abuse Elevation Control Mechanism: Setuid and Setgid",
        "tactic": "Privilege Escalation",
        "plain_explanation": (
            "Permissions on a Linux binary were altered (SUID/SGID) so it can execute "
            "with elevated owner privileges such as root."
        ),
        "analyst_focus": "Check who executed chmod, the target binary path, and recent sudo history.",
    },
    "T1548.003": {
        "name": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        "tactic": "Privilege Escalation",
        "plain_explanation": (
            "A user attempted to run privileged commands via sudo or modify sudo group "
            "membership, potentially attempting unauthorized root escalation."
        ),
        "analyst_focus": "Verify whether the user is authorized for sudo and inspect the exact COMMAND attempted.",
    },
    "T1098": {
        "name": "Account Manipulation",
        "tactic": "Persistence",
        "plain_explanation": (
            "An account's group membership or privileges were modified (for example "
            "adding a user to Windows Administrators) to maintain elevated access."
        ),
        "analyst_focus": "Confirm which admin initiated Event 4728/4732/4756 and whether a change ticket exists.",
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Initial Access",
        "plain_explanation": (
            "Authentication activity targeted valid, root, or cloud console accounts; "
            "attackers frequently test or reuse credentials to blend in as legitimate users."
        ),
        "analyst_focus": "Check source IP, geolocation/ASN, MFA status, and unusual login timing.",
    },
    "T1046": {
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "plain_explanation": (
            "Rapid port scanning or ICMP sweeps were observed as someone probed which "
            "hosts and open services exist on the network."
        ),
        "analyst_focus": "Identify scanner source IP, targeted ports, and whether scanning was authorized.",
    },
    "T1071.001": {
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "plain_explanation": (
            "Suspicious outbound network traffic or C2-port communication was detected "
            "leaving an internal host."
        ),
        "analyst_focus": "Check destination IP/port in Suricata and MISP, plus which local process opened the socket.",
    },
    "T1071.004": {
        "name": "Application Layer Protocol: DNS",
        "tactic": "Command and Control",
        "plain_explanation": (
            "An endpoint queried a suspicious or known-malicious domain via DNS, often "
            "the first step before downloading malware or beaconing to C2."
        ),
        "analyst_focus": "Correlate the queried domain with MISP and inspect follow-up HTTP/TLS connections.",
    },
}


RULE_TO_TECHNIQUES: Dict[str, list] = {
    "100110": ["T1110.001"],
    "100111": ["T1110.001"],
    "100120": ["T1059.001", "T1027"],
    "100121": ["T1059.001", "T1105"],
    "100130": ["T1548.003"],
    "100131": ["T1548.001", "T1548.003"],
    "100132": ["T1098"],
    "100140": ["T1078", "T1110"],
    "100141": ["T1078"],
    "554": ["T1105"],
    "5715": ["T1078"],
    "9000001": ["T1046"],
    "9000003": ["T1071.001"],
    "9000004": ["T1046"],
}


GROUP_TO_TECHNIQUES: Dict[str, list] = {
    "brute_force": ["T1110.001"],
    "suspicious_powershell": ["T1059.001"],
    "privilege_escalation": ["T1548.003"],
    "unauthorized_access": ["T1078"],
    "syscheck": ["T1105"],
    "dns": ["T1071.004"],
}
