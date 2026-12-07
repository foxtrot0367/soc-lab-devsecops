"""MITRE ATT&CK framework mappings for SOC ticket categories."""

_TA = lambda id_, name: {"id": id_, "name": name, "reference": f"https://attack.mitre.org/tactics/{id_}"}
_T  = lambda id_, name: {"id": id_, "name": name, "reference": f"https://attack.mitre.org/techniques/{id_.replace('.', '/')}"}

CATEGORY_TO_MITRE: dict[str, dict] = {
    "SECURITY_BREACH": {
        "tactic":    _TA("TA0001", "Initial Access"),
        "technique": [_T("T1190", "Exploit Public-Facing Application")],
    },
    "MALWARE": {
        "tactic":    _TA("TA0002", "Execution"),
        "technique": [_T("T1059", "Command and Scripting Interpreter")],
    },
    "PHISHING": {
        "tactic":    _TA("TA0001", "Initial Access"),
        "technique": [
            _T("T1566",     "Phishing"),
            _T("T1566.001", "Spearphishing Attachment"),
        ],
    },
    "UNAUTHORIZED_ACCESS": {
        "tactic":    _TA("TA0001", "Initial Access"),
        "technique": [_T("T1078", "Valid Accounts")],
    },
    "DATA_EXFILTRATION": {
        "tactic":    _TA("TA0010", "Exfiltration"),
        "technique": [_T("T1041", "Exfiltration Over C2 Channel")],
    },
    "DDOS": {
        "tactic":    _TA("TA0040", "Impact"),
        "technique": [_T("T1498", "Network Denial of Service")],
    },
    "VULNERABILITY": {
        "tactic":    _TA("TA0001", "Initial Access"),
        "technique": [_T("T1190", "Exploit Public-Facing Application")],
    },
    "INSIDER_THREAT": {
        "tactic":    _TA("TA0006", "Credential Access"),
        "technique": [_T("T1078", "Valid Accounts")],
    },
    "COMPLIANCE": {
        "tactic":    _TA("TA0003", "Persistence"),
        "technique": [_T("T1098", "Account Manipulation")],
    },
    "NETWORK_ANOMALY": {
        "tactic":    _TA("TA0011", "Command and Control"),
        "technique": [_T("T1571", "Non-Standard Port")],
    },
    "ENDPOINT": {
        "tactic":    _TA("TA0002", "Execution"),
        "technique": [_T("T1203", "Exploitation for Client Execution")],
    },
    "OTHER": {
        "tactic":    _TA("TA0040", "Impact"),
        "technique": [],
    },
}

# ECS event.category per ticket category
ECS_EVENT_CATEGORY: dict[str, list[str]] = {
    "SECURITY_BREACH":     ["intrusion_detection", "network"],
    "MALWARE":             ["malware", "intrusion_detection"],
    "PHISHING":            ["email", "intrusion_detection"],
    "UNAUTHORIZED_ACCESS": ["authentication", "intrusion_detection"],
    "DATA_EXFILTRATION":   ["network", "intrusion_detection"],
    "DDOS":                ["network"],
    "VULNERABILITY":       ["vulnerability", "intrusion_detection"],
    "INSIDER_THREAT":      ["authentication", "intrusion_detection"],
    "COMPLIANCE":          ["configuration"],
    "NETWORK_ANOMALY":     ["network", "intrusion_detection"],
    "ENDPOINT":            ["process", "intrusion_detection"],
    "OTHER":               ["intrusion_detection"],
}

# ECS numeric severity + SIEM risk_score (0–100)
SEVERITY_ECS: dict[str, dict] = {
    "CRITICAL": {"numeric": 5, "risk_score": 99},
    "HIGH":     {"numeric": 4, "risk_score": 73},
    "MEDIUM":   {"numeric": 3, "risk_score": 47},
    "LOW":      {"numeric": 2, "risk_score": 21},
    "INFO":     {"numeric": 1, "risk_score":  5},
}
