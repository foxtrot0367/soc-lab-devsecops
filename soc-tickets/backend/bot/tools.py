from langchain_core.tools import tool
import httpx


@tool
def get_threat_intel(ip_address: str) -> str:
    """Look up threat intelligence for an IP address using public APIs."""
    try:
        resp = httpx.get(f"https://ipapi.co/{ip_address}/json/", timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            return (
                f"IP: {ip_address} | "
                f"Country: {data.get('country_name', 'Unknown')} | "
                f"ASN: {data.get('asn', 'Unknown')} | "
                f"Org: {data.get('org', 'Unknown')}"
            )
    except Exception:
        pass
    return f"Could not retrieve threat intelligence for {ip_address}"


@tool
def get_mitre_technique(technique_id: str) -> str:
    """Get description of a MITRE ATT&CK technique by ID (e.g., T1566)."""
    techniques = {
        "T1566": "Phishing - Adversaries send phishing messages to gain access",
        "T1059": "Command and Scripting Interpreter - Abuse of scripting environments",
        "T1078": "Valid Accounts - Use of legitimate credentials for access",
        "T1486": "Data Encrypted for Impact - Ransomware encryption of data",
        "T1190": "Exploit Public-Facing Application - Vulnerability exploitation",
        "T1133": "External Remote Services - VPN/RDP abuse",
        "T1071": "Application Layer Protocol - C2 over HTTP/HTTPS/DNS",
        "T1082": "System Information Discovery - Reconnaissance of target system",
        "T1083": "File and Directory Discovery - Exploration of filesystem",
        "T1021": "Remote Services - Lateral movement via RDP/SMB/WinRM",
    }
    return techniques.get(technique_id.upper(), f"Technique {technique_id} not in local database")


@tool
def calculate_severity_score(
    affected_users: int,
    data_sensitivity: str,
    is_public_facing: bool,
    lateral_movement_detected: bool,
) -> str:
    """Calculate a risk score for a security incident based on impact factors."""
    score = 0

    if affected_users > 1000:
        score += 40
    elif affected_users > 100:
        score += 25
    elif affected_users > 10:
        score += 15
    else:
        score += 5

    sensitivity_scores = {"public": 0, "internal": 15, "confidential": 25, "secret": 40}
    score += sensitivity_scores.get(data_sensitivity.lower(), 10)

    if is_public_facing:
        score += 15
    if lateral_movement_detected:
        score += 30

    if score >= 80:
        level = "CRITICAL"
    elif score >= 60:
        level = "HIGH"
    elif score >= 40:
        level = "MEDIUM"
    else:
        level = "LOW"

    return f"Risk Score: {score}/100 → Severity: {level}"


@tool
def get_response_playbook(category: str) -> str:
    """Get the standard response playbook for a security incident category."""
    playbooks = {
        "MALWARE": """
1. ISOLATE affected endpoint immediately (quarantine from network)
2. PRESERVE memory dump and disk image before remediation
3. IDENTIFY patient zero and infection vector
4. BLOCK C2 IOCs at firewall/proxy
5. SCAN all endpoints in same VLAN/subnet
6. RESTORE from clean backup after IR approval
7. PATCH vulnerability used for initial access
""",
        "PHISHING": """
1. QUARANTINE the phishing email from all mailboxes
2. IDENTIFY all recipients and who clicked links/opened attachments
3. RESET credentials for any users who entered passwords
4. BLOCK phishing domain/IP at email gateway and proxy
5. REVIEW MFA status for affected accounts
6. HUNT for follow-on compromise indicators
7. REPORT to Anti-Phishing Working Group (APWG)
""",
        "UNAUTHORIZED_ACCESS": """
1. DISABLE compromised account immediately
2. TERMINATE all active sessions for that account
3. REVIEW access logs for data exfiltration
4. ENABLE enhanced logging on affected systems
5. ROTATE all credentials that account had access to
6. INVESTIGATE how access was obtained (credential theft, brute force)
7. NOTIFY asset owner and data owners
""",
        "DDOS": """
1. ACTIVATE DDoS mitigation (upstream scrubbing)
2. ENABLE rate limiting at WAF/load balancer
3. GEO-BLOCK attack source regions if applicable
4. CONTACT ISP/CDN provider for traffic scrubbing
5. IDENTIFY attack type (volumetric/protocol/application)
6. MONITOR backend service health
7. DOCUMENT attack vectors for post-incident analysis
""",
    }
    return playbooks.get(
        category.upper(),
        "No specific playbook. Follow NIST SP 800-61 general IR procedure: Preparation → Detection → Containment → Eradication → Recovery → Lessons Learned",
    )
