"""Minimal ATT&CK catalogue (Enterprise). A mapping is context, never proof of an attack.

`basis` records how a technique relates to the evidence:
  observed - the behavior itself appears in the events
  inferred - a plausible interpretation that needs analyst confirmation
IDs/names should be re-checked against attack.mitre.org before any publication.
"""
from __future__ import annotations

TECHNIQUES: dict[str, tuple[str, str]] = {  # id -> (name, primary tactic)
    "T1110": ("Brute Force", "Credential Access"),
    "T1078": ("Valid Accounts", "Defense Evasion, Persistence, Privilege Escalation, Initial Access"),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "Privilege Escalation"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1204.002": ("User Execution: Malicious File", "Execution"),
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", "Execution, Persistence, Privilege Escalation"),
    "T1098": ("Account Manipulation", "Persistence, Privilege Escalation"),
    "T1136.001": ("Create Account: Local Account", "Persistence"),
}


def technique_ref(technique_id: str, basis: str) -> dict:
    name, tactic = TECHNIQUES[technique_id]
    return {
        "id": technique_id,
        "name": name,
        "tactic": tactic,
        "url": f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/",
        "basis": basis,
    }
