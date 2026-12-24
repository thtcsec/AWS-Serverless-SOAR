import base64
import json
import logging
import os

import requests  # type: ignore

logger = logging.getLogger(__name__)

# Fetch Jira settings from environment variables
JIRA_URL = os.environ.get("JIRA_URL")
JIRA_USER = os.environ.get("JIRA_USER")
JIRA_API_TOKEN = os.environ.get("JIRA_API_TOKEN")
JIRA_PROJECT_KEY = os.environ.get("JIRA_PROJECT_KEY", "SEC")


def create_jira_issue(instance_id: str, finding_type: str, severity: float, action_taken: str):
    """
    Creates an incident tracking ticket in Jira to document the SOAR finding.
    Returns the Jira Issue Key if successful, else None.
    """
    jira_url = JIRA_URL
    jira_user = JIRA_USER
    jira_token = JIRA_API_TOKEN

    if not jira_url or not jira_user or not jira_token:
        logger.warning("Jira config incomplete (missing JIRA_URL, JIRA_USER, JIRA_API_TOKEN). Skipping Jira Ticket.")
        return None

    # We assume Jira Cloud API v2
    url = f"{jira_url.rstrip('/')}/rest/api/2/issue"

    # HTTP Basic Authentication encoding
    auth_str = f"{jira_user}:{jira_token}"
    base64_auth = base64.b64encode(auth_str.encode("ascii")).decode("ascii")

    headers = {
        "Authorization": f"Basic {base64_auth}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    description = (
        f"Automated Security Incident Response triggered by Serverless SOAR.\n\n"
        f"*Instance ID:* {instance_id}\n"
        f"*Finding Type:* {finding_type}\n"
        f"*Severity Score:* {severity}\n\n"
        f"*Response Actions Initiated Automatically:*\n{action_taken}\n\n"
        f"Please review the forensic snapshots for further investigation."
    )

    payload = {
        "fields": {
            "project": {"key": JIRA_PROJECT_KEY},
            "summary": f"[SOAR Alert] Threat Detected on {instance_id}",
            "description": description,
            "issuetype": {"name": "Bug"},
        }
    }

    if not url.startswith("https://"):
        return None
    try:
        response = requests.post(
            url, data=json.dumps(payload).encode("utf-8"), headers=headers, timeout=15, allow_redirects=False
        )
        if 200 <= response.status_code < 300:
            return response.json().get("key")
    except (requests.RequestException, ValueError) as exc:
        logger.error("Jira request failed (%s)", type(exc).__name__)
    return None
