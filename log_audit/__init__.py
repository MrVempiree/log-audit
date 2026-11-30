"""log-audit: security audit tool for system/auth/web logs.

Parses SSH auth logs (``auth.log`` / ``secure``), sudo logs and common web
access logs (combined log format), and flags the patterns a SOC analyst or
IT admin looks at first: brute force, logins after failures, off-hours
access, unseen IPs, privilege escalation and suspicious web traffic.

Standard library only — nothing to install.
"""

__version__ = "1.0.0"
__author__ = "Lavish Gangwar"
