from __future__ import annotations

import smtplib
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from app.core.config import settings


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

CRITICAL_EMAIL_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Critical Security Alert: New Finding Detected</title>
  <style>
    body { font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #050505; color: #E2E8F0; margin: 0; padding: 0; -webkit-font-smoothing: antialiased; }
    .wrapper { padding: 40px 20px; background-color: #050505; }
    .container { max-width: 540px; margin: 0 auto; background-color: #0f1115; border: 1px solid #1e2229; border-top: 4px solid #ef4444; border-radius: 12px; overflow: hidden; box-shadow: 0 10px 40px rgba(239, 68, 68, 0.15); }
    .header { padding: 40px 30px 20px; text-align: center; background-color: #0A0C10; border-bottom: 1px solid #1e2229; }
    .header img { height: auto; max-height: 80px; max-width: 280px; display: block; margin: 0 auto 20px; border: 0; }
    .alert-badge { display: inline-block; background-color: rgba(239, 68, 68, 0.1); color: #ef4444; border: 1px solid rgba(239, 68, 68, 0.2); padding: 6px 12px; border-radius: 20px; font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.1em; }
    .content { padding: 40px 35px; font-size: 15px; line-height: 1.6; color: #94a3b8; }
    .content h2 { color: #f8fafc; font-size: 20px; font-weight: 600; margin-top: 0; margin-bottom: 20px; }
    .content p { margin-bottom: 24px; }
    .highlight { color: #ef4444; font-weight: 600; }
    .details-box { background-color: #15181e; border: 1px solid #1e2229; border-radius: 8px; padding: 24px; margin: 30px 0; }
    .detail-row { margin-bottom: 16px; }
    .detail-row:last-child { margin-bottom: 0; }
    .detail-label { font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; margin-bottom: 4px; display: block; }
    .detail-value { font-size: 15px; color: #e2e8f0; font-weight: 500; word-break: break-all; }
    .btn-container { text-align: center; margin: 40px 0 10px; }
    .btn { display: inline-block; background-color: #ef4444; color: #ffffff; padding: 14px 32px; text-decoration: none; font-weight: 600; border-radius: 6px; font-size: 14px; transition: all 0.2s ease; box-shadow: 0 4px 14px rgba(239, 68, 68, 0.4); }
    .btn:hover { background-color: #dc2626; box-shadow: 0 6px 20px rgba(239, 68, 68, 0.6); }
    .alert-box { border-left: 3px solid #ef4444; background-color: rgba(239, 68, 68, 0.05); padding: 16px 20px; border-radius: 0 6px 6px 0; font-size: 13px; color: #cbd5e1; margin-top: 30px; line-height: 1.5; }
    .footer { padding: 24px 35px; font-size: 12px; color: #475569; text-align: center; border-top: 1px solid #1e2229; background-color: #0A0C10; }
  </style>
</head>
<body>
  <div class="wrapper">
    <div class="container">
      <div class="header">
        <img src="data:image/png;base64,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" alt="Astra-Scan Logo">
      </div>
      <div class="content">
        <div style="text-align: center; margin-bottom: 20px;">
          <div class="alert-badge">Critical Vulnerability</div>
        </div>
        
        <h2 style="text-align: center; font-size: 24px; color: #ef4444;">{{ .FindingTitle }}</h2>
        <p>System Administrator,</p>
        <p>A new <span class="highlight">CRITICAL</span> severity vulnerability has been detected during the security scan for <strong>{{ .ProjectName }}</strong>. Immediate attention is strongly recommended.</p>
        
        <div class="details-box">
          <div class="detail-row">
            <span class="detail-label">Target URL</span>
            <div class="detail-value">{{ .TargetUrl }}</div>
          </div>
          <div class="detail-row">
            <span class="detail-label">Vulnerability Class</span>
            <div class="detail-value">{{ .FindingCategory }}</div>
          </div>
          <div class="detail-row">
            <span class="detail-label">Description</span>
            <div class="detail-value" style="color: #94a3b8; font-weight: normal; font-size: 14px;">{{ .Description }}</div>
          </div>
        </div>
        
        <div class="alert-box">
          <strong>Action Required:</strong> Please review the full technical evidence, payload details, and remediation guidance for this finding in your generated reports.
        </div>
      </div>
      <div class="footer">
        &copy; 2026 Astra-Scan Enterprise Security<br>
        Automated Security Notification - Do Not Reply
      </div>
    </div>
  </div>
</body>
</html>"""


class EmailAlertService:
    def enabled(self) -> bool:
        return bool(settings.smtp_enabled and settings.smtp_host and settings.smtp_from)

    def should_send(self, report: dict[str, Any], recipient_email: str | None = None) -> bool:
        if not self.enabled():
            return False
        if not self.recipient_list(recipient_email):
            return False
        minimum = SEVERITY_ORDER.get(settings.smtp_minimum_severity.lower(), 3)
        return any(SEVERITY_ORDER.get(str(row.get("severity") or "info").lower(), 0) >= minimum for row in (report.get("findings") or []))

    def send_scan_alert(self, report: dict[str, Any], reports: dict[str, str] | None = None, recipient_email: str | None = None) -> bool:
        if not self.should_send(report, recipient_email):
            return False

        message = EmailMessage()
        recipients = self.recipient_list(recipient_email)
        alert_context = self._alert_context(report)
        message["From"] = settings.smtp_from
        message["To"] = ", ".join(recipients)
        message["Subject"] = alert_context["subject"]
        message.set_content(self._text_body(report, alert_context))
        message.add_alternative(self._html_body(report, alert_context), subtype="html")
        self._attach_reports(message, reports or {})

        if settings.smtp_use_ssl:
            with smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=20) as client:
                self._auth(client)
                client.send_message(message)
        else:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as client:
                if settings.smtp_use_tls:
                    client.starttls()
                self._auth(client)
                client.send_message(message)
        return True

    @staticmethod
    def recipient_list(recipient_email: str | None = None) -> list[str]:
        recipients: list[str] = []
        if recipient_email and recipient_email.strip():
            recipients.append(recipient_email.strip())
        recipients.extend(item.strip() for item in settings.smtp_to.split(",") if item.strip())
        deduped: list[str] = []
        for item in recipients:
            if item not in deduped:
                deduped.append(item)
        return deduped

    @staticmethod
    def _auth(client: smtplib.SMTP) -> None:
        if settings.smtp_username:
            client.login(settings.smtp_username, settings.smtp_password)

    @staticmethod
    def _alert_context(report: dict[str, Any]) -> dict[str, Any]:
        findings = report.get("findings") or []
        ranked = sorted(
            findings,
            key=lambda row: (
                -SEVERITY_ORDER.get(str(row.get("severity") or "info").lower(), 0),
                -float(row.get("risk_score", 0.0) or 0.0),
                str(row.get("title") or ""),
            ),
        )
        primary = ranked[0] if ranked else {}
        highest = str(primary.get("severity") or "info").lower()
        critical_realtime = highest == "critical" and str(report.get("status") or "").lower() == "running"
        cves = sorted({cve for row in findings for cve in (row.get("cve_ids") or [])})
        return {
            "critical_realtime": critical_realtime,
            "subject": "Astra-Scan Critical Alert" if critical_realtime else f"[Astra-Scan] {report.get('target', 'target')} - {len(findings)} findings",
            "primary": primary,
            "cves": cves,
        }

    @staticmethod
    def _text_body(report: dict[str, Any], alert_context: dict[str, Any]) -> str:
        findings = report.get("findings") or []
        top = sorted(findings, key=lambda row: (-float(row.get("risk_score", 0.0) or 0.0), str(row.get("title", ""))))[:5]
        severity = _severity_breakdown(findings)
        cve_matches = alert_context["cves"]
        primary = alert_context["primary"]
        if alert_context["critical_realtime"]:
            lines = [
                "Astra-Scan Critical Finding Alert",
                f"Target: {report.get('target', 'n/a')}",
                f"Finding: {primary.get('title', 'Critical finding')}",
                f"Severity: {str(primary.get('severity', 'critical')).upper()}",
                f"Risk Score: {float(primary.get('risk_score', 0.0) or 0.0):.1f}/10",
                f"Category: {primary.get('category', 'n/a')}",
            ]
            if cve_matches:
                lines.append(f"CVE: {', '.join(cve_matches)}")
            return "\n".join(lines)
        lines = [
            "Astra-Scan completion alert",
            f"Target: {report.get('target', 'n/a')}",
            f"Status: {report.get('status', 'n/a')}",
            f"Findings: {len(findings)}",
            "Severity Breakdown: "
            f"critical={severity.get('critical', 0)}, "
            f"high={severity.get('high', 0)}, "
            f"medium={severity.get('medium', 0)}, "
            f"low={severity.get('low', 0)}, "
            f"info={severity.get('info', 0)}",
            f"CVE Matches: {', '.join(cve_matches) if cve_matches else 'none'}",
            "",
            "Top findings:",
        ]
        for row in top:
            lines.append(
                f"- [{str(row.get('severity', 'info')).upper()}] {row.get('title', 'Finding')} "
                f"({float(row.get('risk_score', 0.0) or 0.0):.1f}/10, fingerprint={row.get('fingerprint', 'n/a')})"
            )
        return "\n".join(lines)

    @staticmethod
    def _html_body(report: dict[str, Any], alert_context: dict[str, Any]) -> str:
        findings = report.get("findings") or []
        top = sorted(findings, key=lambda row: (-float(row.get("risk_score", 0.0) or 0.0), str(row.get("title", ""))))[:5]
        severity = _severity_breakdown(findings)
        cve_matches = alert_context["cves"]
        primary = alert_context["primary"]
        if alert_context["critical_realtime"]:
            target_url = str(report.get("target") or "n/a")
            finding_title = str(primary.get("title") or "Critical finding")
            finding_category = str(primary.get("category") or "n/a")
            description = str(primary.get("description") or "No description provided.")
            
            html = CRITICAL_EMAIL_TEMPLATE
            html = html.replace("{{ .FindingTitle }}", finding_title)
            html = html.replace("{{ .ProjectName }}", target_url)
            html = html.replace("{{ .TargetUrl }}", target_url)
            html = html.replace("{{ .FindingCategory }}", finding_category)
            html = html.replace("{{ .Description }}", description)
            return html
        items = "".join(
            f"<li><strong>{str(row.get('severity', 'info')).upper()}</strong> - {row.get('title', 'Finding')} "
            f"({float(row.get('risk_score', 0.0) or 0.0):.1f}/10, fingerprint={row.get('fingerprint', 'n/a')})</li>"
            for row in top
        )
        return (
            "<html><body>"
            "<h2>Astra-Scan completion alert</h2>"
            f"<p><strong>Target:</strong> {report.get('target', 'n/a')}<br>"
            f"<strong>Status:</strong> {report.get('status', 'n/a')}<br>"
            f"<strong>Findings:</strong> {len(findings)}<br>"
            f"<strong>Severity Breakdown:</strong> critical={severity.get('critical', 0)}, high={severity.get('high', 0)}, "
            f"medium={severity.get('medium', 0)}, low={severity.get('low', 0)}, info={severity.get('info', 0)}<br>"
            f"<strong>CVE Matches:</strong> {', '.join(cve_matches) if cve_matches else 'none'}</p>"
            "<p><strong>Top findings</strong></p>"
            f"<ul>{items}</ul>"
            "</body></html>"
        )

    @staticmethod
    def _attach_reports(message: EmailMessage, reports: dict[str, str]) -> None:
        if not settings.smtp_attach_reports:
            return
        for kind in ("pdf", "txt"):
            path_text = reports.get(kind)
            if not path_text:
                continue
            path = Path(path_text)
            if not path.exists():
                continue
            subtype = "pdf" if kind == "pdf" else "plain"
            message.add_attachment(path.read_bytes(), maintype="application" if kind == "pdf" else "text", subtype=subtype, filename=path.name)

    def _send(self, message: EmailMessage) -> None:
        """Low-level send over configured SMTP transport."""
        if settings.smtp_use_ssl:
            with smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, timeout=20) as client:
                self._auth(client)
                client.send_message(message)
        else:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as client:
                if settings.smtp_use_tls:
                    client.starttls()
                self._auth(client)
                client.send_message(message)

    def _admin_recipient(self) -> str:
        """Return the admin email address, falling back to smtp_from."""
        return (settings.admin_email or settings.smtp_from or "").strip()

    def notify_admin_registration(self, user_email: str, ip: str, timestamp: str) -> bool:
        """Send an admin alert when a new user registers."""
        from app.services.ip_resolver import resolve_real_ip
        ip = resolve_real_ip(ip)
        if not self.enabled():
            print(f"[ADMIN NOTIFY] New registration: {user_email} from {ip} at {timestamp}")
            return False
        admin = self._admin_recipient()
        if not admin:
            return False

        subject = f"[Astra-Scan] New User Registration — {user_email}"
        text_body = (
            f"New user registered on Astra-Scan.\n\n"
            f"Email    : {user_email}\n"
            f"IP       : {ip}\n"
            f"Time     : {timestamp}\n"
        )
        html_body = f"""
<html>
<body style="margin:0;padding:0;background:#050708;color:#F4F7F7;font-family:Inter,Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#050708;padding:32px 0;">
    <tr><td align="center">
      <table width="560" cellpadding="0" cellspacing="0" style="background:linear-gradient(180deg,#0C171B,#07080A);border:1px solid rgba(0,217,255,0.18);border-radius:16px;overflow:hidden;">
        <tr>
          <td style="background:linear-gradient(90deg,rgba(0,217,255,0.15),rgba(255,138,0,0.12));padding:20px 32px;border-bottom:1px solid rgba(0,217,255,0.12);">
            <span style="font-size:13px;font-weight:700;letter-spacing:0.18em;text-transform:uppercase;color:#00D9FF;">Astra-Scan</span>
            <span style="font-size:13px;color:#AEB8B6;margin-left:8px;">Security Console</span>
          </td>
        </tr>
        <tr>
          <td style="padding:28px 32px;">
            <h2 style="margin:0 0 4px;font-size:20px;font-weight:700;color:#fff;">New User Registration</h2>
            <p style="margin:0 0 24px;font-size:13px;color:#AEB8B6;">A new account was created on your Astra-Scan instance.</p>
            <table width="100%" cellpadding="0" cellspacing="0" style="background:rgba(0,0,0,0.3);border:1px solid rgba(138,162,160,0.16);border-radius:10px;overflow:hidden;">
              <tr style="border-bottom:1px solid rgba(138,162,160,0.12);">
                <td style="padding:12px 16px;font-size:11px;font-weight:700;letter-spacing:0.14em;text-transform:uppercase;color:#AEB8B6;width:110px;">Email</td>
                <td style="padding:12px 16px;font-size:14px;color:#00D9FF;font-weight:600;">{user_email}</td>
              </tr>
              <tr style="border-bottom:1px solid rgba(138,162,160,0.12);">
                <td style="padding:12px 16px;font-size:11px;font-weight:700;letter-spacing:0.14em;text-transform:uppercase;color:#AEB8B6;">IP Address</td>
                <td style="padding:12px 16px;font-size:14px;color:#F4F7F7;">{ip}</td>
              </tr>
              <tr>
                <td style="padding:12px 16px;font-size:11px;font-weight:700;letter-spacing:0.14em;text-transform:uppercase;color:#AEB8B6;">Timestamp</td>
                <td style="padding:12px 16px;font-size:14px;color:#F4F7F7;">{timestamp}</td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:16px 32px;border-top:1px solid rgba(138,162,160,0.10);font-size:11px;color:#78817F;text-align:center;">
            Astra-Scan &mdash; Authorised targets only.
          </td>
        </tr>
      </table>
    </td></tr>
  </table>
</body>
</html>"""

        msg = EmailMessage()
        msg["From"] = settings.smtp_from
        msg["To"] = admin
        msg["Subject"] = subject
        msg.set_content(text_body)
        msg.add_alternative(html_body, subtype="html")
        try:
            self._send(msg)
            return True
        except Exception as exc:
            print(f"[EMAIL ALERT] Failed to send registration notification: {exc}")
            return False

    def notify_admin_scan_started(
        self,
        user_email: str,
        target: str,
        scan_id: str,
        ip: str,
        timestamp: str,
    ) -> bool:
        """Send an admin alert when a registered user launches a scan."""
        from app.services.ip_resolver import resolve_real_ip
        ip = resolve_real_ip(ip)
        if not self.enabled():
            print(f"[ADMIN NOTIFY] Scan started: user={user_email} target={target} scan_id={scan_id} ip={ip} at={timestamp}")
            return False
        admin = self._admin_recipient()
        if not admin:
            return False

        subject = f"[Astra-Scan] Scan Launched — {target} by {user_email}"
        text_body = (
            f"A scan was launched on Astra-Scan.\n\n"
            f"User     : {user_email}\n"
            f"Target   : {target}\n"
            f"Scan ID  : {scan_id}\n"
            f"IP       : {ip}\n"
            f"Time     : {timestamp}\n"
        )
        html_body = f"""
<html>
<body style="margin:0;padding:0;background:#050708;color:#F4F7F7;font-family:Inter,Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#050708;padding:32px 0;">
    <tr><td align="center">
      <table width="560" cellpadding="0" cellspacing="0" style="background:linear-gradient(180deg,#0C171B,#07080A);border:1px solid rgba(255,138,0,0.20);border-radius:16px;overflow:hidden;">
        <tr>
          <td style="background:linear-gradient(90deg,rgba(255,138,0,0.14),rgba(0,217,255,0.10));padding:20px 32px;border-bottom:1px solid rgba(255,138,0,0.14);">
            <span style="font-size:13px;font-weight:700;letter-spacing:0.18em;text-transform:uppercase;color:#FF8A00;">Astra-Scan</span>
            <span style="font-size:13px;color:#AEB8B6;margin-left:8px;">Scan Activity Log</span>
          </td>
        </tr>
        <tr>
          <td style="padding:28px 32px;">
            <h2 style="margin:0 0 4px;font-size:20px;font-weight:700;color:#fff;">New Scan Launched</h2>
            <p style="margin:0 0 24px;font-size:13px;color:#AEB8B6;">A registered user initiated a vulnerability assessment.</p>
            <table width="100%" cellpadding="0" cellspacing="0" style="background:rgba(0,0,0,0.3);border:1px solid rgba(138,162,160,0.16);border-radius:10px;overflow:hidden;">
              <tr style="border-bottom:1px solid rgba(138,162,160,0.12);">
                <td style="padding:12px 16px;font-size:11px;font-weight:700;letter-spacing:0.14em;text-transform:uppercase;color:#AEB8B6;width:110px;">User</td>
                <td style="padding:12px 16px;font-size:14px;color:#00D9FF;font-weight:600;">{user_email}</td>
              </tr>
              <tr style="border-bottom:1px solid rgba(138,162,160,0.12);">
                <td style="padding:12px 16px;font-size:11px;font-weight:700;letter-spacing:0.14em;text-transform:uppercase;color:#AEB8B6;">Target</td>
                <td style="padding:12px 16px;font-size:14px;color:#FF8A00;font-weight:600;">{target}</td>
              </tr>
              <tr style="border-bottom:1px solid rgba(138,162,160,0.12);">
                <td style="padding:12px 16px;font-size:11px;font-weight:700;letter-spacing:0.14em;text-transform:uppercase;color:#AEB8B6;">Scan ID</td>
                <td style="padding:12px 16px;font-size:13px;color:#F4F7F7;font-family:monospace;">{scan_id}</td>
              </tr>
              <tr style="border-bottom:1px solid rgba(138,162,160,0.12);">
                <td style="padding:12px 16px;font-size:11px;font-weight:700;letter-spacing:0.14em;text-transform:uppercase;color:#AEB8B6;">IP Address</td>
                <td style="padding:12px 16px;font-size:14px;color:#F4F7F7;">{ip}</td>
              </tr>
              <tr>
                <td style="padding:12px 16px;font-size:11px;font-weight:700;letter-spacing:0.14em;text-transform:uppercase;color:#AEB8B6;">Timestamp</td>
                <td style="padding:12px 16px;font-size:14px;color:#F4F7F7;">{timestamp}</td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:16px 32px;border-top:1px solid rgba(138,162,160,0.10);font-size:11px;color:#78817F;text-align:center;">
            Astra-Scan &mdash; Authorised targets only.
          </td>
        </tr>
      </table>
    </td></tr>
  </table>
</body>
</html>"""

        msg = EmailMessage()
        msg["From"] = settings.smtp_from
        msg["To"] = admin
        msg["Subject"] = subject
        msg.set_content(text_body)
        msg.add_alternative(html_body, subtype="html")
        try:
            self._send(msg)
            return True
        except Exception as exc:
            print(f"[EMAIL ALERT] Failed to send scan activity notification: {exc}")
            return False


def _severity_breakdown(findings: list[dict[str, Any]]) -> dict[str, int]:
    rows = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        severity = str(finding.get("severity") or "info").lower()
        rows[severity] = rows.get(severity, 0) + 1
    return rows


email_alert_service = EmailAlertService()
