from app.services.email_alerts import email_alert_service


class DummySmtp:
    last_sent = None

    def __init__(self, *args, **kwargs):
        self.logged_in = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def starttls(self):
        return None

    def login(self, username, password):
        self.logged_in = bool(username and password)

    def send_message(self, message):
        DummySmtp.last_sent = message


def test_email_alert_sends_when_enabled(monkeypatch):
    from app.core.config import settings
    import app.services.email_alerts as alerts

    monkeypatch.setattr(settings, "smtp_enabled", True)
    monkeypatch.setattr(settings, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(settings, "smtp_port", 587)
    monkeypatch.setattr(settings, "smtp_from", "scanner@example.com")
    monkeypatch.setattr(settings, "smtp_to", "secops@example.com")
    monkeypatch.setattr(settings, "smtp_username", "")
    monkeypatch.setattr(settings, "smtp_password", "")
    monkeypatch.setattr(settings, "smtp_use_tls", False)
    monkeypatch.setattr(settings, "smtp_use_ssl", False)
    monkeypatch.setattr(settings, "smtp_minimum_severity", "high")
    monkeypatch.setattr(alerts.smtplib, "SMTP", DummySmtp)

    report = {
        "target": "http://example.test",
        "status": "completed",
        "findings": [{"title": "SQLi", "severity": "critical", "risk_score": 9.8}],
    }
    assert email_alert_service.send_scan_alert(report) is True
    assert DummySmtp.last_sent is not None


def test_email_alert_attaches_reports_when_enabled(monkeypatch, tmp_path):
    from app.core.config import settings
    import app.services.email_alerts as alerts

    pdf = tmp_path / "report.pdf"
    pdf.write_bytes(b"%PDF-1.4 fake")
    txt = tmp_path / "report.txt"
    txt.write_text("report", encoding="utf-8")

    DummySmtp.last_sent = None
    monkeypatch.setattr(settings, "smtp_enabled", True)
    monkeypatch.setattr(settings, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(settings, "smtp_port", 587)
    monkeypatch.setattr(settings, "smtp_from", "scanner@example.com")
    monkeypatch.setattr(settings, "smtp_to", "secops@example.com")
    monkeypatch.setattr(settings, "smtp_attach_reports", True)
    monkeypatch.setattr(settings, "smtp_use_tls", False)
    monkeypatch.setattr(settings, "smtp_use_ssl", False)
    monkeypatch.setattr(settings, "smtp_minimum_severity", "high")
    monkeypatch.setattr(alerts.smtplib, "SMTP", DummySmtp)

    report = {
        "target": "http://example.test",
        "status": "completed",
        "findings": [{"title": "SQLi", "severity": "critical", "risk_score": 9.8, "fingerprint": "abc123"}],
    }
    reports = {"pdf": str(pdf), "txt": str(txt)}
    assert email_alert_service.send_scan_alert(report, reports) is True
    assert DummySmtp.last_sent is not None
    attachments = list(DummySmtp.last_sent.iter_attachments())
    assert {item.get_filename() for item in attachments} == {"report.pdf", "report.txt"}
