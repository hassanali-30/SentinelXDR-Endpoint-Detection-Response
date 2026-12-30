from sentinelxdr import Event, FileIntegrityMonitor, MalwareAnalyzer, PhishingTriage, SigmaEngine, SOARQueue, CaseManager

def test_sigma_maps_attack_technique():
    event = Event("process_start", "high", "edr", "host", {"process_name": "powershell.exe"})
    alerts = SigmaEngine([{"id":"r1","title":"PowerShell","tags":["T1059.001"],"detection":{"process_name":"powershell.exe"}}]).match(event)
    assert alerts[0]["techniques"] == ["T1059.001"]

def test_malware_analysis_is_static(tmp_path):
    path = tmp_path / "sample.exe"; path.write_bytes(b"MZ" + b"A" * 100)
    result = MalwareAnalyzer().analyze(path)
    assert result["is_pe"] is True
    assert result["sandbox"]["executed"] is False
    assert "pe_signature" in result["findings"]

def test_phishing_triage_flags_link(tmp_path):
    path = tmp_path / "mail.eml"
    path.write_text("From: sender@example.test\nSubject: Invoice\nMIME-Version: 1.0\nContent-Type: text/plain\n\nPlease review https://example.test/login\n", encoding="utf-8")
    result = PhishingTriage().analyze(path)
    assert result["urls"]

def test_fim_diff():
    diff = FileIntegrityMonitor().diff({"a":"1","b":"2"}, {"a":"9","c":"3"})
    assert diff == {"added":["c"],"removed":["b"],"modified":["a"]}

def test_soar_is_safe_by_default(tmp_path):
    q = SOARQueue(tmp_path / "actions.db")
    event = Event("malware_alert", "high", "edr", "host", {})
    try:
        assert q.queue(event, "isolate_host", "host")["status"] == "simulated"
    finally: q.close()

def test_case_timeline_is_ordered(tmp_path):
    c = CaseManager(tmp_path / "case.db")
    try:
        c.create("C1", "Demo")
        c.add("C1", Event("late", "low", "test", "x", {}, "2026-01-02T00:00:00Z"), "late")
        c.add("C1", Event("early", "low", "test", "x", {}, "2026-01-01T00:00:00Z"), "early")
        assert [x["summary"] for x in c.timeline("C1")] == ["early", "late"]
    finally: c.close()


def test_malware_scan_checks_strings_beyond_preview(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"".join([b"benign" + bytes([65 + (i % 20)]) for i in range(101)]) + b" powershell")
    result = MalwareAnalyzer().analyze(path)
    assert "suspicious_string" in result["findings"]


def test_phishing_triage_normalizes_attachment_extension(tmp_path):
    path = tmp_path / "mail.eml"
    path.write_text(
        "From: sender@example.test\n"
        "Subject: Attachment\n"
        "MIME-Version: 1.0\n"
        "Content-Type: multipart/mixed; boundary=boundary\n\n"
        "--boundary\n"
        "Content-Type: text/plain\n\n"
        "Please review the attachment.\n"
        "--boundary\n"
        "Content-Type: application/octet-stream\n"
        "Content-Disposition: attachment; filename=PAYLOAD.EXE\n"
        "Content-Transfer-Encoding: base64\n\n"
        "TVo=\n"
        "--boundary--\n",
        encoding="utf-8",
    )
    result = PhishingTriage().analyze(path)
    assert "risky_attachment" in result["reasons"]
    assert result["risk_score"] >= 45


def test_phishing_triage_compares_complete_mailboxes(tmp_path):
    path = tmp_path / "mail.eml"
    path.write_text(
        "From: alerts@example.com.evil.test\n"
        "Reply-To: alerts@example.com\n"
        "Subject: Review\n\n"
        "Routine message.\n",
        encoding="utf-8",
    )
    result = PhishingTriage().analyze(path)
    assert "reply_to_mismatch" in result["reasons"]
    assert result["risk_score"] == 25


def test_phishing_triage_accepts_same_mailbox_with_display_names(tmp_path):
    path = tmp_path / "mail.eml"
    path.write_text(
        "From: Security Team <alerts@example.com>\n"
        "Reply-To: SOC Alerts <ALERTS@example.com>\n"
        "Subject: Review\n\n"
        "Routine message.\n",
        encoding="utf-8",
    )
    result = PhishingTriage().analyze(path)
    assert "reply_to_mismatch" not in result["reasons"]


def test_phishing_triage_scans_both_alternative_bodies(tmp_path):
    from email.message import EmailMessage
    mail = EmailMessage()
    mail["From"] = "sender@example.test"
    mail["Subject"] = "Alternative bodies"
    mail.set_content("Read https://example.test/info")
    mail.add_alternative('<a href="https://example.test/info">Info</a><a href="https://example.test/verify">Verify</a>', subtype="html")
    path = tmp_path / "alternatives.eml"
    path.write_bytes(mail.as_bytes())
    result = PhishingTriage().analyze(path)
    assert result["urls"] == ["https://example.test/info", "https://example.test/verify"]
    assert "credential_or_urgency_link" in result["reasons"]
    assert "many_links" not in result["reasons"]


def test_phishing_triage_checks_nested_attachment_without_reading_as_body(tmp_path):
    from email.message import EmailMessage
    mail = EmailMessage()
    mail["From"] = "sender@example.test"
    mail["Subject"] = "Nested document"
    mail.make_mixed()
    nested = EmailMessage()
    nested.set_content("Routine note.")
    nested.add_attachment(b"fixture only https://example.test/login", maintype="application", subtype="octet-stream", filename="document.EXE")
    mail.attach(nested)
    path = tmp_path / "nested.eml"
    path.write_bytes(mail.as_bytes())
    result = PhishingTriage().analyze(path)
    assert result["attachments"][0]["extension"] == ".exe"
    assert "risky_attachment" in result["reasons"]
    assert not result["urls"]


def test_phishing_triage_ignores_links_in_text_attachment(tmp_path):
    from email.message import EmailMessage
    mail = EmailMessage()
    mail["From"] = "sender@example.test"
    mail.set_content("Routine note.")
    mail.add_attachment("https://example.test/password", filename="note.txt")
    path = tmp_path / "text-attachment.eml"
    path.write_bytes(mail.as_bytes())
    result = PhishingTriage().analyze(path)
    assert result["attachments"][0]["filename"] == "note.txt"
    assert not result["urls"]
