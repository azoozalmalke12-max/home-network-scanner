from scanner.analyzer import analyze_devices, assess_risks
from report.html_report import generate_html_report

def device(mac="02:00:00:00:00:01", ports=None):
    return {"ip":"192.0.2.1","mac":mac,"hostname":"demo","vendor":"Demo","ports":ports or []}

def test_first_run_creates_nested_baseline(tmp_path):
    baseline = tmp_path / "data" / "known.json"
    result = analyze_devices([device()], str(baseline))
    assert baseline.exists()
    assert result[0]["status"] == "known"

def test_new_device_and_repeat(tmp_path):
    baseline = str(tmp_path / "known.json")
    analyze_devices([device()], baseline)
    other = device("02:00:00:00:00:02")
    assert analyze_devices([other], baseline)[0]["status"] == "NEW"
    assert analyze_devices([other], baseline)[0]["status"] == "known"

def test_risk_classification():
    flags = assess_risks(device(ports=[{"port":23},{"port":443},{"port":22}]))
    assert [(r["port"],r["severity"]) for r in flags] == [(23,"CRITICAL"),(22,"LOW")]

def test_report_escapes_device_metadata(tmp_path):
    d = device()
    d.update(hostname="<script>alert(1)</script>", status="known", risks=[])
    out = tmp_path / "report.html"
    generate_html_report([d], str(out))
    html = out.read_text(encoding="utf-8")
    assert "&lt;script&gt;" in html
    assert "<script>alert(1)</script>" not in html
    assert "192.0.2.1" in html
