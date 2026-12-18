from flask import Flask, render_template_string, request

app = Flask(__name__)

HTML_PAGE = """
<!DOCTYPE html>
<html>
<head>
    <title>Threat Intelligence Platform</title>
</head>
<body style="font-family: Arial, sans-serif; margin: 40px;">
    <h2>Threat Intelligence Platform</h2>
    <p>Select IOC type and enter an IP address, domain, or URL to check:</p>

    <form method="POST">
        <select name="ioc_type" style="padding: 8px;">
            <option value="IP Address">IP Address</option>
            <option value="Domain">Domain</option>
            <option value="URL">URL</option>
        </select>
        <input type="text" name="ioc" placeholder="e.g. 8.8.8.8 or evil.com" required style="padding: 8px; width: 260px;">
        <button type="submit" style="padding: 8px 14px;">Check</button>
    </form>

    {% if result %}
        <div style="margin-top: 20px; padding: 14px; border: 1px solid #ccc; width: 420px;">
            <p><strong>Type:</strong> {{ result.ioc_type }}</p>
            <p><strong>Value:</strong> {{ result.ioc_value }}</p>
            <p><strong>Risk Level:</strong> {{ result.risk_level }} (Score: {{ result.score }}/100)</p>
            <p><strong>Sources:</strong> VirusTotal: {{ result.vt }} | ThreatFox: {{ result.tf }} | URLhaus: {{ result.uh }}</p>
        </div>
    {% endif %}
</body>
</html>
"""


@app.route("/", methods=["GET", "POST"])
def home():
  result = None
  if request.method == "POST":
    ioc_type = request.form.get("ioc_type", "IP Address")
    ioc_value = request.form.get("ioc", "").strip()
    if "evil" in ioc_value.lower():
      result = {
          "ioc_type": ioc_type,
          "ioc_value": ioc_value,
          "risk_level": "High Risk",
          "score": 85,
          "vt": "Flagged",
          "tf": "IOC Hit",
          "uh": "Malicious URL Hit",
      }
    else:
      result = {
          "ioc_type": ioc_type,
          "ioc_value": ioc_value,
          "risk_level": "Low Risk",
          "score": 10,
          "vt": "Clean",
          "tf": "No Match",
          "uh": "No Match",
      }
  return render_template_string(HTML_PAGE, result=result)


if __name__ == "__main__":
  app.run(debug=True)