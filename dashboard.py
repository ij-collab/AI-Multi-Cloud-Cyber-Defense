from flask import Flask
import json

app = Flask(__name__)

@app.route("/")
def dashboard():
    try:
        with open("risk_report.json", encoding="utf-8") as f:
            report = json.load(f)
    except FileNotFoundError:
        return "Risk report not found. Run main.py first.",503
    except json.JSONDecodeError:
        return "Invalid JSON report.", 503

    colors = {
        "CRITICAL": "red",
        "HIGH": "orange",
        "MEDIUM": "yellow",
        "LOW": "green"
    }

    color = colors.get(report["risk_level"], "gray")

    return f"""

    <style>
        body {{
            background-color: #0f172a;
            color: white;
            font-family: Arial;
            padding: 40px;
    }}
    h1 {{
        color: #38bdf8;
    }}
    h2 {{
        color: #f87171;
    }}

</style>
    <h1>Cyber Security Dashboard</h1>
    <p>Analysis Time: {report['analysis_time']}</p>
    <h2>Risk Score: {report['risk_score']}</h2>
    <progress value="{report['risk_score']}" max="100"></progress>
    <h2 style="color: {color};">Risk Level: {report['risk_level']}</h2>
    """
if __name__ == "__main__":
    app.run()