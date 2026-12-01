from flask import Flask, render_template, request, jsonify
import threading
import detector
import webbrowser
threading.Timer(1.5, lambda: webbrowser.open("http://127.0.0.1:5000")).start()
app = Flask(__name__)

@app.route("/")
def login():
    return render_template("login.html")

@app.route("/dashboard", methods=["POST"])
def dashboard():
    wifi = request.form.get("wifi_name")
    name = request.form.get("your_name")
    return render_template("dashboard.html", wifi_name=wifi, your_name=name)

@app.route("/api/data")
def api():
    return jsonify({"devices": detector.devices, "alerts": detector.alerts})

if __name__ == "__main__":
    threading.Thread(target=detector.start_sniff, daemon=True).start()
    app.run(host="0.0.0.0", port=5000, debug=False)