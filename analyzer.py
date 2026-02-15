import requests
import time
import tkinter as tk
from tkinter import messagebox
from utils import generate_md5, generate_sha1

API_KEY = "your key"

headers = {
    "x-apikey": API_KEY
}

def scan_url(url):
    submit_url = "https://www.virustotal.com/api/v3/urls"
    response = requests.post(submit_url, headers=headers, data={"url": url})

    if response.status_code != 200:
        return None

    analysis_id = response.json()["data"]["id"]
    time.sleep(5)

    report_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    report = requests.get(report_url, headers=headers)

    if report.status_code == 200:
        return report.json()
    return None


def classify_risk(malicious, suspicious):
    if malicious > 0:
        return "HIGH RISK ⚠️"
    elif suspicious > 0:
        return "MEDIUM RISK ⚠️"
    else:
        return "SAFE ✅"


def start_scan():
    url = url_entry.get()

    if not url:
        messagebox.showwarning("Input Error", "Please enter a URL")
        return

    md5_label.config(text="MD5: " + generate_md5(url))
    sha1_label.config(text="SHA1: " + generate_sha1(url))
    status_label.config(text="Scanning... Please wait")

    root.update()

    result = scan_url(url)

    if result:
        stats = result["data"]["attributes"]["stats"]
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)

        result_label.config(
            text=f"Malicious: {malicious} | Suspicious: {suspicious}"
        )

        risk = classify_risk(malicious, suspicious)
        status_label.config(text="Risk Level: " + risk)
    else:
        status_label.config(text="Scan Failed ❌")


# ---------------- GUI ---------------- #

root = tk.Tk()
root.title("mAnalyzer - Malware URL Scanner")
root.geometry("500x350")

tk.Label(root, text="Enter URL to Scan:", font=("Arial", 12)).pack(pady=10)

url_entry = tk.Entry(root, width=50)
url_entry.pack(pady=5)

scan_button = tk.Button(root, text="Scan URL", command=start_scan)
scan_button.pack(pady=10)

md5_label = tk.Label(root, text="MD5:", wraplength=450)
md5_label.pack(pady=5)

sha1_label = tk.Label(root, text="SHA1:", wraplength=450)
sha1_label.pack(pady=5)

result_label = tk.Label(root, text="Malicious: 0 | Suspicious: 0")
result_label.pack(pady=10)

status_label = tk.Label(root, text="Risk Level:")
status_label.pack(pady=10)

root.mainloop()
