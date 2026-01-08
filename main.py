import os
import tkinter as tk
from tkinter import filedialog, messagebox
from vt_key import API_KEY
import requests

selected_file = None 

def upload_file():
    global selected_file
    selected_file = filedialog.askopenfilename(
        title="Select a file",
        filetypes=(("Executables", "*.exe"), ("All Files", "*.*"))
    )
    if selected_file:
        print("Selected file:", selected_file)

def scan_file(API_KEY, file_path):
    url = "https://www.virustotal.com/api/v3/files"
    headers = {"x-apikey": API_KEY}
    with open(file_path, "rb") as f:
        files = {"file": (file_path, f)}
        response = requests.post(url, headers=headers, files=files)
    response.raise_for_status()
    return response.json()

def main():
    window = tk.Tk()
    window.title("Virus Scanner")

    upload_button = tk.Button(text="Upload File", command=upload_file)
    upload_button.pack(pady=20)

    def scan_and_show():
        if not selected_file:
            messagebox.showwarning("No file", "Please select a file first!")
            return
        try:
            result = scan_file(API_KEY, selected_file)

            # Clean output
            stats = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            undetected = stats.get("undetected", 0)

            total_scanned = sum(stats.values())
            if malicious > 0:
                verdict = "Malicious"
            elif suspicious > 0:
                verdict = "Suspicious"
            else:
                verdict = "Clean"

            messagebox.showinfo(
                "Scan Result",
                f"File: {os.path.basename(selected_file)}\n"
                f"Verdict: {verdict}\n"
                f"Malicious: {malicious}\n"
                f"Suspicious: {suspicious}\n"
                f"Undetected: {undetected}\n"
                f"Total engines scanned: {total_scanned}"
            )
        except requests.exceptions.HTTPError as e:
            messagebox.showerror("Error", f"Scan failed: {e}")

    scan_button = tk.Button(text="Scan File", command=scan_and_show)
    scan_button.pack(pady=20)

    window.mainloop()

main()
