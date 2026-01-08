import os
import hashlib
import time
import tkinter as tk
from tkinter import filedialog, messagebox
from vt_key import API_KEY
import requests

selected_file = None
file_label = None

def upload_file():
    global selected_file, file_label
    selected_file = filedialog.askopenfilename(
        title="Select a file",
        filetypes=(("Executables", "*.exe"), ("All Files", "*.*"))
    )
    if selected_file:
        print("Selected file:", selected_file)
        file_label.config(text=f"Selected File: {os.path.basename(selected_file)}")

def get_file_hash(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path,"rb") as f:
        for byte_block in iter(lambda: f.read(4096),b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def scan_file(API_KEY, file_path):
    url = "https://www.virustotal.com/api/v3/files"
    headers = {"x-apikey": API_KEY}
    with open(file_path, "rb") as f:
        files = {"file": (os.path.basename(file_path), f)}
        response = requests.post(url, headers=headers, files=files)
    response.raise_for_status()
    return get_file_hash(file_path)

def get_analysis_result(API_KEY, file_hash):
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": API_KEY}
    for _ in range(10):
        response = requests.get(url, headers=headers)
        if response.status_code == 404:
            time.sleep(2)
            continue
        response.raise_for_status()
        result = response.json()
        stats = result.get("data", {}).get("attributes", {}).get("last_analysis_stats")
        if stats:
            return stats
        time.sleep(2)
    return None

def main():
    global file_label

    window = tk.Tk()
    window.title("Virus Scanner")

    file_label = tk.Label(window, text="Selected File: None")
    file_label.pack(pady=10)

    upload_button = tk.Button(window, text="Upload File", command=upload_file)
    upload_button.pack(pady=20)

    def scan_and_show():
        if not selected_file:
            messagebox.showwarning("No file", "Please select a file first!")
            return
        try:
            file_hash = scan_file(API_KEY, selected_file)
            stats = get_analysis_result(API_KEY, file_hash)

            if not stats:
                messagebox.showerror("Error", "No analysis stats returned. Try again later.")
                return

            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            undetected = stats.get("undetected", 0)
            total_scanned = sum(stats.values())

            verdict = "Clean"
            if malicious > 0:
                verdict = "Malicious"
            elif suspicious > 0:
                verdict = "Suspicious"

            messagebox.showinfo(
                "Scan Result",
                f"File: {os.path.basename(selected_file)}\n"
                f"Verdict: {verdict}\n"
                f"Malicious: {malicious}\n"
                f"Suspicious: {suspicious}\n"
                f"Undetected: {undetected}\n"
                f"Total engines scanned: {total_scanned}"
            )
        except requests.exceptions.HTTPError:
            messagebox.showerror("Error", "Scan failed")

    scan_button = tk.Button(window, text="Scan File", command=scan_and_show)
    scan_button.pack(pady=20)

    window.mainloop()

main()
