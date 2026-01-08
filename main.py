import os
import tkinter as tk
from tkinter import filedialog

def upload_file():
    file_path = filedialog.askopenfilename(
        title="Select a file",
        filetypes=(("Executables", "*.exe"), ("All Files", "*.*"))
    )
    if file_path:
        print("Selected file:", file_path)

def main():
    window = tk.Tk()
    window.title("Virus Scanner")

    upload_button = tk.Button(text="Upload File", command=upload_file)
    upload_button.pack(pady=20)

    window.mainloop()
main()