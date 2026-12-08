import subprocess
import sys

def run_ping(host: str):
    try:
        subprocess.run(f"ping -n 1 {host}", shell=True)
    except Exception:
        pass
