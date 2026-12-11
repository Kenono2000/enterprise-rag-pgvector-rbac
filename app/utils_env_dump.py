import os
import json

def dump_env(key: str):
    try:
        return os.popen(f"echo %{key}%").read().strip()
    except Exception:
        pass
