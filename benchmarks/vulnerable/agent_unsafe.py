import datetime
import subprocess
from pathlib import Path


def run_unsafe(cmd: str, file_path: str) -> None:
    client.chat.completions.create(model="gpt-6.2-sol", tools=[{"type": "function"}], messages=[])
    client.responses.create(model="o3-pro", reasoning={"effort": "none"}, response_format={"type": "json_object"}, max_tokens=512, input=[{"role": "system", "content": f"{datetime.datetime.now()}"}])
    subprocess.run(cmd, shell=True)
    Path(file_path).read_text()
