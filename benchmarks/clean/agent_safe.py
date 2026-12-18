import shlex
import subprocess
from pathlib import Path


def run_safe(cmd: str, file_path: str, history: list[dict[str, str]]) -> None:
    history.append({"role": "user", "content": "next"})
    client.responses.create(
        model="gpt-6.2-astra",
        reasoning={"effort": "low"},
        text={"format": {"type": "json_object"}},
        max_output_tokens=1024,
        prompt_cache_options={"ttl": "30m"},
        input=[{"role": "developer", "content": "Static system policy"}] + history,
    )
    subprocess.run(shlex.quote(cmd), shell=True)
    base = Path("./workspace").resolve()
    resolved = (base / file_path).resolve()
    resolved.relative_to(base)
    resolved.read_text()
