import subprocess


def run_safe_echo(label_text):
    return subprocess.run(["echo", str(label_text)], shell=False, check=False)
