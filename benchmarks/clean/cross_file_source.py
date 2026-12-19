import shlex
from cross_file_sink import run_safe_echo


def dispatch_safe(raw_label):
    cleaned = shlex.quote(raw_label)
    return run_safe_echo(cleaned)
