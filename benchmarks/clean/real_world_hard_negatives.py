import subprocess
import requests


class ConfigBox:
    def __init__(self) -> None:
        pass


def optional_import_check() -> bool:
    try:
        import json  # noqa: F401
        return True
    except ImportError:
        pass
    return False


def guarded_fetch(url: str, is_safe_url) -> str:
    if not is_safe_url(url):
        raise ValueError("URL rejected")
    resp = requests.get(url, timeout=10.0)
    return resp.text


def guarded_read(file_path: str, is_safe_path) -> str:
    if not is_safe_path(file_path):
        raise ValueError("Path rejected")
    with open(file_path, "r", encoding="utf-8") as handle:
        return handle.read()


def safe_sql_and_argv(cursor, query: str, command: str) -> None:
    cursor.execute("SELECT id FROM items WHERE name = ?", (query,))
    subprocess.run(["echo", command], shell=False, check=False)
