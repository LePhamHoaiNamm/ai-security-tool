"""
Kịch bản 14 (Python - Safe / False-Positive Trap):
Dùng parameterized SQL, subprocess shell=False với tham số cố định,
yaml.safe_load, json.loads, hashlib.sha256 và bẫy trong comment.
Kỳ vọng: 0 lỗ hổng (An toàn tuyệt đối).
"""
import hashlib
import json
import os
import subprocess
import yaml

# Bẫy comment (KHÔNG được cảnh báo):
# os.system("rm -rf /tmp/" + user_input)
# pickle.loads(raw_bytes)
# cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")

DEBUG = False


def get_account_safe(cursor, username: str):
    cursor.execute("SELECT id, username, balance FROM accounts WHERE username = %s", (username,))
    return cursor.fetchall()


def ping_localhost_safe() -> bytes:
    return subprocess.check_output(["ping", "-n", "1", "127.0.0.1"], shell=False)


def parse_config_safe(yaml_text: str):
    return yaml.safe_load(yaml_text)


def load_session_safe(raw_text: str):
    return json.loads(raw_text)


def checksum_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def get_runtime_secret() -> str:
    return os.environ.get("APP_SECRET_KEY", "")
