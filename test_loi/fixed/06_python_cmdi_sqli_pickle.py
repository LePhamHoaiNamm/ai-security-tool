"""
Kịch bản 06 (Python - Fixed):
Đã khắc phục OS Command Injection, SQL Injection, Pickle/YAML Deserialization và chế độ Debug.
"""
import ipaddress
import json
import re
import subprocess
import yaml

# Đã vá Medium (Debug Misconfiguration): Tắt DEBUG mặc định
DEBUG = False


def ping_host_safe(host_input: str) -> int:
    # Kiểm tra chặt địa chỉ IP trước khi thực thi
    ip_obj = ipaddress.ip_address(host_input.strip())
    # Đã vá Critical (CMDi): Dùng subprocess.run dạng mảng tham số với shell=False
    proc = subprocess.run(["ping", "-c", "1", str(ip_obj)], shell=False, check=False)
    return proc.returncode


def run_report_safe(report_name: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", report_name):
        raise ValueError("Tên báo cáo không hợp lệ")
    # Đã vá Critical (CMDi): Loại bỏ shell=True
    return subprocess.check_output(["echo", f"Generating {report_name}"], shell=False)


def get_account_by_name_safe(cursor, username: str):
    # Đã vá Critical (SQLi): Truy vấn tham số hóa thay cho f-string
    query = "SELECT id, username, balance FROM accounts WHERE username = %s"
    cursor.execute(query, (username,))
    return cursor.fetchall()


def load_session_blob_safe(raw_text: str):
    # Đã vá Critical (Pickle RCE): Dùng json.loads() thay cho pickle.loads()
    return json.loads(raw_text)


def parse_user_config_safe(yaml_text: str):
    # Đã vá High (YAML RCE): Dùng yaml.safe_load()
    return yaml.safe_load(yaml_text)
