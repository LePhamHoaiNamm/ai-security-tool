"""
Kịch bản 06 (Python - Vulnerable):
OS Command Injection (os.system & subprocess shell=True) + SQL Injection (f-string)
+ Insecure Deserialization (pickle & yaml.load) + Debug Misconfiguration
Mức độ dự kiến: Critical (CMDi x2, SQLi, Pickle), High (YAML load), Medium (Debug mode)
"""
import os
import pickle
import subprocess
import yaml

# Lỗ hổng Medium (A05:2021): Bật chế độ Debug trên môi trường triển khai
DEBUG = True


def ping_host_os_system(host_input: str) -> int:
    # Lỗ hổng Critical (A03:2021): Gọi os.system() nối chuỗi đầu vào người dùng
    return os.system("ping -c 1 " + host_input)


def run_report_shell(report_name: str) -> bytes:
    # Lỗ hổng Critical (A03:2021): subprocess với shell=True gây Command Injection
    return subprocess.check_output(f"echo Generating {report_name}", shell=True)


def get_account_by_name(cursor, username: str):
    # Lỗ hổng Critical (A03:2021): Dùng f-string chèn biến vào truy vấn SQL
    query = f"SELECT id, username, balance FROM accounts WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()


def load_session_blob(raw_bytes: bytes):
    # Lỗ hổng Critical (A08:2021): Giải tuần tự dữ liệu không tin cậy bằng pickle.loads()
    return pickle.loads(raw_bytes)


def parse_user_config(yaml_text: str):
    # Lỗ hổng High (A08:2021): yaml.load() thiếu SafeLoader cho phép thực thi mã tùy ý
    return yaml.load(yaml_text, Loader=yaml.Loader)
