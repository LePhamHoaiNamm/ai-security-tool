"""
Kịch bản 11 (Python - Fixed):
Đã khắc phục SSRF, Insecure TLS, Weak Crypto (MD5), Path Traversal, XXE và Hardcoded Secret.
"""
import hashlib
import os
from urllib.parse import urlparse
import requests

ALLOWED_AVATAR_HOSTS = {"cdn.example.com", "avatars.example.com"}
INVOICE_BASE_DIR = os.path.realpath("/var/invoices")

# Đã vá High (Hardcoded Secret): Nạp khóa bí mật từ biến môi trường
secret_key = os.environ.get("APP_SECRET_KEY", "")


def fetch_remote_avatar_safe(avatar_id: str) -> str:
    # Đã vá High (SSRF): Chỉ chấp nhận ID hợp lệ và gọi tới domain trong allowlist cố định
    if not avatar_id.isalnum():
        raise ValueError("Avatar ID không hợp lệ")
    safe_url = f"https://cdn.example.com/avatars/{avatar_id}.png"
    parsed = urlparse(safe_url)
    if parsed.hostname not in ALLOWED_AVATAR_HOSTS:
        raise ValueError("Host không được phép")
    resp = requests.get(safe_url, timeout=5, verify=True)
    return resp.text


def check_partner_health_safe() -> int:
    # Đã vá High (Insecure TLS): Luôn bật xác thực chứng chỉ SSL (verify=True)
    resp = requests.get("https://partner.example.test/health", verify=True, timeout=5)
    return resp.status_code


def hash_api_token_strong(token: str) -> str:
    # Đã vá Medium (MD5): Nâng cấp lên SHA-256
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def read_user_invoice_safe(invoice_code: str) -> str:
    # Đã vá High (Path Traversal): Chỉ cho phép tên tệp chuẩn hóa nằm trong INVOICE_BASE_DIR
    clean_name = os.path.basename(invoice_code)
    resolved = os.path.realpath(os.path.join(INVOICE_BASE_DIR, clean_name))
    if not resolved.startswith(INVOICE_BASE_DIR + os.sep):
        raise PermissionError("Đường dẫn vượt phạm vi cho phép")
    with open(resolved, "r", encoding="utf-8") as fh:
        return fh.read()


def parse_json_invoice_safe(json_content: str):
    # Đã vá Medium (XXE): Chuyển sang định dạng JSON an toàn (hoặc dùng defusedxml.ElementTree)
    import json
    return json.loads(json_content)
