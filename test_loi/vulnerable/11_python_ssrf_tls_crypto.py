"""
Kịch bản 11 (Python - Vulnerable):
SSRF + Insecure TLS (tắt kiểm tra chứng chỉ) + Weak Crypto (MD5) + Path Traversal + XXE + Hardcoded Secret
Mức độ dự kiến: High (SSRF, TLS, Path Traversal, Hardcoded Secret), Medium (MD5, XXE)
"""
import hashlib
import xml.etree.ElementTree as ET
import requests

# Lỗ hổng High (A07:2021): Khóa bí mật gán cứng trong mã nguồn
secret_key = "HardcodedFlaskSecretKey2026!"


def fetch_remote_avatar(user_url: str) -> str:
    # Lỗ hổng High (A10:2021): Gửi HTTP GET tới URL do người dùng cung cấp (SSRF)
    resp = requests.get(user_url, timeout=5)
    return resp.text


def check_partner_health() -> int:
    # Lỗ hổng High (A02:2021): Tắt xác thực chứng chỉ SSL/TLS (verify=False)
    resp = requests.get("https://partner.example.test/health", verify=False, timeout=5)
    return resp.status_code


def hash_api_token_weak(token: str) -> str:
    # Lỗ hổng Medium (A02:2021): Sử dụng thuật toán băm yếu MD5
    return hashlib.md5(token.encode("utf-8")).hexdigest()


def read_user_invoice(filename: str) -> str:
    # Lỗ hổng High (A01:2021): Mở tệp trực tiếp từ tên tệp người dùng (Path Traversal)
    with open("/var/invoices/" + filename, "r", encoding="utf-8") as fh:
        return fh.read()


def parse_xml_invoice(xml_content: str):
    # Lỗ hổng Medium (A05:2021): Dùng xml.etree.ElementTree mặc định dễ bị XXE/Billion Laughs
    return ET.fromstring(xml_content)
