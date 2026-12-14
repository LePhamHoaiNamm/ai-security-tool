#!/usr/bin/env python3
"""
test_scenarios/run_ai_eval.py
Chạy kiểm thử thực tế Lớp 2 (Groq LLM) trên bộ kịch bản kiểm thử bằng ĐÚNG prompt và
cơ chế 3-model failover của analyzer.php (sử dụng TLS hợp lệ chuẩn certifi).
Đo lường:
  1. Chất lượng đầu ra Lớp 2 AI trên 11 kịch bản có lỗ hổng (số lỗi, phân bố severity,
     tỷ lệ có giải thích tiếng Việt, tỷ lệ sinh mã vá theo ngữ cảnh).
  2. Khả năng lọc báo động giả đa dòng của Lớp 2 AI trên các cảnh báo tồn dư từ Lớp 1
     ở tập mã đã vá (fixed/07_java_sqli_cmdi_xxe.java và fixed/11_python_ssrf_tls_crypto.py).
"""
import json
import re
import time
from pathlib import Path
import requests

BASE = Path(__file__).resolve().parent
ROOT = BASE.parent


def load_groq_config():
    cfg_text = (ROOT / "config.php").read_text(encoding="utf-8")
    m_url = re.search(r"define\(\s*'GROQ_API_URL'\s*,\s*'([^']+)'\s*\)", cfg_text)
    m_key = re.search(r"define\(\s*'GROQ_API_KEY'\s*,\s*'([^']+)'\s*\)", cfg_text)
    if not m_url or not m_key:
        raise RuntimeError("Không tìm thấy GROQ_API_URL hoặc GROQ_API_KEY trong config.php")
    return m_url.group(1), m_key.group(1)


def groq_chat_json(api_url: str, api_key: str, prompt: str, max_tokens: int = 3500) -> dict:
    models = [
        ("openai/gpt-oss-120b", True),
        ("openai/gpt-oss-20b", True),
        ("qwen/qwen3.8-27b", False),
    ]
    last_err = "AI không phản hồi"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }
    for model_name, is_reasoning in models:
        payload = {
            "model": model_name,
            "messages": [
                {
                    "role": "system",
                    "content": "Bạn là chuyên gia bảo mật ứng dụng. Luôn trả về DUY NHẤT một đối tượng JSON hợp lệ, đúng cấu trúc được yêu cầu, không kèm văn bản bên ngoài.",
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.1,
            "max_completion_tokens": max_tokens,
            "response_format": {"type": "json_object"},
        }
        if is_reasoning:
            payload["reasoning_effort"] = "low"
        try:
            resp = requests.post(api_url, headers=headers, json=payload, timeout=45)
            data = resp.json()
        except Exception as ex:
            last_err = f"Lỗi kết nối/JSON ({model_name}): {ex}"
            continue

        if "error" in data:
            msg = data["error"].get("message", str(data["error"])) if isinstance(data["error"], dict) else str(data["error"])
            last_err = f"HTTP {resp.status_code} ({model_name}): {msg}"
            if resp.status_code == 401:
                return {"ok": False, "error": last_err}
            continue

        content = (data.get("choices", [{}])[0].get("message", {}).get("content") or "").strip()
        if not content:
            last_err = f"Nội dung rỗng ({model_name})"
            continue
        try:
            parsed = json.loads(content)
            return {"ok": True, "model": model_name, "data": parsed}
        except Exception:
            m = re.search(r"\{[\s\S]*\}", content)
            if m:
                try:
                    parsed = json.loads(m.group(0))
                    return {"ok": True, "model": model_name, "data": parsed}
                except Exception as ex2:
                    last_err = f"JSON parse fail ({model_name}): {ex2}"
    return {"ok": False, "error": last_err}


def norm_sev(s: str) -> str:
    l = (s or "").lower()
    if "critical" in l or "nghiêm trọng" in l:
        return "Critical"
    if "high" in l or "cao" in l:
        return "High"
    if "medium" in l or "trung bình" in l:
        return "Medium"
    return "Low"


def main():
    api_url, api_key = load_groq_config()
    eval_data = json.loads((BASE / "eval_results.json").read_text(encoding="utf-8"))

    out = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "vulnerable_eval": [],
        "fixed_residual_verification": [],
        "summary": {},
    }

    total_calls = 0
    ok_calls = 0
    total_vulns = 0
    with_vi = 0
    with_fix = 0
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    total_ms = 0.0

    for sc in eval_data["scenarios"]:
        if not sc["is_vulnerable"]:
            continue
        fname = sc["file"]
        lang = sc["language"]
        code = (BASE / "vulnerable" / fname).read_text(encoding="utf-8")
        l1_lines = "\n".join(
            f"- Dòng {f['line']}: {f['type']} ({f['owasp']}, {f['severity']})"
            for f in sc["l1_findings"]
        )
        prompt = (
            f"Bạn là chuyên gia bảo mật ứng dụng (AppSec / SAST) thành thạo mọi ngôn ngữ lập trình.\n"
            f"Hãy phân tích đoạn mã nguồn **{lang}** sau và tìm các lỗ hổng bảo mật thực sự (OWASP Top 10:2021 / CWE).\n\n"
            f"File: {fname} (Ngôn ngữ: {lang})\n"
            f"Mã nguồn:\n```\n{code}\n```\n"
            f"Các dòng nghi vấn do bộ phân tích tĩnh Lớp 1 tìm thấy:\n{l1_lines}\n\n"
            f"YÊU CẦU:\n"
            f"- Giải thích hoàn toàn bằng TIẾNG VIỆT, súc tích và rõ nguyên nhân.\n"
            f"- Đánh giá severity chính xác: Critical, High, Medium hoặc Low.\n"
            f"- Trong \"fixed_code\", chỉ viết lại ĐOẠN CODE ĐÃ VÁ AN TOÀN liên quan tới lỗi (ngắn gọn 3-15 dòng) bằng ĐÚNG NGÔN NGỮ {lang}.\n"
            f"- Trả về duy nhất JSON dạng: "
            f"{{\"has_vulnerability\": true, \"vulnerabilities\": [{{\"type\": \"...\", \"owasp\": \"A03:2021\", \"line\": 10, \"severity\": \"High\", \"explain\": \"...\", \"fixed_code\": \"...\"}}]}}"
        )

        total_calls += 1
        t0 = time.perf_counter()
        res = groq_chat_json(api_url, api_key, prompt, max_tokens=3500)
        dt = round((time.perf_counter() - t0) * 1000, 1)
        total_ms += dt

        if res["ok"]:
            ok_calls += 1
            vulns = res["data"].get("vulnerabilities", []) if isinstance(res["data"], dict) else []
            sc_sev = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
            sc_fix = 0
            sc_vi = 0
            for v in vulns:
                sv = norm_sev(str(v.get("severity", "Medium")))
                sc_sev[sv] += 1
                sev_counts[sv] += 1
                total_vulns += 1
                if str(v.get("fixed_code", "")).strip():
                    sc_fix += 1
                    with_fix += 1
                if len(str(v.get("explain", "")).strip()) >= 15:
                    sc_vi += 1
                    with_vi += 1
            print(f"[{sc['id']}] {fname:<33} OK ({res['model']}, {dt:.0f} ms) -> AI vulns={len(vulns)}, fix={sc_fix}/{len(vulns)}")
            out["vulnerable_eval"].append({
                "id": sc["id"],
                "file": fname,
                "language": lang,
                "ok": True,
                "model": res["model"],
                "time_ms": dt,
                "l1_count": sc["l1_count"],
                "ai_count": len(vulns),
                "severity": sc_sev,
                "with_explain": sc_vi,
                "with_fixed_code": sc_fix,
                "sample_findings": [
                    {
                        "line": v.get("line"),
                        "type": v.get("type"),
                        "owasp": v.get("owasp"),
                        "severity": norm_sev(str(v.get("severity", "Medium"))),
                        "explain": str(v.get("explain", ""))[:220],
                        "has_fixed_code": bool(str(v.get("fixed_code", "")).strip()),
                    }
                    for v in vulns
                ],
            })
        else:
            print(f"[{sc['id']}] {fname:<33} ERR ({dt:.0f} ms): {res['error']}")
            out["vulnerable_eval"].append({
                "id": sc["id"], "file": fname, "language": lang, "ok": False, "time_ms": dt, "error": res["error"]
            })
        time.sleep(0.4)

    # Phase 2: Verify residual L1 static alerts on fixed/ files using AI Layer 2
    residual_after_ai = 0
    for sc in eval_data["scenarios"]:
        fe = sc.get("fixed_eval")
        if not fe or fe.get("l1_residual_count", 0) == 0:
            continue
        fname = sc["file"]
        fixed_code = (BASE / "fixed" / fname).read_text(encoding="utf-8")
        alerts = fe["l1_residual_findings"]
        alert_str = "; ".join(f"Dòng {a['line']}: {a['type']} ({a['severity']})" for a in alerts)
        vprompt = (
            f"Bạn là chuyên gia AppSec. Bộ lọc tĩnh Lớp 1 (regex theo dòng) còn báo cảnh báo sau trên file đã vá:\n"
            f"- File: {fname}\n- Cảnh báo Lớp 1: {alert_str}\n\n"
            f"Mã nguồn đầy đủ sau khi vá:\n```\n{fixed_code}\n```\n\n"
            f"Hãy đọc kỹ ngữ cảnh toàn hàm/file (ví dụ setFeature chống XXE, whitelist host chống SSRF...) và kết luận cảnh báo Lớp 1 này là lỗ hổng thật hay báo động giả (đã được vá an toàn).\n"
            f"Trả về duy nhất JSON: {{\"is_still_vulnerable\": true|false, \"verdict\": \"false_positive_mitigated|true_positive\", \"reason_vi\": \"(giải thích ngắn gọn bằng tiếng Việt)\"}}"
        )
        t0 = time.perf_counter()
        vres = groq_chat_json(api_url, api_key, vprompt, max_tokens=600)
        dt = round((time.perf_counter() - t0) * 1000, 1)
        if vres["ok"]:
            still = bool(vres["data"].get("is_still_vulnerable", True))
            if still:
                residual_after_ai += len(alerts)
            print(f"[FIX-AI] {fname:<33} still_vuln={still} ({vres['model']}, {dt:.0f} ms) -> {vres['data'].get('reason_vi','')[:110]}")
            out["fixed_residual_verification"].append({
                "id": sc["id"],
                "file": fname,
                "l1_residual_count": len(alerts),
                "ok": True,
                "model": vres["model"],
                "time_ms": dt,
                "is_still_vulnerable": still,
                "verdict": vres["data"].get("verdict", ""),
                "reason_vi": vres["data"].get("reason_vi", ""),
            })
        else:
            residual_after_ai += len(alerts)
            print(f"[FIX-AI] {fname:<33} ERR: {vres['error']}")
            out["fixed_residual_verification"].append({
                "id": sc["id"], "file": fname, "l1_residual_count": len(alerts), "ok": False, "error": vres["error"]
            })
        time.sleep(0.4)

    vulns_before_l1 = eval_data["summary"]["vuln_level_l1"]["detected_total"]
    ai_verified_fix_rate = round((vulns_before_l1 - residual_after_ai) / vulns_before_l1 * 100, 2) if vulns_before_l1 > 0 else 0

    out["summary"] = {
        "ai_calls": total_calls,
        "ai_success": ok_calls,
        "ai_total_vulns": total_vulns,
        "ai_severity": sev_counts,
        "explain_rate_pct": round(with_vi / total_vulns * 100, 2) if total_vulns else 0,
        "fixed_code_rate_pct": round(with_fix / total_vulns * 100, 2) if total_vulns else 0,
        "total_time_ms": round(total_ms, 1),
        "avg_time_per_file_ms": round(total_ms / ok_calls, 1) if ok_calls else 0,
        "vulns_before_l1": vulns_before_l1,
        "residual_after_l1": eval_data["summary"]["fix_verification"]["residual_vulns_l1"],
        "residual_after_l2_ai_verify": residual_after_ai,
        "fix_success_rate_l1_pct": eval_data["summary"]["fix_verification"]["fix_success_rate_l1_pct"],
        "fix_success_rate_l1_plus_l2_pct": ai_verified_fix_rate,
    }

    out_path = BASE / "ai_l2_results.json"
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print("\n=== AI LAYER 2 SUMMARY ===")
    print(json.dumps(out["summary"], indent=2, ensure_ascii=False))
    print(f"Saved: {out_path}")


if __name__ == "__main__":
    main()
