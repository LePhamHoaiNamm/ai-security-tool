#!/usr/bin/env python3
"""
test_scenarios/run_compare.py
Chạy đối chiếu trực tiếp 3 công cụ trên CÙNG bộ 15 kịch bản (vulnerable/, safe/, fixed/):
  1. AI Security Tool (đọc kết quả từ eval_results.json do run_eval.php xuất ra)
  2. Semgrep CLI (semgrep scan --config p/owasp-top-ten --config p/security-audit --json)
  3. Bandit CLI (bandit -r -f json — chuyên biệt cho Python)

Xuất báo cáo đối chiếu có cấu trúc ra: test_scenarios/comparison_results.json
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
VULN_DIR = BASE / "vulnerable"
SAFE_DIR = BASE / "safe"
FIXED_DIR = BASE / "fixed"


def run_semgrep(target_dir: Path) -> dict:
    t0 = time.perf_counter()
    # Sử dụng bộ luật chuẩn cộng đồng OWASP Top 10 + Security Audit + Secrets (không cần đăng nhập)
    cmd = [
        "semgrep", "scan",
        "--config", "p/owasp-top-ten",
        "--config", "p/security-audit",
        "--config", "p/secrets",
        "--json", "--quiet", "--metrics=off",
        str(target_dir),
    ]
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)

    data = {}
    try:
        data = json.loads(proc.stdout)
    except Exception as ex:
        return {
            "ok": False,
            "error": f"Semgrep JSON parse error: {ex}; stderr={proc.stderr[:400]}",
            "elapsed_ms": elapsed_ms,
            "by_file": {},
            "total": 0,
        }

    by_file = {}
    for r in data.get("results", []):
        fname = Path(r.get("path", "")).name
        by_file.setdefault(fname, []).append({
            "line": r.get("start", {}).get("line"),
            "check_id": r.get("check_id", ""),
            "severity": r.get("extra", {}).get("severity", ""),
            "message": (r.get("extra", {}).get("message", "") or "")[:180],
        })

    return {
        "ok": True,
        "version": data.get("version", ""),
        "elapsed_ms": elapsed_ms,
        "total": len(data.get("results", [])),
        "by_file": by_file,
        "errors_count": len(data.get("errors", [])),
    }


def run_bandit(target_dir: Path) -> dict:
    t0 = time.perf_counter()
    cmd = ["bandit", "-r", "-f", "json", "-q", str(target_dir)]
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)

    try:
        data = json.loads(proc.stdout)
    except Exception as ex:
        return {
            "ok": False,
            "error": f"Bandit JSON parse error: {ex}; stderr={proc.stderr[:400]}",
            "elapsed_ms": elapsed_ms,
            "by_file": {},
            "total": 0,
        }

    by_file = {}
    for r in data.get("results", []):
        fname = Path(r.get("filename", "")).name
        by_file.setdefault(fname, []).append({
            "line": r.get("line_number"),
            "test_id": r.get("test_id", ""),
            "test_name": r.get("test_name", ""),
            "severity": r.get("issue_severity", ""),
            "confidence": r.get("issue_confidence", ""),
            "text": (r.get("issue_text", "") or "")[:180],
        })

    return {
        "ok": True,
        "elapsed_ms": elapsed_ms,
        "total": len(data.get("results", [])),
        "by_file": by_file,
    }


def main():
    gt = json.loads((BASE / "ground_truth.json").read_text(encoding="utf-8"))
    eval_path = BASE / "eval_results.json"
    ai_eval = json.loads(eval_path.read_text(encoding="utf-8")) if eval_path.exists() else {}

    print("[1/4] Running Semgrep on vulnerable/ ...")
    sg_vuln = run_semgrep(VULN_DIR)
    print(f"      Semgrep vulnerable/: ok={sg_vuln['ok']} total={sg_vuln['total']} ({sg_vuln['elapsed_ms']} ms)")

    print("[2/4] Running Semgrep on safe/ ...")
    sg_safe = run_semgrep(SAFE_DIR)
    print(f"      Semgrep safe/:       ok={sg_safe['ok']} total={sg_safe['total']} ({sg_safe['elapsed_ms']} ms)")

    print("[3/4] Running Semgrep on fixed/ ...")
    sg_fixed = run_semgrep(FIXED_DIR)
    print(f"      Semgrep fixed/:      ok={sg_fixed['ok']} total={sg_fixed['total']} ({sg_fixed['elapsed_ms']} ms)")

    print("[4/4] Running Bandit on vulnerable/, safe/, fixed/ (Python files) ...")
    bd_vuln = run_bandit(VULN_DIR)
    bd_safe = run_bandit(SAFE_DIR)
    bd_fixed = run_bandit(FIXED_DIR)
    print(f"      Bandit: vuln={bd_vuln['total']}, safe={bd_safe['total']}, fixed={bd_fixed['total']}")

    # Aggregate side-by-side matrix per scenario
    ai_map = {s["file"]: s for s in ai_eval.get("scenarios", [])}
    rows = []
    sg_tp = sg_fp = sg_tn = sg_fn = 0
    bd_tp = bd_fp = bd_tn = bd_fn = 0

    for sc in gt["scenarios"]:
        f = sc["file"]
        is_vuln = sc["is_vulnerable"]
        is_py = f.endswith(".py")
        ai_s = ai_map.get(f, {})
        sg_list = (sg_vuln["by_file"] if is_vuln else sg_safe["by_file"]).get(f, [])
        sg_fix_list = sg_fixed["by_file"].get(f, []) if is_vuln else []
        bd_list = (bd_vuln["by_file"] if is_vuln else bd_safe["by_file"]).get(f, []) if is_py else None
        bd_fix_list = bd_fixed["by_file"].get(f, []) if (is_vuln and is_py) else None

        if is_vuln:
            if len(sg_list) > 0: sg_tp += 1
            else: sg_fn += 1
        else:
            if len(sg_list) > 0: sg_fp += 1
            else: sg_tn += 1

        if is_py:
            if is_vuln:
                if len(bd_list) > 0: bd_tp += 1
                else: bd_fn += 1
            else:
                if len(bd_list) > 0: bd_fp += 1
                else: bd_tn += 1

        rows.append({
            "id": sc["id"],
            "file": f,
            "language": sc["language"],
            "is_vulnerable": is_vuln,
            "expected": len(sc["expected_vulns"]),
            "ai_tool_l1": ai_s.get("l1_count"),
            "ai_tool_l2": ai_s.get("ai_l2", {}).get("count") if isinstance(ai_s.get("ai_l2"), dict) else None,
            "ai_tool_fixed_l1": ai_s.get("fixed_eval", {}).get("l1_residual_count") if is_vuln else None,
            "semgrep_before": len(sg_list),
            "semgrep_after_fix": len(sg_fix_list) if is_vuln else None,
            "semgrep_findings": sg_list,
            "semgrep_fixed_findings": sg_fix_list,
            "bandit_before": len(bd_list) if bd_list is not None else None,
            "bandit_after_fix": len(bd_fix_list) if bd_fix_list is not None else None,
            "bandit_findings": bd_list,
            "bandit_fixed_findings": bd_fix_list,
        })

    sg_fix_rate = round((sg_vuln["total"] - sg_fixed["total"]) / sg_vuln["total"] * 100, 2) if sg_vuln["total"] > 0 else 0
    bd_fix_rate = round((bd_vuln["total"] - bd_fixed["total"]) / bd_vuln["total"] * 100, 2) if bd_vuln["total"] > 0 else 0

    out = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "semgrep": {
            "version": sg_vuln.get("version", ""),
            "file_metrics": {"TP": sg_tp, "FP": sg_fp, "TN": sg_tn, "FN": sg_fn},
            "vuln_total": sg_vuln["total"],
            "safe_fp_total": sg_safe["total"],
            "fixed_residual_total": sg_fixed["total"],
            "fix_success_rate_pct": sg_fix_rate,
            "time_vuln_ms": sg_vuln["elapsed_ms"],
            "time_safe_ms": sg_safe["elapsed_ms"],
            "time_fixed_ms": sg_fixed["elapsed_ms"],
        },
        "bandit": {
            "python_file_metrics": {"TP": bd_tp, "FP": bd_fp, "TN": bd_tn, "FN": bd_fn},
            "vuln_total": bd_vuln["total"],
            "safe_fp_total": bd_safe["total"],
            "fixed_residual_total": bd_fixed["total"],
            "fix_success_rate_pct": bd_fix_rate,
            "time_vuln_ms": bd_vuln["elapsed_ms"],
        },
        "ai_security_tool": ai_eval.get("summary", {}),
        "per_scenario": rows,
    }

    out_path = BASE / "comparison_results.json"
    out_path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")

    print("\n=== SIDE-BY-SIDE SUMMARY ===")
    print(f"{'ID':<5} {'File':<33} {'Exp':>3} {'AST-L1':>6} {'AST-L2':>6} {'SG':>4} {'BD':>4} | {'FixL1':>5} {'FixSG':>5} {'FixBD':>5}")
    for r in rows:
        l2 = str(r["ai_tool_l2"]) if r["ai_tool_l2"] is not None else "-"
        bd = str(r["bandit_before"]) if r["bandit_before"] is not None else "-"
        fl1 = str(r["ai_tool_fixed_l1"]) if r["ai_tool_fixed_l1"] is not None else "-"
        fsg = str(r["semgrep_after_fix"]) if r["semgrep_after_fix"] is not None else "-"
        fbd = str(r["bandit_after_fix"]) if r["bandit_after_fix"] is not None else "-"
        print(f"{r['id']:<5} {r['file']:<33} {r['expected']:>3} {str(r['ai_tool_l1']):>6} {l2:>6} {r['semgrep_before']:>4} {bd:>4} | {fl1:>5} {fsg:>5} {fbd:>5}")

    print(f"\nSemgrep Fix Success Rate : {sg_vuln['total']} -> {sg_fixed['total']} ({sg_fix_rate}%)")
    print(f"Bandit  Fix Success Rate : {bd_vuln['total']} -> {bd_fixed['total']} ({bd_fix_rate}%)")
    print(f"Saved: {out_path}")


if __name__ == "__main__":
    main()
