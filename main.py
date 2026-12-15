from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
from typing import Any

from core.engine import BaseScannerModule, ScannerEngine
from modules import create_vampi_modules


def run_scan(
    spec_source: Any,
    *,
    base_url: str | None = None,
    auth_headers: dict[str, str] | None = None,
    secondary_auth_headers: dict[str, str] | None = None,
    modules: list[BaseScannerModule] | None = None,
    selected_endpoints: list[str] | None = None,
    context: dict[str, Any] | None = None,
    run_baseline: bool = True,
    include_recon: bool = False,
    timeout: int = 10,
    verify_ssl: bool = False,
) -> dict[str, Any]:
    """
    نقطة الدخول الموحدة لتشغيل الفحص (للـ CLI، وواجهة Streamlit للعضو 5، واختبارات العضو 6).

    Args:
        spec_source (Any): مسار ملف OpenAPI/Swagger (JSON/YAML)، رابط URL، أو dict جاهز.
        base_url (str | None): رابط السيرفر المستهدف لتجاوز الرابط الموجود داخل ملف الـ Swagger.
        auth_headers (dict[str, str] | None): ترويسات المصادقة الأساسية (مثل {"Authorization": "Bearer ..."}).
        secondary_auth_headers (dict[str, str] | None): ترويسات لمستخدم ثانٍ لاختبار ثغرات BOLA/Authorization.
        modules (list[BaseScannerModule] | None): قائمة بوحدات فحص الثغرات المراد تشغيلها (من العضو 2 و 3).
        selected_endpoints (list[str] | None): قائمة بمسارات محددة لفحصها فقط بدلاً من فحص الملف بالكامل.
        context (dict[str, Any] | None): بيانات إضافية تُمرر لوحدات الفحص (مثل معرفات مستخدمين للاختبار).
        run_baseline (bool): إرسال طلبات أساسية طبيعية أولاً لجمع الاستجابات المرجعية قبل الفحص.
        timeout (int): المهلة القصوى بالثواني لانتظار رد السيرفر لكل طلب.
        verify_ssl (bool): التحقق من شهادات الأمان SSL/TLS عند الاتصال بالـ API.

    Returns:
        dict[str, Any]: قاموس النتائج الموحد ويحتوي على المفاتيح التالية:
            - scan_id (str): المعرف الفريد لعملية الفحص.
            - target_url (str): الرابط الأساسي الذي تم فحصه.
            - endpoints_scanned (int): عدد المسارات التي تم فحصها.
            - summary (dict): ملخص إحصائي (total_findings, vulnerable_count).
            - findings (list[dict]): قائمة تفصيلية بالثغرات والأدلة (Evidence) لتمريرها للـ AI وقاعدة البيانات.
            - errors (list[str]): أي أخطاء تقنية حدثت أثناء الفحص.
    """
    engine = ScannerEngine(
        spec_source,
        base_url=base_url,
        auth_headers=auth_headers,
        modules=modules,
        timeout=timeout,
        verify_ssl=verify_ssl,
    )
    return engine.run(
        context=context,
        run_baseline=run_baseline,
        include_recon=include_recon,
        selected_endpoints=selected_endpoints,
        secondary_auth_headers=secondary_auth_headers,
    )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="API Security Scanner Core Engine")
    parser.add_argument(
        "--spec",
        default="swagger_sample.json",
        help="Path or URL to OpenAPI/Swagger specification (JSON or YAML).",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Optional base URL override for the target API.",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="Optional primary Bearer token to send in Authorization header.",
    )
    parser.add_argument(
        "--secondary-token",
        default=None,
        help="Optional secondary Bearer token for BOLA/Authorization testing.",
    )
    parser.add_argument(
        "--vampi-checks",
        action="store_true",
        help="Enable five VAmPI checks (loopback only; API4 may leave test books behind).",
    )
    parser.add_argument(
        "--recon",
        action="store_true",
        help="Run safe local-only reconnaissance and include its API map in the report.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional output JSON file path to save the full scan result.",
    )
    return parser.parse_args()


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    args = _parse_args()
    auth_headers = {"Authorization": f"Bearer {args.token}"} if args.token else None
    secondary_auth_headers = (
        {"Authorization": f"Bearer {args.secondary_token}"} if args.secondary_token else None
    )

    result = run_scan(
        args.spec,
        base_url=args.base_url,
        auth_headers=auth_headers,
        secondary_auth_headers=secondary_auth_headers,
        modules=create_vampi_modules() if args.vampi_checks else None,
        include_recon=args.recon,
    )

    summary = result["summary"]
    print(f"[+] Scan ID: {result['scan_id']}")
    print(f"[+] Target URL: {result['target_url']}")
    print(f"[+] Endpoints Scanned: {result['endpoints_scanned']}")
    print(f"[+] Total Findings: {summary['total_findings']} (Vulnerable: {summary['vulnerable_count']})")

    if result["errors"]:
        print(f"[!] Errors ({len(result['errors'])}):")
        for err in result["errors"]:
            print(f"    - {err}")

    if result["warnings"]:
        print(f"[!] Warnings ({len(result['warnings'])}):")
        for warning in result["warnings"]:
            print(f"    - {warning}")

    if args.output:
        Path(args.output).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[+] Report saved to {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())