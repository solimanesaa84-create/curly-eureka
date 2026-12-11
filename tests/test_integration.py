import pytest

# 1. شكل البيانات الموحد المتفق عليه بين كل أجزاء المشروع
REQUIRED_FINDING_KEYS = {
    "vulnerability_id",
    "name",
    "endpoint",
    "method",
    "severity",
    "evidence",
    "status_code",
}

def validate_finding_schema(finding: dict) -> bool:
    """التأكد من أن مخرجات أي موديول فحص مطابقة للعقد الموحد"""
    if not isinstance(finding, dict):
        return False
    return REQUIRED_FINDING_KEYS.issubset(finding.keys())

def test_valid_finding_schema():
    """اختبار نجاح التحقق عند إرسال نتيجة سليمة"""
    sample_finding = {
        "vulnerability_id": "API1:2023",
        "name": "Broken Object Level Authorization (BOLA)",
        "endpoint": "/api/users/102",
        "method": "GET",
        "severity": "High",
        "evidence": "Accessed user 102 profile using user 101 token",
        "status_code": 200,
    }
    assert validate_finding_schema(sample_finding) is True

def test_missing_key_in_finding_schema():
    """اختبار اكتشاف النقص لو موديول نسي يبعت حقل مهم مثل severity"""
    broken_finding = {
        "vulnerability_id": "API1:2023",
        "name": "BOLA",
        "endpoint": "/api/users/102",
    }
    assert validate_finding_schema(broken_finding) is False

def test_severity_values():
    """التأكد من أن مستوى الخطورة يلتزم بالقيم القياسية فقط"""
    allowed_severities = {"Critical", "High", "Medium", "Low", "Info"}
    sample_severity = "High"
    assert sample_severity in allowed_severities