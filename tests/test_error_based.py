from unittest.mock import MagicMock

from src.core.client import HttpResponseData
from src.core.parser import ParameterParser
from src.detectors.error_based import ErrorBasedDetector


def _make_response(text: str, status_code: int = 200, url: str = "http://127.0.0.1:5000") -> HttpResponseData:
    return HttpResponseData(
        url=url,
        status_code=status_code,
        text=text,
        headers={"Content-Type": "application/json"},
        elapsed_ms=12.5,
        content_length=len(text),
    )


def test_detector_detects_postgresql_error():
    detector = ErrorBasedDetector()
    parsed = ParameterParser.parse(url="http://127.0.0.1:5000/vuln/error/products?category=books", method="GET")

    mock_client = MagicMock()

    def fake_send_request(**kwargs):
        url = kwargs.get("url", "")
        # Control payload "ctrl9" trả về bình thường
        if "booksctrl9" in url:
            return _make_response('{"status": "ok", "count": 0, "data": []}', status_code=200)
        # Payload "'" gây lỗi cú pháp PostgreSQL
        if "books%27" in url or "books'" in url:
            return _make_response(
                '{"status": "error", "db_error": "syntax error at or near \\"\'\\""}',
                status_code=500,
            )
        return _make_response('{"status": "ok", "count": 1, "data": []}', status_code=200)

    mock_client.send_request.side_effect = fake_send_request

    findings = detector.scan(mock_client, parsed)
    vulnerable = [f for f in findings if f.is_vulnerable]

    assert len(vulnerable) == 1
    assert vulnerable[0].dbms == "PostgreSQL"
    assert vulnerable[0].point.name == "category"
    assert vulnerable[0].point.location == "query"
    assert "syntax error" in vulnerable[0].evidence.lower()


def test_detector_ignores_safe_parameterized_endpoint():
    detector = ErrorBasedDetector()
    parsed = ParameterParser.parse(url="http://127.0.0.1:5000/safe/products?category=books", method="GET")

    mock_client = MagicMock()
    mock_client.send_request.return_value = _make_response('{"status": "ok", "count": 0, "data": []}', status_code=200)

    findings = detector.scan(mock_client, parsed)
    assert all(not f.is_vulnerable for f in findings)


def test_detector_ignores_static_error_page_via_benign_control():
    detector = ErrorBasedDetector()
    parsed = ParameterParser.parse(url="http://127.0.0.1:5000/static?q=1", method="GET")

    mock_client = MagicMock()
    # Ngay cả mẫu đối chứng vô hại cũng trả về chuỗi lỗi tĩnh -> phải bỏ qua
    mock_client.send_request.return_value = _make_response(
        "You have an error in your SQL syntax; check the manual", status_code=200
    )

    findings = detector.scan(mock_client, parsed)
    assert all(not f.is_vulnerable for f in findings)