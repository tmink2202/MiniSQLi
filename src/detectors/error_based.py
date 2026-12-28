import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from src.core.baseline import BaselineProfile
from src.core.client import AuditHttpClient
from src.core.parser import InjectionPoint, ParameterParser, ParsedRequest
from src.detectors.base import BaseDetector, DetectionFinding


class ErrorBasedDetector(BaseDetector):
    """
    Phát hiện SQL Injection dựa trên phản hồi lỗi DBMS (Error-based).
    Gửi các payload phá vỡ cú pháp chuỗi/truy vấn và đối chiếu với chữ ký lỗi trong dbms_errors.json.
    """

    name = "error_based"

    # Các payload cơ bản kích hoạt lỗi cú pháp trên nhiều ngữ cảnh
    DEFAULT_PAYLOADS: Tuple[str, ...] = (
        "'",
        '"',
        "');",
        "'--",
    )

    def __init__(
        self,
        signatures_path: Optional[Path] = None,
        payloads: Optional[Tuple[str, ...]] = None,
    ):
        if signatures_path is None:
            # src/detectors/error_based.py -> parents[2] là thư mục gốc dự án (MiniSQLi)
            signatures_path = Path(__file__).resolve().parents[2] / "signatures" / "dbms_errors.json"
        self.signatures_path = signatures_path
        self.payloads = payloads or self.DEFAULT_PAYLOADS
        self._compiled_signatures: List[Tuple[str, str, re.Pattern]] = self._load_signatures()

    def _load_signatures(self) -> List[Tuple[str, str, re.Pattern]]:
        if not self.signatures_path.exists():
            raise FileNotFoundError(f"Không tìm thấy file chữ ký lỗi DBMS: {self.signatures_path}")

        with self.signatures_path.open("r", encoding="utf-8") as f:
            raw_data = json.load(f)

        compiled: List[Tuple[str, str, re.Pattern]] = []
        for dbms_key, cfg in raw_data.items():
            display_name = cfg.get("display_name", dbms_key)
            for pattern in cfg.get("patterns", []):
                compiled.append(
                    (
                        dbms_key,
                        display_name,
                        re.compile(pattern, re.IGNORECASE),
                    )
                )
        return compiled

    def _match_dbms_error(self, response_text: str) -> Optional[Tuple[str, str, str, str]]:
        """
        Đối chiếu nội dung phản hồi với các mẫu lỗi DBMS.
        Trả về tuple (dbms_key, display_name, pattern_str, evidence) nếu khớp.
        """
        if not response_text:
            return None

        for dbms_key, display_name, regex in self._compiled_signatures:
            match = regex.search(response_text)
            if match:
                # Lấy đoạn ngữ cảnh quanh vị trí khớp để làm bằng chứng
                start = max(0, match.start() - 40)
                end = min(len(response_text), match.end() + 80)
                snippet = response_text[start:end].replace("\n", " ").strip()
                return dbms_key, display_name, regex.pattern, snippet
        return None

    def scan(
        self,
        client: AuditHttpClient,
        parsed: ParsedRequest,
        baseline: Optional[BaselineProfile] = None,
    ) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []

        for point in parsed.injection_points:
            # Gửi mẫu đối chứng vô hại (Benign Control) để tránh báo nhầm khi phản hồi có sẵn chữ lỗi
            ctrl_kwargs = ParameterParser.build_request_kwargs(
                parsed, point=point, test_value="ctrl9", append=True
            )
            ctrl_res = client.send_request(**ctrl_kwargs)
            ctrl_match = self._match_dbms_error(ctrl_res.text)

            # Nếu bản thân mẫu vô hại đã khớp chữ ký lỗi -> trang có sẵn thông báo lỗi tĩnh, bỏ qua
            if ctrl_match is not None:
                findings.append(
                    DetectionFinding(
                        point=point,
                        detector_name=self.name,
                        is_vulnerable=False,
                        confidence="LOW",
                        payload="ctrl9",
                        baseline_status=baseline.status_code if baseline else 0,
                        probe_status=ctrl_res.status_code,
                        reason="Bỏ qua do phản hồi đối chứng vô hại đã chứa chuỗi giống lỗi DBMS (tránh dương tính giả).",
                    )
                )
                continue

            found_for_point = False
            for payload in self.payloads:
                probe_kwargs = ParameterParser.build_request_kwargs(
                    parsed, point=point, test_value=payload, append=True
                )
                probe_res = client.send_request(**probe_kwargs)

                if probe_res.error:
                    continue

                match_info = self._match_dbms_error(probe_res.text)
                if match_info is not None:
                    dbms_key, display_name, pattern_str, evidence = match_info
                    findings.append(
                        DetectionFinding(
                            point=point,
                            detector_name=self.name,
                            is_vulnerable=True,
                            confidence="HIGH",
                            payload=payload,
                            baseline_status=baseline.status_code if baseline else 0,
                            probe_status=probe_res.status_code,
                            dbms=display_name,
                            matched_pattern=pattern_str,
                            evidence=evidence,
                            reason=(
                                f"Phản hồi chứa thông báo lỗi {display_name} khi chèn payload '{payload}' "
                                f"vào tham số '{point.name}' ({point.location})."
                            ),
                        )
                    )
                    found_for_point = True
                    break  # Đã xác nhận lỗi cho tham số này, không cần thử thêm payload khác

            if not found_for_point:
                findings.append(
                    DetectionFinding(
                        point=point,
                        detector_name=self.name,
                        is_vulnerable=False,
                        confidence="MEDIUM",
                        payload=", ".join(self.payloads),
                        baseline_status=baseline.status_code if baseline else 0,
                        probe_status=ctrl_res.status_code,
                        reason="Không phát hiện chữ ký lỗi DBMS trên các payload thử nghiệm.",
                    )
                )

        return findings