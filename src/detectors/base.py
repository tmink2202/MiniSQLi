from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import List, Optional

from src.core.baseline import BaselineProfile
from src.core.client import AuditHttpClient
from src.core.parser import InjectionPoint, ParsedRequest


@dataclass
class DetectionFinding:
    """Kết quả phát hiện của một detector trên một điểm đầu vào."""
    point: InjectionPoint
    detector_name: str
    is_vulnerable: bool
    confidence: str  # "HIGH" | "MEDIUM" | "LOW"
    payload: str
    baseline_status: int
    probe_status: int
    dbms: Optional[str] = None
    matched_pattern: Optional[str] = None
    evidence: str = ""
    reason: str = ""


class BaseDetector(ABC):
    """Giao diện chuẩn cho các module phát hiện lỗ hổng SQL Injection."""

    name: str = "base_detector"

    @abstractmethod
    def scan(
        self,
        client: AuditHttpClient,
        parsed: ParsedRequest,
        baseline: Optional[BaselineProfile] = None,
    ) -> List[DetectionFinding]:
        """
        Thực hiện quét trên toàn bộ parsed.injection_points và trả về danh sách DetectionFinding.
        """
        raise NotImplementedError