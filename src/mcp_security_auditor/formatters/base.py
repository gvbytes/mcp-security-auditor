from abc import ABC, abstractmethod
from mcp_security_auditor.core.models import AuditReport


class BaseFormatter(ABC):
    @abstractmethod
    def format(self, report: AuditReport) -> str:
        pass
