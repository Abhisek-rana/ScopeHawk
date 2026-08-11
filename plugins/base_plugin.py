
from abc import ABC, abstractmethod
from utils.safe_mode import is_intrusive_allowed


class PluginFinding:
    

    def __init__(self, title: str, severity: str, description: str,
                 evidence: str = "", is_intrusive: bool = False):
        self.title = title
        self.severity = severity  # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"
        self.description = description
        self.evidence = evidence
        self.is_intrusive = is_intrusive

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "severity": self.severity,
            "description": self.description,
            "evidence": self.evidence,
            "is_intrusive": self.is_intrusive,
        }


class BasePlugin(ABC):
    

    plugin_name: str = "base"          
    applicable_service_names: list = []  
    applicable_ports: list = []          

    def is_applicable(self, port_info: dict) -> bool:
        
        service_name = port_info.get("service_name", "").lower()
        port_number = port_info.get("port")

        if service_name in self.applicable_service_names:
            return True
        if port_number in self.applicable_ports:
            return True
        return False

    @abstractmethod
    def run_passive(self, target: str, port_info: dict) -> list[PluginFinding]:
        
        raise NotImplementedError

    @abstractmethod
    def run_active(self, target: str, port_info: dict) -> list[PluginFinding]:
        
        raise NotImplementedError

    def run(self, target: str, port_info: dict) -> dict:
        
        passive_findings = self.run_passive(target, port_info)

        active_findings = []
        active_skipped = False

        if is_intrusive_allowed():
            active_findings = self.run_active(target, port_info)
        else:
            active_skipped = True

        return {
            "plugin": self.plugin_name,
            "port": port_info.get("port"),
            "passive_findings": [f.to_dict() for f in passive_findings],
            "active_findings": [f.to_dict() for f in active_findings],
            "active_checks_skipped": active_skipped,
        }