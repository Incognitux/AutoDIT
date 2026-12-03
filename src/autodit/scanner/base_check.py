"""Base check definition and check registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, ClassVar

from autodit.models import Endpoint, Finding, ScanConfig

if TYPE_CHECKING:
    from autodit.scanner.http_client import SafeHttpClient


class BaseCheck(ABC):
    """Abstract base class for all scanner checks."""

    check_id: ClassVar[str]
    name: ClassVar[str]
    description: ClassVar[str]
    remediation: ClassVar[str]

    @abstractmethod
    def run(
        self,
        endpoint: Endpoint,
        config: ScanConfig,
        client: SafeHttpClient | None = None,
    ) -> list[Finding]:
        """Execute check against endpoint and return any findings with evidence."""

    def is_applicable(self, endpoint: Endpoint, config: ScanConfig) -> bool:
        """Return whether this check should execute against the given endpoint/config."""
        return True


class CheckRegistry:
    """Registry maintaining available check classes."""

    _registry: ClassVar[dict[str, type[BaseCheck]]] = {}

    @classmethod
    def register(cls, check_cls: type[BaseCheck]) -> type[BaseCheck]:
        """Register a check class by check_id."""
        cls._registry[check_cls.check_id] = check_cls
        return check_cls

    @classmethod
    def get_all(cls) -> list[type[BaseCheck]]:
        """Return all registered checks sorted deterministically by check_id."""
        return [cls._registry[key] for key in sorted(cls._registry.keys())]

    @classmethod
    def get(cls, check_id: str) -> type[BaseCheck] | None:
        """Retrieve a registered check by its ID."""
        return cls._registry.get(check_id)
