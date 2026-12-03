"""Scanner check plugins."""

from autodit.scanner.checks.auth import AuthCheck
from autodit.scanner.checks.cors import CorsCheck
from autodit.scanner.checks.data import DataExposureCheck
from autodit.scanner.checks.headers import SecurityHeadersCheck
from autodit.scanner.checks.input import InputValidationCheck
from autodit.scanner.checks.rate import RateLimitCheck

__all__ = [
    "AuthCheck",
    "CorsCheck",
    "DataExposureCheck",
    "InputValidationCheck",
    "RateLimitCheck",
    "SecurityHeadersCheck",
]
