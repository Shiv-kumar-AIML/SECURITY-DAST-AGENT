"""
Database Repositories for the enterprise DAST system.
"""

from .scan_repository import ScanRepository
from .finding_repository import FindingRepository

__all__ = [
    "ScanRepository",
    "FindingRepository",
]
