"""
Scope Contract - Formal scope definitions for authorized scanning.
Defines what targets can be scanned, by whom, and under what conditions.
"""

import re
import uuid
import time
from dataclasses import dataclass, field
from typing import Optional, Set
from urllib.parse import urlparse
from datetime import datetime


@dataclass
class ScopeContract:
    """
    A formal contract defining the authorized scope of scanning.
    This is the legal and technical boundary for all DAST operations.
    """
    contract_id: str = field(default_factory=lambda: str(uuid.uuid4()))

    # Target specification
    allowed_domains: list[str] = field(default_factory=list)
    allowed_domain_patterns: list[str] = field(default_factory=list)
    excluded_paths: list[str] = field(default_factory=list)
    excluded_path_patterns: list[str] = field(default_factory=list)
    include_subdomains: bool = False

    # Scan type restrictions
    allowed_scan_types: Set[str] = field(default_factory=lambda: {"standard"})
    allow_exploitation: bool = False
    allow_destructive: bool = False

    # Time restrictions
    valid_from: Optional[float] = None
    valid_until: Optional[float] = None
    allowed_hours: Optional[tuple[int, int]] = None  # (start_hour, end_hour) UTC

    # Rate restrictions
    max_requests_per_second: int = 10
    max_total_requests: int = 10000
    max_concurrent_scans: int = 1

    # Authorization metadata
    authorized_by: str = ""
    authorization_date: float = field(default_factory=time.time)
    authorization_reference: str = ""  # e.g., ticket number, contract ID
    notes: str = ""

    # State
    is_active: bool = True
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)

    def __post_init__(self):
        # Compile domain patterns
        self._domain_regexes = [
            re.compile(pattern) for pattern in self.allowed_domain_patterns
        ]
        # Compile path patterns
        self._path_regexes = [
            re.compile(pattern) for pattern in self.excluded_path_patterns
        ]

    def is_valid(self) -> tuple[bool, Optional[str]]:
        """
        Check if the contract is currently valid.

        Returns:
            Tuple of (is_valid, reason_if_invalid)
        """
        if not self.is_active:
            return False, "Contract is not active"

        now = time.time()

        if self.valid_from and now < self.valid_from:
            return False, f"Contract not yet valid (starts {datetime.fromtimestamp(self.valid_from)})"

        if self.valid_until and now > self.valid_until:
            return False, f"Contract expired ({datetime.fromtimestamp(self.valid_until)})"

        if self.allowed_hours:
            current_hour = datetime.utcnow().hour
            start, end = self.allowed_hours
            if start <= end:
                if not (start <= current_hour < end):
                    return False, f"Outside allowed hours ({start}:00-{end}:00 UTC)"
            else:
                # Handles overnight ranges like 22:00-06:00
                if not (current_hour >= start or current_hour < end):
                    return False, f"Outside allowed hours ({start}:00-{end}:00 UTC)"

        return True, None

    def allows_domain(self, domain: str) -> bool:
        """Check if a domain is allowed by this contract."""
        # Direct match
        if domain in self.allowed_domains:
            return True

        # Subdomain check
        if self.include_subdomains:
            for allowed in self.allowed_domains:
                if domain.endswith(f".{allowed}"):
                    return True

        # Pattern match
        for regex in self._domain_regexes:
            if regex.match(domain):
                return True

        return False

    def allows_path(self, path: str) -> bool:
        """Check if a path is allowed (not excluded) by this contract."""
        # Normalize path
        path = path.rstrip("/") or "/"

        # Check excluded paths
        for excluded in self.excluded_paths:
            if path.startswith(excluded):
                return False

        # Check excluded patterns
        for regex in self._path_regexes:
            if regex.match(path):
                return False

        return True

    def allows_url(self, url: str) -> bool:
        """Check if a full URL is allowed by this contract."""
        parsed = urlparse(url)
        domain = parsed.netloc
        path = parsed.path or "/"

        return self.allows_domain(domain) and self.allows_path(path)

    def allows_scan_type(self, scan_type: str) -> bool:
        """Check if a scan type is allowed."""
        return scan_type in self.allowed_scan_types

    def validate_target(self, url: str, scan_type: str = "standard") -> tuple[bool, Optional[str]]:
        """
        Validate a target URL against this contract.

        Returns:
            Tuple of (is_valid, reason_if_invalid)
        """
        # Check contract validity
        valid, reason = self.is_valid()
        if not valid:
            return False, reason

        # Check domain
        parsed = urlparse(url)
        domain = parsed.netloc

        if not self.allows_domain(domain):
            return False, f"Domain '{domain}' is not authorized by this contract"

        # Check path
        path = parsed.path or "/"
        if not self.allows_path(path):
            return False, f"Path '{path}' is excluded by this contract"

        # Check scan type
        if not self.allows_scan_type(scan_type):
            return False, f"Scan type '{scan_type}' is not authorized (allowed: {self.allowed_scan_types})"

        return True, None

    def to_dict(self) -> dict:
        return {
            "contract_id": self.contract_id,
            "allowed_domains": self.allowed_domains,
            "allowed_domain_patterns": self.allowed_domain_patterns,
            "excluded_paths": self.excluded_paths,
            "excluded_path_patterns": self.excluded_path_patterns,
            "include_subdomains": self.include_subdomains,
            "allowed_scan_types": list(self.allowed_scan_types),
            "allow_exploitation": self.allow_exploitation,
            "allow_destructive": self.allow_destructive,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "allowed_hours": self.allowed_hours,
            "max_requests_per_second": self.max_requests_per_second,
            "max_total_requests": self.max_total_requests,
            "max_concurrent_scans": self.max_concurrent_scans,
            "authorized_by": self.authorized_by,
            "authorization_date": self.authorization_date,
            "authorization_reference": self.authorization_reference,
            "notes": self.notes,
            "is_active": self.is_active,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ScopeContract":
        data = data.copy()
        if "allowed_scan_types" in data:
            data["allowed_scan_types"] = set(data["allowed_scan_types"])
        if "allowed_hours" in data and data["allowed_hours"]:
            data["allowed_hours"] = tuple(data["allowed_hours"])
        return cls(**data)

    @classmethod
    def for_domain(
        cls,
        domain: str,
        authorized_by: str = "",
        include_subdomains: bool = True,
        allowed_scan_types: Optional[Set[str]] = None,
    ) -> "ScopeContract":
        """Create a simple contract for a single domain."""
        return cls(
            allowed_domains=[domain],
            include_subdomains=include_subdomains,
            allowed_scan_types=allowed_scan_types or {"light", "standard", "full"},
            authorized_by=authorized_by,
        )


class ScopeContractManager:
    """
    Manages scope contracts for the DAST system.
    Handles contract CRUD, validation, and enforcement.
    """

    def __init__(self):
        self._contracts: dict[str, ScopeContract] = {}

    def create(
        self,
        domains: list[str],
        authorized_by: str,
        include_subdomains: bool = True,
        allowed_scan_types: Optional[Set[str]] = None,
        excluded_paths: Optional[list[str]] = None,
        valid_until: Optional[float] = None,
        allow_exploitation: bool = False,
        max_rps: int = 10,
        notes: str = "",
    ) -> ScopeContract:
        """
        Create a new scope contract.

        Args:
            domains: List of authorized domains
            authorized_by: ID of the authorizing user
            include_subdomains: Allow subdomains
            allowed_scan_types: Set of allowed scan types
            excluded_paths: Paths to exclude
            valid_until: Expiration timestamp
            allow_exploitation: Allow exploitation phase
            max_rps: Maximum requests per second
            notes: Additional notes

        Returns:
            The created ScopeContract
        """
        contract = ScopeContract(
            allowed_domains=domains,
            include_subdomains=include_subdomains,
            allowed_scan_types=allowed_scan_types or {"standard"},
            excluded_paths=excluded_paths or [],
            valid_until=valid_until,
            allow_exploitation=allow_exploitation,
            max_requests_per_second=max_rps,
            authorized_by=authorized_by,
            notes=notes,
        )

        self._contracts[contract.contract_id] = contract
        return contract

    def get(self, contract_id: str) -> Optional[ScopeContract]:
        """Get a contract by ID."""
        return self._contracts.get(contract_id)

    def get_all(self, active_only: bool = True) -> list[ScopeContract]:
        """Get all contracts."""
        contracts = list(self._contracts.values())
        if active_only:
            contracts = [c for c in contracts if c.is_active]
        return contracts

    def find_for_domain(self, domain: str) -> list[ScopeContract]:
        """Find all contracts that authorize a domain."""
        return [
            c for c in self._contracts.values()
            if c.is_active and c.allows_domain(domain)
        ]

    def validate_url(
        self,
        url: str,
        scan_type: str = "standard",
        contract_id: Optional[str] = None,
    ) -> tuple[bool, Optional[str], Optional[ScopeContract]]:
        """
        Validate a URL against available contracts.

        Args:
            url: The URL to validate
            scan_type: The scan type
            contract_id: Optional specific contract to check

        Returns:
            Tuple of (is_valid, reason, matching_contract)
        """
        parsed = urlparse(url)
        domain = parsed.netloc

        if contract_id:
            # Check specific contract
            contract = self._contracts.get(contract_id)
            if not contract:
                return False, "Contract not found", None
            valid, reason = contract.validate_target(url, scan_type)
            return valid, reason, contract if valid else None

        # Find matching contracts
        matching = self.find_for_domain(domain)

        if not matching:
            return False, f"No contract authorizes domain: {domain}", None

        # Check each matching contract
        for contract in matching:
            valid, reason = contract.validate_target(url, scan_type)
            if valid:
                return True, None, contract

        # No valid contract found
        return False, "No valid contract for this URL and scan type", None

    def update(
        self,
        contract_id: str,
        **updates,
    ) -> Optional[ScopeContract]:
        """Update a contract."""
        contract = self._contracts.get(contract_id)
        if not contract:
            return None

        for key, value in updates.items():
            if hasattr(contract, key):
                setattr(contract, key, value)

        contract.updated_at = time.time()
        return contract

    def deactivate(self, contract_id: str) -> bool:
        """Deactivate a contract."""
        contract = self._contracts.get(contract_id)
        if contract:
            contract.is_active = False
            contract.updated_at = time.time()
            return True
        return False

    def delete(self, contract_id: str) -> bool:
        """Delete a contract."""
        if contract_id in self._contracts:
            del self._contracts[contract_id]
            return True
        return False

    def get_stats(self) -> dict:
        """Get statistics about contracts."""
        all_contracts = list(self._contracts.values())
        active = [c for c in all_contracts if c.is_active]
        expired = [c for c in all_contracts if c.valid_until and time.time() > c.valid_until]

        return {
            "total": len(all_contracts),
            "active": len(active),
            "inactive": len(all_contracts) - len(active),
            "expired": len(expired),
            "domains_covered": len(set(
                d for c in active for d in c.allowed_domains
            )),
        }


# Global scope contract manager
_scope_manager: Optional[ScopeContractManager] = None


def get_scope_manager() -> ScopeContractManager:
    """Get the global scope contract manager."""
    global _scope_manager
    if _scope_manager is None:
        _scope_manager = ScopeContractManager()
    return _scope_manager


def set_scope_manager(manager: ScopeContractManager):
    """Set the global scope contract manager."""
    global _scope_manager
    _scope_manager = manager
