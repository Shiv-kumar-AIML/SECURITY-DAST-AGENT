"""
Auth Gate - Authorization gateway for the enterprise DAST system.
Validates JWT tokens, API keys, and enforces scope contracts.
"""

import time
import jwt
import hashlib
import hmac
from dataclasses import dataclass, field
from typing import Optional, Callable, Any
from urllib.parse import urlparse

from .rbac import Actor, Role, Permission, RBACManager, get_rbac_manager
from .audit_ledger import AuditLedger, AuditAction, AuditOutcome, get_audit_ledger


@dataclass
class AuthResult:
    """Result of an authorization check."""
    allowed: bool
    reason: str = ""
    actor: Optional[Actor] = None
    scope_contract_id: Optional[str] = None
    warnings: list[str] = field(default_factory=list)


@dataclass
class JWTConfig:
    """Configuration for JWT validation."""
    algorithm: str = "RS256"
    issuer: Optional[str] = None
    audience: Optional[str] = None
    public_key: Optional[str] = None
    secret_key: Optional[str] = None  # For HS256
    clock_skew_seconds: int = 60


class AuthGate:
    """
    Authorization gateway that wraps all security checks.
    Validates authentication, checks permissions, and enforces scope contracts.
    """

    def __init__(
        self,
        rbac_manager: Optional[RBACManager] = None,
        audit_ledger: Optional[AuditLedger] = None,
        jwt_config: Optional[JWTConfig] = None,
    ):
        self.rbac = rbac_manager or get_rbac_manager()
        self.audit = audit_ledger or get_audit_ledger()
        self.jwt_config = jwt_config or JWTConfig()

        # API key store: hash -> actor_id
        self._api_keys: dict[str, str] = {}

        # Scope contracts: contract_id -> ScopeContract
        self._scope_contracts: dict[str, Any] = {}

        # Actor-scope bindings: actor_id -> list[contract_id]
        self._actor_scopes: dict[str, list[str]] = {}

    def register_api_key(
        self,
        api_key: str,
        actor_id: str,
        roles: Optional[list[Role]] = None,
    ) -> Actor:
        """
        Register an API key and create/update the associated actor.

        Args:
            api_key: The API key to register
            actor_id: The actor ID to associate
            roles: Roles to assign to the actor

        Returns:
            The created/updated Actor
        """
        # Hash the API key for secure storage
        key_hash = self._hash_api_key(api_key)
        self._api_keys[key_hash] = actor_id

        # Create or update actor
        actor = self.rbac.get_actor(actor_id)
        if not actor:
            actor = Actor(
                actor_id=actor_id,
                actor_type="service",
                roles=roles or [Role.SERVICE],
            )
            self.rbac.register_actor(actor)
        elif roles:
            for role in roles:
                self.rbac.assign_role(actor_id, role)

        return actor

    def _hash_api_key(self, api_key: str) -> str:
        """Hash an API key for secure storage."""
        return hashlib.sha256(api_key.encode()).hexdigest()

    def authenticate_api_key(
        self,
        api_key: str,
        ip_address: str = "",
        user_agent: str = "",
    ) -> AuthResult:
        """
        Authenticate a request using an API key.

        Args:
            api_key: The API key from the request
            ip_address: Client IP address
            user_agent: Client user agent

        Returns:
            AuthResult with authentication status
        """
        if not api_key:
            self.audit.log(
                action=AuditAction.AUTH_FAILURE,
                actor_id="anonymous",
                outcome=AuditOutcome.FAILURE,
                details={"reason": "No API key provided"},
                ip_address=ip_address,
            )
            return AuthResult(
                allowed=False,
                reason="API key required",
            )

        key_hash = self._hash_api_key(api_key)
        actor_id = self._api_keys.get(key_hash)

        if not actor_id:
            self.audit.log(
                action=AuditAction.AUTH_FAILURE,
                actor_id="unknown",
                outcome=AuditOutcome.FAILURE,
                details={"reason": "Invalid API key"},
                ip_address=ip_address,
            )
            return AuthResult(
                allowed=False,
                reason="Invalid API key",
            )

        actor = self.rbac.get_actor(actor_id)
        if not actor:
            return AuthResult(
                allowed=False,
                reason="Actor not found",
            )

        if actor.is_expired():
            self.audit.log(
                action=AuditAction.AUTH_FAILURE,
                actor_id=actor_id,
                outcome=AuditOutcome.FAILURE,
                details={"reason": "Session expired"},
                ip_address=ip_address,
            )
            return AuthResult(
                allowed=False,
                reason="Session expired",
            )

        self.audit.log(
            action=AuditAction.AUTH_SUCCESS,
            actor_id=actor_id,
            outcome=AuditOutcome.SUCCESS,
            ip_address=ip_address,
            user_agent=user_agent,
        )

        return AuthResult(
            allowed=True,
            actor=actor,
        )

    def authenticate_jwt(
        self,
        token: str,
        ip_address: str = "",
        user_agent: str = "",
    ) -> AuthResult:
        """
        Authenticate a request using a JWT token.

        Args:
            token: The JWT token from the request
            ip_address: Client IP address
            user_agent: Client user agent

        Returns:
            AuthResult with authentication status
        """
        if not token:
            return AuthResult(
                allowed=False,
                reason="JWT token required",
            )

        try:
            # Determine the key based on algorithm
            if self.jwt_config.algorithm.startswith("RS"):
                key = self.jwt_config.public_key
            else:
                key = self.jwt_config.secret_key

            if not key:
                return AuthResult(
                    allowed=False,
                    reason="JWT validation not configured",
                )

            # Decode and validate
            options = {
                "verify_exp": True,
                "verify_iat": True,
                "require": ["exp", "sub"],
            }

            if self.jwt_config.issuer:
                options["verify_iss"] = True
            if self.jwt_config.audience:
                options["verify_aud"] = True

            payload = jwt.decode(
                token,
                key,
                algorithms=[self.jwt_config.algorithm],
                issuer=self.jwt_config.issuer,
                audience=self.jwt_config.audience,
                options=options,
                leeway=self.jwt_config.clock_skew_seconds,
            )

            # Extract actor info from claims
            actor_id = payload.get("sub", "")
            roles_claim = payload.get("roles", [])
            roles = [Role(r) for r in roles_claim if r in [role.value for role in Role]]

            # Get or create actor
            actor = self.rbac.get_actor(actor_id)
            if not actor:
                actor = Actor(
                    actor_id=actor_id,
                    actor_type=payload.get("actor_type", "user"),
                    roles=roles,
                    session_id=payload.get("jti", ""),
                    expires_at=payload.get("exp"),
                    metadata={
                        "email": payload.get("email"),
                        "name": payload.get("name"),
                    },
                )
                self.rbac.register_actor(actor)

            self.audit.log(
                action=AuditAction.AUTH_SUCCESS,
                actor_id=actor_id,
                outcome=AuditOutcome.SUCCESS,
                ip_address=ip_address,
                user_agent=user_agent,
                session_id=actor.session_id,
            )

            return AuthResult(
                allowed=True,
                actor=actor,
            )

        except jwt.ExpiredSignatureError:
            self.audit.log(
                action=AuditAction.AUTH_FAILURE,
                actor_id="unknown",
                outcome=AuditOutcome.FAILURE,
                details={"reason": "Token expired"},
                ip_address=ip_address,
            )
            return AuthResult(
                allowed=False,
                reason="Token expired",
            )
        except jwt.InvalidTokenError as e:
            self.audit.log(
                action=AuditAction.AUTH_FAILURE,
                actor_id="unknown",
                outcome=AuditOutcome.FAILURE,
                details={"reason": str(e)},
                ip_address=ip_address,
            )
            return AuthResult(
                allowed=False,
                reason=f"Invalid token: {e}",
            )

    def authenticate(
        self,
        api_key: Optional[str] = None,
        jwt_token: Optional[str] = None,
        ip_address: str = "",
        user_agent: str = "",
    ) -> AuthResult:
        """
        Authenticate a request using either API key or JWT.

        Args:
            api_key: Optional API key
            jwt_token: Optional JWT token
            ip_address: Client IP address
            user_agent: Client user agent

        Returns:
            AuthResult with authentication status
        """
        if jwt_token:
            return self.authenticate_jwt(jwt_token, ip_address, user_agent)
        elif api_key:
            return self.authenticate_api_key(api_key, ip_address, user_agent)
        else:
            return AuthResult(
                allowed=False,
                reason="Authentication required (API key or JWT)",
            )

    def check_scan_authorization(
        self,
        actor: Actor,
        target_url: str,
        scan_type: str = "standard",
        allow_exploit: bool = False,
    ) -> AuthResult:
        """
        Check if an actor is authorized to scan a target.

        Args:
            actor: The authenticated actor
            target_url: The target URL to scan
            scan_type: Type of scan (light, standard, full)
            allow_exploit: Whether exploitation is requested

        Returns:
            AuthResult with authorization status and scope contract
        """
        # Check basic scan permission
        perm_check = self.rbac.check_permission(actor, Permission.SCAN_CREATE)
        if not perm_check.allowed:
            self.audit.log(
                action=AuditAction.AUTHZ_DENIED,
                actor_id=actor.actor_id,
                outcome=AuditOutcome.DENIED,
                resource_type="scan",
                details={
                    "target_url": target_url,
                    "reason": perm_check.reason,
                },
            )
            return AuthResult(
                allowed=False,
                reason=perm_check.reason,
                actor=actor,
            )

        # Check exploit permission if requested
        if allow_exploit:
            exploit_check = self.rbac.check_permission(actor, Permission.EXPLOIT_REQUEST)
            if not exploit_check.allowed:
                return AuthResult(
                    allowed=False,
                    reason="Exploitation requires exploit:request permission",
                    actor=actor,
                )

        # Check if actor has scope contract for target
        parsed = urlparse(target_url)
        target_domain = parsed.netloc

        # Find matching scope contract
        actor_contracts = self._actor_scopes.get(actor.actor_id, [])
        matching_contract = None

        for contract_id in actor_contracts:
            contract = self._scope_contracts.get(contract_id)
            if contract and contract.allows_domain(target_domain):
                if contract.allows_scan_type(scan_type):
                    matching_contract = contract
                    break

        warnings = []
        if not matching_contract:
            # No scope contract - check if actor is admin
            if actor.is_admin:
                warnings.append("No scope contract found, proceeding with admin override")
            else:
                self.audit.log(
                    action=AuditAction.AUTHZ_DENIED,
                    actor_id=actor.actor_id,
                    outcome=AuditOutcome.DENIED,
                    resource_type="scope",
                    details={
                        "target_url": target_url,
                        "reason": "No scope contract for target domain",
                    },
                )
                return AuthResult(
                    allowed=False,
                    reason=f"No scope contract authorizes scanning {target_domain}",
                    actor=actor,
                )

        self.audit.log(
            action=AuditAction.AUTHZ_ALLOWED,
            actor_id=actor.actor_id,
            outcome=AuditOutcome.SUCCESS,
            resource_type="scan",
            details={
                "target_url": target_url,
                "scan_type": scan_type,
                "scope_contract_id": matching_contract.contract_id if matching_contract else None,
            },
        )

        return AuthResult(
            allowed=True,
            actor=actor,
            scope_contract_id=matching_contract.contract_id if matching_contract else None,
            warnings=warnings,
        )

    def check_exploit_approval(
        self,
        actor: Actor,
        scan_id: str,
        finding_id: str,
        exploit_type: str,
    ) -> AuthResult:
        """
        Check if an actor can approve exploitation.

        Args:
            actor: The actor requesting approval
            scan_id: The scan ID
            finding_id: The finding to exploit
            exploit_type: Type of exploit

        Returns:
            AuthResult with approval status
        """
        # Check exploit approval permission
        perm_check = self.rbac.check_permission(actor, Permission.EXPLOIT_APPROVE)
        if not perm_check.allowed:
            self.audit.log(
                action=AuditAction.EXPLOIT_DENIED,
                actor_id=actor.actor_id,
                outcome=AuditOutcome.DENIED,
                resource_type="finding",
                resource_id=finding_id,
                scan_id=scan_id,
                details={
                    "exploit_type": exploit_type,
                    "reason": "Missing exploit:approve permission",
                },
            )
            return AuthResult(
                allowed=False,
                reason="Exploitation approval requires exploit:approve permission",
                actor=actor,
            )

        self.audit.log(
            action=AuditAction.EXPLOIT_APPROVED,
            actor_id=actor.actor_id,
            outcome=AuditOutcome.SUCCESS,
            resource_type="finding",
            resource_id=finding_id,
            scan_id=scan_id,
            details={"exploit_type": exploit_type},
        )

        return AuthResult(
            allowed=True,
            actor=actor,
        )

    def register_scope_contract(
        self,
        contract: Any,
        actor_ids: Optional[list[str]] = None,
    ) -> None:
        """
        Register a scope contract and optionally bind it to actors.

        Args:
            contract: The ScopeContract to register
            actor_ids: List of actor IDs to bind the contract to
        """
        self._scope_contracts[contract.contract_id] = contract

        if actor_ids:
            for actor_id in actor_ids:
                if actor_id not in self._actor_scopes:
                    self._actor_scopes[actor_id] = []
                if contract.contract_id not in self._actor_scopes[actor_id]:
                    self._actor_scopes[actor_id].append(contract.contract_id)

    def bind_actor_to_scope(self, actor_id: str, contract_id: str) -> bool:
        """Bind an actor to a scope contract."""
        if contract_id not in self._scope_contracts:
            return False
        if actor_id not in self._actor_scopes:
            self._actor_scopes[actor_id] = []
        if contract_id not in self._actor_scopes[actor_id]:
            self._actor_scopes[actor_id].append(contract_id)
        return True

    def get_actor_scopes(self, actor_id: str) -> list[Any]:
        """Get all scope contracts for an actor."""
        contract_ids = self._actor_scopes.get(actor_id, [])
        return [
            self._scope_contracts[cid]
            for cid in contract_ids
            if cid in self._scope_contracts
        ]


# FastAPI dependency helpers
def get_auth_gate() -> AuthGate:
    """Get the global auth gate instance."""
    global _auth_gate
    if _auth_gate is None:
        _auth_gate = AuthGate()
    return _auth_gate


def set_auth_gate(gate: AuthGate):
    """Set the global auth gate instance."""
    global _auth_gate
    _auth_gate = gate


_auth_gate: Optional[AuthGate] = None
