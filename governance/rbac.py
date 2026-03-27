"""
RBAC - Role-Based Access Control for the enterprise DAST system.
Manages roles, permissions, and actor authorization.
"""

from enum import Enum
from dataclasses import dataclass, field
from typing import Optional, Set
import time


class Permission(Enum):
    """Fine-grained permissions for DAST operations."""
    # Scan permissions
    SCAN_CREATE = "scan:create"
    SCAN_READ = "scan:read"
    SCAN_DELETE = "scan:delete"
    SCAN_CANCEL = "scan:cancel"

    # Exploit permissions (HITL-gated)
    EXPLOIT_REQUEST = "exploit:request"
    EXPLOIT_APPROVE = "exploit:approve"
    EXPLOIT_EXECUTE = "exploit:execute"

    # Findings permissions
    FINDINGS_READ = "findings:read"
    FINDINGS_EXPORT = "findings:export"
    FINDINGS_MARK_FP = "findings:mark_false_positive"

    # Report permissions
    REPORTS_READ = "reports:read"
    REPORTS_EXPORT = "reports:export"
    REPORTS_DELETE = "reports:delete"

    # Admin permissions
    ADMIN_USERS = "admin:users"
    ADMIN_CONFIG = "admin:config"
    ADMIN_AUDIT = "admin:audit"
    ADMIN_SCOPES = "admin:scopes"

    # Scope permissions
    SCOPE_CREATE = "scope:create"
    SCOPE_READ = "scope:read"
    SCOPE_DELETE = "scope:delete"


class Role(Enum):
    """Predefined roles with permission bundles."""
    ADMIN = "admin"
    OPERATOR = "operator"
    VIEWER = "viewer"
    SERVICE = "service"
    AUDITOR = "auditor"


# Role to permissions mapping
ROLE_PERMISSIONS: dict[Role, Set[Permission]] = {
    Role.ADMIN: {
        # Full access
        Permission.SCAN_CREATE,
        Permission.SCAN_READ,
        Permission.SCAN_DELETE,
        Permission.SCAN_CANCEL,
        Permission.EXPLOIT_REQUEST,
        Permission.EXPLOIT_APPROVE,
        Permission.EXPLOIT_EXECUTE,
        Permission.FINDINGS_READ,
        Permission.FINDINGS_EXPORT,
        Permission.FINDINGS_MARK_FP,
        Permission.REPORTS_READ,
        Permission.REPORTS_EXPORT,
        Permission.REPORTS_DELETE,
        Permission.ADMIN_USERS,
        Permission.ADMIN_CONFIG,
        Permission.ADMIN_AUDIT,
        Permission.ADMIN_SCOPES,
        Permission.SCOPE_CREATE,
        Permission.SCOPE_READ,
        Permission.SCOPE_DELETE,
    },
    Role.OPERATOR: {
        # Can run scans and manage findings, but no admin or exploit approval
        Permission.SCAN_CREATE,
        Permission.SCAN_READ,
        Permission.SCAN_CANCEL,
        Permission.EXPLOIT_REQUEST,
        Permission.FINDINGS_READ,
        Permission.FINDINGS_EXPORT,
        Permission.FINDINGS_MARK_FP,
        Permission.REPORTS_READ,
        Permission.REPORTS_EXPORT,
        Permission.SCOPE_READ,
    },
    Role.VIEWER: {
        # Read-only access to scans, findings, reports
        Permission.SCAN_READ,
        Permission.FINDINGS_READ,
        Permission.REPORTS_READ,
        Permission.SCOPE_READ,
    },
    Role.SERVICE: {
        # Service account for automated scans
        Permission.SCAN_CREATE,
        Permission.SCAN_READ,
        Permission.SCAN_CANCEL,
        Permission.FINDINGS_READ,
        Permission.FINDINGS_EXPORT,
        Permission.REPORTS_READ,
        Permission.REPORTS_EXPORT,
        Permission.SCOPE_READ,
    },
    Role.AUDITOR: {
        # Read-only with audit log access
        Permission.SCAN_READ,
        Permission.FINDINGS_READ,
        Permission.REPORTS_READ,
        Permission.ADMIN_AUDIT,
        Permission.SCOPE_READ,
    },
}


@dataclass
class Actor:
    """
    Represents an authenticated entity making requests.
    Can be a user, service account, or system component.
    """
    actor_id: str
    actor_type: str = "user"  # user, service, system, agent
    roles: list[Role] = field(default_factory=list)
    permissions: Set[Permission] = field(default_factory=set)
    metadata: dict = field(default_factory=dict)
    session_id: str = ""
    created_at: float = field(default_factory=time.time)
    expires_at: Optional[float] = None

    def __post_init__(self):
        # Ensure roles is a list of Role enums
        self.roles = [
            Role(r) if isinstance(r, str) else r for r in self.roles
        ]
        # Expand role permissions
        self._expand_permissions()

    def _expand_permissions(self):
        """Expand role-based permissions into the permissions set."""
        for role in self.roles:
            role_perms = ROLE_PERMISSIONS.get(role, set())
            self.permissions = self.permissions.union(role_perms)

    def has_permission(self, permission: Permission) -> bool:
        """Check if actor has a specific permission."""
        return permission in self.permissions

    def has_role(self, role: Role) -> bool:
        """Check if actor has a specific role."""
        return role in self.roles

    def has_any_permission(self, permissions: list[Permission]) -> bool:
        """Check if actor has any of the specified permissions."""
        return any(p in self.permissions for p in permissions)

    def has_all_permissions(self, permissions: list[Permission]) -> bool:
        """Check if actor has all of the specified permissions."""
        return all(p in self.permissions for p in permissions)

    def is_expired(self) -> bool:
        """Check if actor session has expired."""
        if self.expires_at is None:
            return False
        return time.time() > self.expires_at

    @property
    def is_admin(self) -> bool:
        """Check if actor has admin role."""
        return Role.ADMIN in self.roles

    @property
    def is_service(self) -> bool:
        """Check if actor is a service account."""
        return self.actor_type == "service" or Role.SERVICE in self.roles

    def to_dict(self) -> dict:
        return {
            "actor_id": self.actor_id,
            "actor_type": self.actor_type,
            "roles": [r.value for r in self.roles],
            "permissions": [p.value for p in self.permissions],
            "metadata": self.metadata,
            "session_id": self.session_id,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Actor":
        data = data.copy()
        if "roles" in data:
            data["roles"] = [Role(r) for r in data["roles"]]
        if "permissions" in data:
            data["permissions"] = {Permission(p) for p in data["permissions"]}
        return cls(**data)

    @classmethod
    def system(cls) -> "Actor":
        """Create a system actor with full permissions."""
        return cls(
            actor_id="system",
            actor_type="system",
            roles=[Role.ADMIN],
        )

    @classmethod
    def anonymous(cls) -> "Actor":
        """Create an anonymous actor with no permissions."""
        return cls(
            actor_id="anonymous",
            actor_type="anonymous",
            roles=[],
        )


@dataclass
class PermissionCheckResult:
    """Result of a permission check."""
    allowed: bool
    permission: Permission
    actor_id: str
    reason: str = ""
    required_role: Optional[Role] = None


class RBACManager:
    """
    Manages role-based access control.
    Thread-safe permission checking and actor management.
    """

    def __init__(self):
        self._actors: dict[str, Actor] = {}
        self._api_keys: dict[str, str] = {}  # api_key -> actor_id

    def register_actor(self, actor: Actor) -> None:
        """Register an actor in the RBAC system."""
        self._actors[actor.actor_id] = actor

    def register_api_key(self, api_key: str, actor_id: str) -> None:
        """Associate an API key with an actor."""
        self._api_keys[api_key] = actor_id

    def get_actor(self, actor_id: str) -> Optional[Actor]:
        """Get an actor by ID."""
        return self._actors.get(actor_id)

    def get_actor_by_api_key(self, api_key: str) -> Optional[Actor]:
        """Get an actor by API key."""
        actor_id = self._api_keys.get(api_key)
        if actor_id:
            return self._actors.get(actor_id)
        return None

    def check_permission(
        self,
        actor: Actor,
        permission: Permission,
    ) -> PermissionCheckResult:
        """
        Check if an actor has a specific permission.

        Args:
            actor: The actor to check
            permission: The permission to verify

        Returns:
            PermissionCheckResult with allowed status and reason
        """
        # Check if actor session is expired
        if actor.is_expired():
            return PermissionCheckResult(
                allowed=False,
                permission=permission,
                actor_id=actor.actor_id,
                reason="Actor session has expired",
            )

        # Check direct permission
        if actor.has_permission(permission):
            return PermissionCheckResult(
                allowed=True,
                permission=permission,
                actor_id=actor.actor_id,
                reason="Permission granted via role",
            )

        # Find which role would grant this permission
        required_role = None
        for role, perms in ROLE_PERMISSIONS.items():
            if permission in perms:
                required_role = role
                break

        return PermissionCheckResult(
            allowed=False,
            permission=permission,
            actor_id=actor.actor_id,
            reason=f"Missing permission: {permission.value}",
            required_role=required_role,
        )

    def check_permissions(
        self,
        actor: Actor,
        permissions: list[Permission],
        require_all: bool = True,
    ) -> PermissionCheckResult:
        """
        Check multiple permissions at once.

        Args:
            actor: The actor to check
            permissions: List of permissions to verify
            require_all: If True, all permissions must be granted

        Returns:
            PermissionCheckResult for the overall check
        """
        if not permissions:
            return PermissionCheckResult(
                allowed=True,
                permission=permissions[0] if permissions else Permission.SCAN_READ,
                actor_id=actor.actor_id,
                reason="No permissions required",
            )

        results = [self.check_permission(actor, p) for p in permissions]

        if require_all:
            denied = [r for r in results if not r.allowed]
            if denied:
                return PermissionCheckResult(
                    allowed=False,
                    permission=denied[0].permission,
                    actor_id=actor.actor_id,
                    reason=f"Missing permissions: {', '.join(r.permission.value for r in denied)}",
                )
            return PermissionCheckResult(
                allowed=True,
                permission=permissions[0],
                actor_id=actor.actor_id,
                reason="All permissions granted",
            )
        else:
            allowed = [r for r in results if r.allowed]
            if allowed:
                return PermissionCheckResult(
                    allowed=True,
                    permission=allowed[0].permission,
                    actor_id=actor.actor_id,
                    reason="At least one permission granted",
                )
            return PermissionCheckResult(
                allowed=False,
                permission=permissions[0],
                actor_id=actor.actor_id,
                reason="No permissions granted",
            )

    def grant_permission(
        self,
        actor_id: str,
        permission: Permission,
    ) -> bool:
        """Grant an additional permission to an actor."""
        actor = self._actors.get(actor_id)
        if actor:
            actor.permissions.add(permission)
            return True
        return False

    def revoke_permission(
        self,
        actor_id: str,
        permission: Permission,
    ) -> bool:
        """Revoke a permission from an actor."""
        actor = self._actors.get(actor_id)
        if actor:
            actor.permissions.discard(permission)
            return True
        return False

    def assign_role(
        self,
        actor_id: str,
        role: Role,
    ) -> bool:
        """Assign a role to an actor."""
        actor = self._actors.get(actor_id)
        if actor:
            if role not in actor.roles:
                actor.roles.append(role)
                actor._expand_permissions()
            return True
        return False

    def remove_role(
        self,
        actor_id: str,
        role: Role,
    ) -> bool:
        """Remove a role from an actor."""
        actor = self._actors.get(actor_id)
        if actor:
            if role in actor.roles:
                actor.roles.remove(role)
                # Rebuild permissions from remaining roles
                actor.permissions = set()
                actor._expand_permissions()
            return True
        return False

    def get_permissions_for_role(self, role: Role) -> Set[Permission]:
        """Get all permissions associated with a role."""
        return ROLE_PERMISSIONS.get(role, set()).copy()

    def get_roles_with_permission(self, permission: Permission) -> list[Role]:
        """Get all roles that have a specific permission."""
        return [
            role for role, perms in ROLE_PERMISSIONS.items()
            if permission in perms
        ]


# Global RBAC manager instance
_rbac_manager: Optional[RBACManager] = None


def get_rbac_manager() -> RBACManager:
    """Get the global RBAC manager instance."""
    global _rbac_manager
    if _rbac_manager is None:
        _rbac_manager = RBACManager()
    return _rbac_manager


def set_rbac_manager(manager: RBACManager):
    """Set the global RBAC manager instance."""
    global _rbac_manager
    _rbac_manager = manager
