"""Who may do what in the CMS (ADR-007): one permission per route, held through the staff member's role.

The catalogue below is the only list of permissions. Keys are MODULE:RESOURCE:ACTION; viewing is split from
changing, and opening a feed (customer data) is its own key. Roles live in the database (`staff_role`) so Super
Admins can add their own; the system roles here are seeded and kept in step at start-up.

Screens follow `permissions` from /auth/me; the API checks each request itself (`require_permission`)."""
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from app.core.enums import SystemRole

ALL = "*"   # held only by the Super Admin role; grants every permission, present and future


class Permission(StrEnum):
    CUSTOMERS_VIEW = "CUSTOMERS:CUSTOMERS:VIEW"
    CUSTOMERS_MANAGE = "CUSTOMERS:CUSTOMERS:MANAGE"
    LICENSES_VIEW = "LICENSES:LICENSES:VIEW"
    LICENSES_ISSUE = "LICENSES:LICENSES:ISSUE"
    INSTALLS_VIEW = "INSTALLS:INSTALLS:VIEW"
    ENROLLMENT_CREATE = "INSTALLS:ENROLLMENT:CREATE"
    INSTALLS_REVOKE = "INSTALLS:INSTALLS:REVOKE"
    FEEDS_VIEW = "FEEDS:FEEDS:VIEW"              # list feeds and their sizes, never their content (ADR-005)
    FEEDS_DECRYPT = "FEEDS:FEEDS:DECRYPT"        # open one feed, with a reason; audited
    STAFF_VIEW = "ACCESS:STAFF:VIEW"
    STAFF_MANAGE = "ACCESS:STAFF:MANAGE"         # create, rename, deactivate, reset password or 2FA
    ROLES_VIEW = "ACCESS:ROLES:VIEW"
    ROLES_MANAGE = "ACCESS:ROLES:MANAGE"         # create, edit and delete roles
    USERS_ASSIGN = "ACCESS:USERS:ASSIGN"         # give a staff member a role
    AUDIT_VIEW = "AUDIT:LOGS:VIEW"


@dataclass(frozen=True)
class CatalogueEntry:
    key: Permission
    label: str
    group: str
    description: str


CATALOGUE: tuple[CatalogueEntry, ...] = (
    CatalogueEntry(Permission.CUSTOMERS_VIEW, "View customers", "Customers", "See customers and their details."),
    CatalogueEntry(Permission.CUSTOMERS_MANAGE, "Manage customers", "Customers",
                   "Create, edit, suspend and reactivate customers."),
    CatalogueEntry(Permission.LICENSES_VIEW, "View licenses", "Licenses",
                   "See a customer's licenses and the public signing key."),
    CatalogueEntry(Permission.LICENSES_ISSUE, "Issue licenses", "Licenses",
                   "Issue a signed license and download license files."),
    CatalogueEntry(Permission.INSTALLS_VIEW, "View installs", "Installs", "See linked ADPI installs and check-ins."),
    CatalogueEntry(Permission.ENROLLMENT_CREATE, "Create enrollment codes", "Installs",
                   "Make a one-time code that links an ADPI install."),
    CatalogueEntry(Permission.INSTALLS_REVOKE, "Revoke installs", "Installs",
                   "Refuse an install's feeds from now on."),
    CatalogueEntry(Permission.FEEDS_VIEW, "View feeds", "Feeds", "See which feeds arrived, without their content."),
    CatalogueEntry(Permission.FEEDS_DECRYPT, "Open feeds", "Feeds",
                   "Decrypt a feed and read customer data. Every opening is audited with a reason."),
    CatalogueEntry(Permission.STAFF_VIEW, "View staff", "Access", "See staff accounts and their roles."),
    CatalogueEntry(Permission.STAFF_MANAGE, "Manage staff", "Access",
                   "Create, deactivate and reactivate staff; reset passwords and two-step sign-in."),
    CatalogueEntry(Permission.ROLES_VIEW, "View roles", "Access", "See roles and their permissions."),
    CatalogueEntry(Permission.ROLES_MANAGE, "Manage roles", "Access", "Create, edit and delete roles."),
    CatalogueEntry(Permission.USERS_ASSIGN, "Assign roles", "Access", "Give a staff member a role."),
    CatalogueEntry(Permission.AUDIT_VIEW, "View audit log", "Audit", "Read the audit log of every staff action."),
)


@dataclass(frozen=True)
class SystemRoleSpec:
    key: SystemRole
    name: str
    description: str
    priority: int                 # lower is more senior; a staff member manages only less senior roles and people
    permissions: tuple[str, ...]


SYSTEM_ROLES: tuple[SystemRoleSpec, ...] = (
    SystemRoleSpec(SystemRole.SUPER_ADMIN, "Super Admin", "Everything, including staff, roles and opening feeds.",
                   0, (ALL,)),
    SystemRoleSpec(SystemRole.LICENSE_MANAGER, "License Manager",
                   "Runs customers, licenses and installs. Cannot open feeds or manage staff.", 10,
                   (Permission.CUSTOMERS_VIEW, Permission.CUSTOMERS_MANAGE, Permission.LICENSES_VIEW,
                    Permission.LICENSES_ISSUE, Permission.INSTALLS_VIEW, Permission.ENROLLMENT_CREATE,
                    Permission.INSTALLS_REVOKE, Permission.FEEDS_VIEW)),
    SystemRoleSpec(SystemRole.SUPPORT, "Support", "Sees customers, licenses, installs and feeds. Changes nothing.",
                   20, (Permission.CUSTOMERS_VIEW, Permission.LICENSES_VIEW, Permission.INSTALLS_VIEW,
                        Permission.FEEDS_VIEW)),
    SystemRoleSpec(SystemRole.AUDITOR, "Auditor", "Reads the audit log and the customer list.", 30,
                   (Permission.AUDIT_VIEW, Permission.CUSTOMERS_VIEW)),
)

CUSTOM_ROLE_PRIORITY = 100        # roles Super Admins add rank below the system roles


def effective_permissions(granted: Iterable[str]) -> frozenset[str]:
    """What a role's stored list grants: everything for `*`, otherwise the known keys it names."""
    granted = set(granted)
    if ALL in granted:
        return frozenset(Permission)
    return frozenset(key for key in Permission if key in granted)


def holds(granted: Iterable[str], permission: str) -> bool:
    return permission in effective_permissions(granted)
