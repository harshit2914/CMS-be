"""Fixed value sets shared by the models, the API and the database checks."""
from enum import StrEnum


class SystemRole(StrEnum):
    """Roles every CMS has (ADR-007). Seeded, never deleted or renamed; Super Admins add their own roles beside
    them. Super Admin holds every permission and cannot be edited."""
    SUPER_ADMIN = "super_admin"
    LICENSE_MANAGER = "license_manager"
    SUPPORT = "support"
    AUDITOR = "auditor"


class CustomerStatus(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"       # kept with its history; no new license is issued


class ChallengeKind(StrEnum):
    TOTP = "totp"                 # password accepted, authenticator code next
    ENROLL = "enroll"             # first sign-in: set up the authenticator app, then its code


class SessionEndReason(StrEnum):
    SIGNED_OUT = "signed_out"
    PASSWORD_CHANGED = "password_changed"
    REUSE_DETECTED = "reuse_detected"
    USER_INACTIVE = "user_inactive"
    ADMIN_RESET = "admin_reset"


class SignInRefusal(StrEnum):
    UNKNOWN_EMAIL = "unknown_email"
    WRONG_PASSWORD = "wrong_password"
    WRONG_CODE = "wrong_code"
    LOCKED = "locked"
    INACTIVE = "inactive"


class AuditAction(StrEnum):
    SIGN_IN_SUCCEEDED = "sign_in_succeeded"
    SIGN_IN_FAILED = "sign_in_failed"
    ACCOUNT_LOCKED = "account_locked"
    TOTP_ENROLLED = "totp_enrolled"
    SIGNED_OUT = "signed_out"
    PASSWORD_CHANGED = "password_changed"
    SESSION_REUSE_DETECTED = "session_reuse_detected"
    CUSTOMER_CREATED = "customer_created"
    CUSTOMER_UPDATED = "customer_updated"
    LICENSE_ISSUED = "license_issued"
    LICENSE_DOWNLOADED = "license_downloaded"
    STAFF_CREATED = "staff_created"
    STAFF_UPDATED = "staff_updated"
    STAFF_PASSWORD_RESET = "staff_password_reset"
    STAFF_2FA_RESET = "staff_2fa_reset"
    STAFF_ROLE_CHANGED = "staff_role_changed"
    ROLE_CREATED = "role_created"
    ROLE_UPDATED = "role_updated"
    ROLE_DELETED = "role_deleted"
    ENROLLMENT_CODE_CREATED = "enrollment_code_created"
    INSTALL_ENROLLED = "install_enrolled"
    ENROLLMENT_REFUSED = "enrollment_refused"
    INSTALL_REVOKED = "install_revoked"
    FEED_RECEIVED = "feed_received"
    FEED_REFUSED = "feed_refused"
    FEED_OPENED = "feed_opened"
    CHECK_IN_REFUSED = "check_in_refused"
    LEASE_STATUS_CHANGED = "lease_status_changed"


class LeaseStatus(StrEnum):
    """What a signed lease tells ADPI (ADR-006): carry on, or go read-only. Mirrors CustomerStatus on purpose."""
    ACTIVE = "active"
    SUSPENDED = "suspended"


class FeedKind(StrEnum):
    """The four records an ADPI install sends (plan page 28; ADR-005)."""
    CUSTOMER_PROFILE = "customer_profile"
    SILO_METADATA = "silo_metadata"          # with run metrics
    INSIGHTS_ACTIONS = "insights_actions"
    MEMORY_SAMPLE = "memory_sample"          # about 1% of Product Memory, Super Admin only


# System types a license may list (`systems` claim, ADPI ADR-006). Exactly ADPI's `SystemType` in
# ADPI-be/app/core/enums.py, in its display order: a license must not name a system ADPI cannot connect.
SYSTEM_TYPES = ("plm", "erp", "scm", "pim")
