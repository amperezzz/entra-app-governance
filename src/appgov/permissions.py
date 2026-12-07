"""Risk tiers for Microsoft Graph and Exchange permissions.

critical: can be used to take over the tenant (grant itself more access,
          add credentials to other apps, assign roles, change auth methods
          or Conditional Access).
high:     tenant-wide read or write of user data (all mailboxes, all files,
          all chats) or broad write to users and groups.
medium:   tenant-wide read of directory metadata.

Delegated permissions act with the signed-in user's rights, so they are
scored one tier lower than the same application permission.
"""

from __future__ import annotations

PERMISSION_TIERS: dict[str, str] = {
    # critical: tenant takeover paths
    "RoleManagement.ReadWrite.Directory": "critical",
    "AppRoleAssignment.ReadWrite.All": "critical",
    "Application.ReadWrite.All": "critical",
    "Directory.ReadWrite.All": "critical",
    "UserAuthenticationMethod.ReadWrite.All": "critical",
    "Policy.ReadWrite.ConditionalAccess": "critical",
    "Policy.ReadWrite.AuthenticationMethod": "critical",
    "Domain.ReadWrite.All": "critical",
    "PrivilegedAccess.ReadWrite.AzureAD": "critical",
    "Directory.AccessAsUser.All": "critical",
    # high: bulk data access or broad write
    "Mail.ReadWrite": "high",
    "Mail.Read": "high",
    "Mail.Send": "high",
    "MailboxSettings.ReadWrite": "high",
    "Files.ReadWrite.All": "high",
    "Files.Read.All": "high",
    "Sites.FullControl.All": "high",
    "Sites.ReadWrite.All": "high",
    "Sites.Read.All": "high",
    "Chat.Read.All": "high",
    "Chat.ReadWrite.All": "high",
    "ChannelMessage.Read.All": "high",
    "Calendars.ReadWrite": "high",
    "Contacts.ReadWrite": "high",
    "Notes.ReadWrite.All": "high",
    "User.ReadWrite.All": "high",
    "Group.ReadWrite.All": "high",
    "GroupMember.ReadWrite.All": "high",
    "full_access_as_app": "high",  # Exchange EWS, every mailbox
    "Exchange.ManageAsApp": "high",
    "EWS.AccessAsUser.All": "high",
    # medium: broad directory read
    "Directory.Read.All": "medium",
    "User.Read.All": "medium",
    "Group.Read.All": "medium",
    "AuditLog.Read.All": "medium",
    "Application.Read.All": "medium",
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def severity_rank(severity: str) -> int:
    """Lower is worse. Unknown severities sort last."""
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)


def application_tier(permission: str) -> str | None:
    return PERMISSION_TIERS.get(permission)


def delegated_tier(permission: str) -> str | None:
    tier = PERMISSION_TIERS.get(permission)
    if tier is None:
        return None
    return SEVERITY_ORDER[min(SEVERITY_ORDER.index(tier) + 1, len(SEVERITY_ORDER) - 1)]


# Tenants that publish Microsoft first-party apps. Their service principals
# are skipped by default: you can't change them and they add noise.
MICROSOFT_TENANT_IDS = {
    "f8cdef31-a31e-4b4a-93e4-5f571e91255a",  # Microsoft Services
    "72f988bf-86f1-41af-91ab-2d7cd011db47",  # Microsoft
}
