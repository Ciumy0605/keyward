"""Tell the super-admin when an admin has been waiting too long for their keys.

An admin's item keys can only be delivered by a client that already holds them
— the server has none. With another admin online that happens within a poll or
two; with nobody online it does not happen at all, and nobody knows. This runs
on the server on a timer, so it does not depend on the waiting admin keeping a
tab open: they only need to have logged in once, which is what created their
keypair and, through reconcile, the deliveries they are waiting for.
"""
import logging
from datetime import timedelta

from sqlalchemy import func
from sqlalchemy.orm import Session as DbSession

from .audit import log_event
from .emailer import EmailDeliveryError, send_admin_access_waiting
from .models import ROLE_ADMIN, AuditLog, User, VaultPendingShare, VaultUserKey, utcnow

logger = logging.getLogger("vault.admin_waiting")

# How often the server looks.
CHECK_INTERVAL = timedelta(minutes=5)
# How long deliveries may stay outstanding before it counts as "nobody is online".
GRACE = timedelta(minutes=3)
# At most one email per waiting admin in this window.
RENOTIFY = timedelta(hours=24)
ACTION = "admin_access_waiting_notified"


def notify_waiting_admins(db: DbSession) -> int:
    """Email the super-admin about every admin still waiting past GRACE. Returns
    how many emails went out.

    Only admins who are enrolled count: an invited admin who never logged in
    has no public key, so nothing can be delivered to them yet and "waiting"
    would be the wrong thing to say. The super-admin is never reported — they
    are the one who would be told."""
    now = utcnow()
    superadmin = (
        db.query(User)
        .filter(User.is_superadmin == True, User.is_active == True)  # noqa: E712
        .first()
    )
    waiting = (
        db.query(
            VaultPendingShare.target_user_id,
            func.count(VaultPendingShare.id),
            func.min(VaultPendingShare.created_at),
        )
        .join(VaultUserKey, VaultUserKey.user_id == VaultPendingShare.target_user_id)
        .group_by(VaultPendingShare.target_user_id)
        .having(func.min(VaultPendingShare.created_at) <= now - GRACE)
        .all()
    )
    if not waiting:
        return 0
    if not superadmin:
        logger.error("Admins waiting for keys but no active super-admin to notify")
        return 0

    sent = 0
    for user_id, count, _oldest in waiting:
        # Lock the admin's row: two app instances checking at once serialize
        # here, so the second one sees the first one's audit row and stays quiet.
        admin = (
            db.query(User)
            .with_hint(User, "WITH (UPDLOCK, ROWLOCK)", dialect_name="mssql")
            .filter(User.id == user_id)
            .first()
        )
        if (
            not admin
            or admin.role != ROLE_ADMIN
            or not admin.is_active
            or admin.is_superadmin
        ):
            db.rollback()
            continue
        already = (
            db.query(AuditLog.id)
            .filter(
                AuditLog.action == ACTION,
                AuditLog.target_id == admin.id,
                AuditLog.created_at > now - RENOTIFY,
            )
            .first()
        )
        if already:
            db.rollback()
            continue

        label = f"{admin.display_name} ({admin.email})" if admin.display_name else admin.email
        try:
            send_admin_access_waiting(superadmin.email, label, count)
        except EmailDeliveryError:
            # Nothing recorded: the next round tries again.
            logger.warning("Admin %s waiting for keys: notification email failed", admin.id)
            db.rollback()
            continue
        log_event(
            db, ACTION, None, "user", admin.id,
            f"waiting={count} notified=superadmin:{superadmin.id}",
        )
        db.commit()
        sent += 1
    return sent
