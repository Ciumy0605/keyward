"""Registration notifications use the current super-admin, never a configured fallback."""
import logging
from datetime import datetime, timedelta

from sqlalchemy.orm import Session as DbSession

from .config import get_settings
from .database import SessionLocal
from .emailer import EmailDeliveryError, send_registration_decision, send_registration_request
from .models import RegistrationRequest, ROLE_ADMIN, User, utcnow

logger = logging.getLogger("vault.registration")


def registration_cutoff() -> datetime:
    return utcnow() - timedelta(days=get_settings().registration_retention_days)


def locked_registration(db: DbSession, registration_id: int) -> RegistrationRequest | None:
    # Serialize decisions and notification retries on SQL Server. The unique
    # email constraints also protect account creation against concurrent invites.
    return (
        db.query(RegistrationRequest)
        .with_hint(RegistrationRequest, "WITH (UPDLOCK, ROWLOCK)", dialect_name="mssql")
        .filter(RegistrationRequest.id == registration_id)
        .first()
    )


def notify_registration(registration_id: int) -> bool:
    """A failed send leaves a durable request that an administrator can retry."""
    with SessionLocal() as db:
        candidate = locked_registration(db, registration_id)
        if not candidate or candidate.created_at < registration_cutoff():
            return False
        pending = candidate.status == "pending"
        if (candidate.notified_at if pending else candidate.decision_notified_at):
            return True
        try:
            if pending:
                recipient = db.query(User).filter(
                    User.is_superadmin == True,  # noqa: E712
                    User.is_active == True,  # noqa: E712
                    User.role == ROLE_ADMIN,
                ).first()
                if not recipient:
                    logger.error("Registration %s: active super-admin unavailable", registration_id)
                    return False
                send_registration_request(recipient.email, candidate.email)
                candidate.notified_at = utcnow()
            else:
                send_registration_decision(candidate.email, candidate.status == "approved")
                candidate.decision_notified_at = utcnow()
        except EmailDeliveryError:
            logger.warning("Registration %s: email failed; retry available", registration_id)
            return False
        db.commit()
        return True
