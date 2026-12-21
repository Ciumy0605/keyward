from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import and_, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DbSession

from ..audit import log_event
from ..database import get_db
from ..deps import require_admin
from ..models import RegistrationRequest, ROLE_TECHNICIAN, User, utcnow
from ..registration import locked_registration, notify_registration, registration_cutoff
from ..schemas import RegistrationDecisionRequest, RegistrationOut

router = APIRouter(prefix="/api/registrations", tags=["registrations"])


@router.get("", response_model=list[RegistrationOut])
def list_registrations(
    db: DbSession = Depends(get_db),
    _user: User = Depends(require_admin),
):
    return db.query(RegistrationRequest).filter(
        RegistrationRequest.created_at >= registration_cutoff(),
        or_(
            RegistrationRequest.status == "pending",
            and_(RegistrationRequest.status != "pending", RegistrationRequest.decision_notified_at == None),  # noqa: E711
        ),
    ).order_by(RegistrationRequest.created_at).all()


@router.post("/{registration_id}/decision", response_model=RegistrationOut)
def decide_registration(
    registration_id: int,
    body: RegistrationDecisionRequest,
    request: Request,
    db: DbSession = Depends(get_db),
    user: User = Depends(require_admin),
):
    candidate = locked_registration(db, registration_id)
    if not candidate or candidate.created_at < registration_cutoff():
        raise HTTPException(status_code=404, detail="Richiesta non trovata o scaduta.")
    if candidate.status != "pending":
        raise HTTPException(status_code=409, detail="Richiesta già esaminata.")
    approved = body.decision == "approve"
    if approved:
        if db.query(User).filter(User.email == candidate.email).first():
            raise HTTPException(status_code=409, detail="Esiste già un account con questa email. Puoi rifiutare la richiesta.")
        if not candidate.password_hash:
            raise HTTPException(status_code=409, detail="Richiesta priva di password. Non può essere approvata.")
        db.add(User(
            email=candidate.email,
            display_name=candidate.email.split("@", 1)[0][:200],
            password_hash=candidate.password_hash,
            auth_scheme=candidate.auth_scheme,
            role=ROLE_TECHNICIAN,
            is_superadmin=False,
            is_active=True,
        ))
    candidate.status = "approved" if approved else "rejected"
    candidate.password_hash = None
    candidate.reviewed_at = utcnow()
    candidate.reviewed_by_id = user.id
    log_event(db, f"registration_{candidate.status}", user_id=user.id,
              target_type="registration", target_id=candidate.id, details=candidate.email, request=request)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Esiste già un account con questa email.")
    # The decision is durable before attempting Graph delivery. Never roll back
    # an approved account or repeat the decision because a mail provider fails.
    notify_registration(registration_id)
    db.refresh(candidate)
    return candidate


@router.post("/{registration_id}/notify", response_model=RegistrationOut)
def retry_notification(
    registration_id: int,
    db: DbSession = Depends(get_db),
    _user: User = Depends(require_admin),
):
    candidate = db.get(RegistrationRequest, registration_id)
    if not candidate or candidate.created_at < registration_cutoff():
        raise HTTPException(status_code=404, detail="Richiesta non trovata o scaduta.")
    # Release the read transaction before the notifier takes its own row lock.
    db.commit()
    notify_registration(registration_id)
    db.refresh(candidate)
    return candidate
