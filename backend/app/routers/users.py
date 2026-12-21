import logging
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func
from sqlalchemy.orm import Session as DbSession

from ..access import get_access, user_group_ids
from ..audit import log_event
from ..config import get_settings
from ..database import get_db
from .. import verification
from ..deps import get_current_user, require_admin
from ..emailer import EmailDeliveryError, send_invite, send_password_reset
from ..models import (
    ITEM_FOLDER,
    PERM_WRITE,
    AuditLog,
    EmailToken,
    RegistrationRequest,
    ROLE_ADMIN,
    User,
    VaultGroup,
    VaultGroupMember,
    VaultItem,
    VaultItemGroupKey,
    VaultItemKey,
    VaultPendingShare,
    VaultUserKey,
    VerificationCode,
    utcnow,
)
from ..schemas import (
    PublicKeyOut,
    UserAccessGroupOut,
    UserAccessOut,
    EmailCodeBody,
    UserCreateRequest,
    UserFolderAccessOut,
    UserOut,
    UserUpdateRequest,
)
from ..security import destroy_user_sessions, hash_token, new_token

logger = logging.getLogger("vault.users")
router = APIRouter(prefix="/api/users", tags=["users"])


def _user_out(db: DbSession, user: User, enrolled_ids: set[int] | None = None) -> UserOut:
    out = UserOut.model_validate(user)
    out.enrolled = (
        user.id in enrolled_ids
        if enrolled_ids is not None
        else db.get(VaultUserKey, user.id) is not None
    )
    return out


def _guard_superadmin(target: User, action: str) -> None:
    """The bootstrap super-admin can never be deleted, demoted or disabled:
    guarantees the system always has at least one working admin."""
    if target.is_superadmin:
        raise HTTPException(
            status_code=403,
            detail=f"Il super-admin non può essere {action}.",
        )


@router.get("", response_model=list[UserOut])
def list_users(user: User = Depends(get_current_user), db: DbSession = Depends(get_db)):
    # Any staff member can see the user directory (needed to share items);
    # management actions below are admin-only.
    users = db.query(User).order_by(User.display_name, User.email).all()
    # One query for who is enrolled, instead of one per user on every vault load.
    enrolled_ids = {r[0] for r in db.query(VaultUserKey.user_id).all()}
    return [_user_out(db, u, enrolled_ids) for u in users]


@router.post("", response_model=UserOut, status_code=201)
def create_user(
    request: Request,
    body: UserCreateRequest,
    admin: User = Depends(require_admin),
    db: DbSession = Depends(get_db),
):
    settings = get_settings()
    email = body.email.lower()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="Esiste già un utente con questa email.")
    if body.role == ROLE_ADMIN:
        # Same as promoting an existing user: a stolen admin password must not
        # be enough to mint a new admin.
        verification.consume_code(db, admin, verification.admin_invite_purpose(email), body.email_code)
    user = User(email=email, display_name=body.display_name, role=body.role)
    db.add(user)
    db.flush()

    token = new_token()
    db.add(
        EmailToken(
            user_id=user.id,
            token_hash=hash_token(token),
            purpose="invite",
            expires_at=utcnow() + timedelta(hours=settings.invite_token_ttl_hours),
            created_by_id=admin.id,
        )
    )
    log_event(db, "user_invited", admin.id, "user", user.id, f"email={email} role={body.role}", request)
    db.commit()
    try:
        send_invite(user.email, token, settings.invite_token_ttl_hours)
    except EmailDeliveryError:
        raise HTTPException(
            status_code=502,
            detail="Utente creato ma invio email fallito: verifica la configurazione email.",
        )
    return _user_out(db, user)


@router.patch("/me", response_model=UserOut)
def update_me(
    body: UserUpdateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Self-service profile edit. Only the display name can be changed here —
    role/active are ignored so a user can never elevate themselves; the email
    is the login identifier and is immutable."""
    if body.display_name is not None:
        user.display_name = body.display_name
        log_event(db, "profile_updated", user.id, "user", user.id, "self", request)
        db.commit()
    return _user_out(db, user)


@router.patch("/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    body: UserUpdateRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: DbSession = Depends(get_db),
):
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Utente non trovato.")
    promoting = body.role == ROLE_ADMIN and target.role != ROLE_ADMIN
    if body.is_active is False and target.is_active:
        # A confirmation in the UI is enough to disable (owner's choice).
        _guard_superadmin(target, "disattivato")
    if promoting:
        # Promoting reaches the whole vault: the acting admin confirms it with
        # a code from their own mailbox, not just with their session.
        verification.consume_code(
            db, admin, verification.admin_role_purpose(target.id), body.email_code
        )
    if body.role is not None and body.role != target.role:
        demoting = target.role == ROLE_ADMIN and body.role != ROLE_ADMIN
        if body.role != ROLE_ADMIN:
            _guard_superadmin(target, "declassato")
        target.role = body.role
        if demoting:
            # Recompute access immediately: remove every role-based (auto)
            # grant. Explicit shares (auto=False) and group memberships survive,
            # so the ex-admin keeps only what was explicitly authorized.
            purged = (
                db.query(VaultItemKey)
                .filter(VaultItemKey.user_id == target.id, VaultItemKey.auto == True)  # noqa: E712
                .delete(synchronize_session=False)
            )
            db.query(VaultPendingShare).filter(
                VaultPendingShare.target_user_id == target.id,
                VaultPendingShare.auto == True,  # noqa: E712
            ).delete(synchronize_session=False)
            log_event(db, "admin_access_revoked", admin.id, "user", target.id,
                      f"auto_keys_purged={purged}", request)
            # Sign them out, as disabling does: an open session kept showing
            # the admin menus until a reload.
            destroy_user_sessions(db, target.id)
        log_event(db, "role_changed", admin.id, "user", target.id, f"role={body.role}", request)
    if body.is_active is not None and body.is_active != target.is_active:
        if not body.is_active:
            _guard_superadmin(target, "disattivato")
            destroy_user_sessions(db, target.id)
        target.is_active = body.is_active
        log_event(db, "user_active_changed", admin.id, "user", target.id, f"active={body.is_active}", request)
    if body.display_name is not None:
        target.display_name = body.display_name
    db.commit()
    return _user_out(db, target)


@router.post("/{user_id}/superadmin", response_model=UserOut)
def transfer_superadmin(
    user_id: int,
    request: Request,
    body: EmailCodeBody,
    admin: User = Depends(require_admin),
    db: DbSession = Depends(get_db),
):
    """Hand the super-admin role to another admin.

    Any admin may do this, by explicit product decision: a super-admin who
    leaves or loses access would otherwise strand the one privilege only they
    hold (the hidden-shares purge), with no way back in. The trade-off is
    accepted and audited — an admin can promote themselves, so `role_changed`
    and `superadmin_transferred` are the record of who took it and when.

    It is a TRANSFER, never a grant: the previous holder loses the flag in the
    same transaction, so there is always exactly one super-admin — which is what
    the delete/demote/disable guards rely on.

    Confirmed with a code from the acting admin's own mailbox: "any admin may
    take it" must not become "anyone with an admin's password may take it".
    """
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Utente non trovato.")
    if not target.is_active:
        raise HTTPException(status_code=400, detail="Un utente disattivato non può diventare super-admin.")
    if target.role != ROLE_ADMIN:
        raise HTTPException(
            status_code=400,
            detail="Il super-admin deve essere un amministratore: promuovi prima l'utente ad admin.",
        )
    if target.is_superadmin:
        raise HTTPException(status_code=400, detail="È già il super-admin.")
    verification.consume_code(db, admin, verification.superadmin_purpose(target.id), body.email_code)

    previous = db.query(User).filter(User.is_superadmin == True).all()  # noqa: E712
    for p in previous:
        p.is_superadmin = False
    target.is_superadmin = True
    log_event(db, "superadmin_transferred", admin.id, "user", target.id,
              f"from={[p.id for p in previous]}", request)
    db.commit()
    return _user_out(db, target)


@router.delete("/{user_id}")
def delete_user(
    user_id: int,
    request: Request,
    admin: User = Depends(require_admin),
    db: DbSession = Depends(get_db),
):
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Utente non trovato.")
    _guard_superadmin(target, "eliminato")
    if target.id == admin.id:
        raise HTTPException(status_code=400, detail="Non puoi eliminare il tuo stesso account.")
    # No email code: the owner chose a plain confirmation in the UI for this
    # one (2026-11-02). Reset and disable still need one.

    # Personally owned items fall back to the acting admin (who has crypto access
    # to everything via admin auto-share), so nothing becomes orphaned. To pick a
    # different owner, transfer before deleting.
    #
    # Items handed to a group move too, even though the group owns them and
    # their owner_id is inert: inert to US, not to the database. It is a real
    # foreign key, so leaving it pointing at the row we are about to delete made
    # the whole deletion fail with a 500 — which is what happens to anyone who
    # ever gave a folder to a group. owner_group_id is untouched, so ownership
    # stays exactly where it was.
    db.query(VaultItem).filter(VaultItem.owner_id == target.id).update(
        {VaultItem.owner_id: admin.id}
    )
    db.query(VaultItemKey).filter(VaultItemKey.user_id == target.id).delete()
    db.query(VaultGroupMember).filter(VaultGroupMember.user_id == target.id).delete()
    db.query(VaultPendingShare).filter(VaultPendingShare.target_user_id == target.id).delete()
    db.query(EmailToken).filter(EmailToken.user_id == target.id).delete()
    db.query(VerificationCode).filter(VerificationCode.user_id == target.id).delete()
    # The registration that created the account (email, decision, dates) is
    # personal data of the person being erased, and while it stayed it also
    # blocked the same address from ever asking to register again.
    db.query(RegistrationRequest).filter(RegistrationRequest.email == target.email).delete(
        synchronize_session=False
    )
    keys = db.get(VaultUserKey, target.id)
    if keys:
        db.delete(keys)
    destroy_user_sessions(db, target.id)

    # GDPR erasure (art. 17): the audit trail keeps WHAT happened and WHEN — a
    # security record the installation keeps — but it must stop identifying the
    # erased person. Drop the author link on their own rows and scrub their email
    # out of any details left behind by earlier events (invite, deletion of
    # others). What remains is anonymous: action, timestamp, IP.
    anonymised = (
        db.query(AuditLog)
        .filter(AuditLog.user_id == target.id)
        .update({AuditLog.user_id: None}, synchronize_session=False)
    )
    anonymised += (
        db.query(AuditLog)
        .filter(AuditLog.details.contains(target.email, autoescape=True))
        .update(
            {AuditLog.details: func.replace(AuditLog.details, target.email, "<anonimizzato>")},
            synchronize_session=False,
        )
    )
    # The deletion record itself must not reintroduce the address it just erased.
    log_event(db, "user_deleted", admin.id, "user", target.id,
              f"role={target.role} audit_anonimizzati={anonymised}", request)
    db.delete(target)
    db.commit()
    return {"ok": True}


@router.post("/{user_id}/reset-password")
def force_reset(
    user_id: int,
    request: Request,
    admin: User = Depends(require_admin),
    db: DbSession = Depends(get_db),
):
    """Admin-forced reset. Never generates a password: creates a one-time
    reset link and emails it to the user. The link is never returned to the
    admin — who could otherwise open the account with it — so a failed
    delivery undoes the reset and says so.

    Il super-admin è escluso. Non perché un admin non possa comunque arrivarci —
    `transfer_superadmin` gli permette per scelta esplicita di prendersi il
    ruolo — ma per COME ci arriva. Un reset forzato sul super-admin manda un
    link per entrare in quell'account, e lascia dietro di sé una
    riga `password_reset_forced`, indistinguibile dalle decine che un admin
    genera legittimamente ogni mese. La strada che resta aperta passa invece da
    `superadmin_transferred`, che nel registro non si confonde con niente.

    Il super-admin che ha dimenticato la password non resta fuori: il
    forgot-password self-service funziona per lui come per tutti, e il reset del
    proprio account da qui è comunque permesso.
    """
    settings = get_settings()
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Utente non trovato.")
    if target.id != admin.id:
        _guard_superadmin(target, "reimpostato da un altro amministratore")
    token = new_token()
    db.add(
        EmailToken(
            user_id=target.id,
            token_hash=hash_token(token),
            purpose="reset",
            expires_at=utcnow() + timedelta(minutes=settings.reset_token_ttl_minutes),
            created_by_id=admin.id,
        )
    )
    try:
        send_password_reset(target.email, token, settings.reset_token_ttl_minutes)
    except EmailDeliveryError:
        db.rollback()
        raise HTTPException(
            status_code=502,
            detail="Invio dell'email non riuscito: il reset non è stato eseguito. Riprova tra poco.",
        )
    destroy_user_sessions(db, target.id)
    log_event(db, "password_reset_forced", admin.id, "user", target.id, "", request)
    db.commit()
    return {"ok": True}


@router.get("/{user_id}/public-key", response_model=PublicKeyOut)
def get_public_key(
    user_id: int,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    keys = db.get(VaultUserKey, user_id)
    if not keys:
        raise HTTPException(status_code=404, detail="Utente non ancora enrollato.")
    return PublicKeyOut(user_id=user_id, public_key=keys.public_key)


@router.get("/{user_id}/access", response_model=UserAccessOut)
def user_access(
    user_id: int,
    admin: User = Depends(require_admin),
    db: DbSession = Depends(get_db),
):
    """Which folders `user_id` can open, and why — for the admin's user panel.

    Permissions follow access.get_access exactly (owner, admin role, direct key,
    group key), computed in bulk instead of once per folder.

    Only ids and reasons leave the server: folder names are ciphertext, and the
    admin's browser decrypts the ones it can. Hidden folders the requesting
    admin cannot open are left out entirely — listing them would tell the admin
    that something private exists and who holds it, which is exactly what
    hiding is for.
    """
    target = db.get(User, user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Utente non trovato.")

    gids = user_group_ids(db, target.id)
    groups = (
        db.query(VaultGroup).filter(VaultGroup.id.in_(gids)).order_by(VaultGroup.name).all()
        if gids
        else []
    )

    folders = db.query(VaultItem).filter(VaultItem.item_type == ITEM_FOLDER).all()
    folder_ids = {f.id for f in folders}

    # `auto` keys are the admin role's reach, handed out by reconcile and purged
    # on demotion: the role already accounts for them, they are not a share.
    direct: dict[int, str] = {
        item_id: perm
        for item_id, perm in db.query(VaultItemKey.item_id, VaultItemKey.permission).filter(
            VaultItemKey.user_id == target.id, VaultItemKey.auto == False  # noqa: E712
        )
        if item_id in folder_ids
    }
    via_groups: dict[int, list[tuple[int, str]]] = {}
    if gids:
        for item_id, gid, perm in db.query(
            VaultItemGroupKey.item_id, VaultItemGroupKey.group_id, VaultItemGroupKey.permission
        ).filter(VaultItemGroupKey.group_id.in_(gids)):
            if item_id in folder_ids:
                via_groups.setdefault(item_id, []).append((gid, perm))
    owner_gids = {f.owner_group_id for f in folders if f.owner_group_id is not None}
    group_owners = (
        {g.id: g.created_by_id for g in db.query(VaultGroup).filter(VaultGroup.id.in_(owner_gids))}
        if owner_gids
        else {}
    )

    is_admin = target.role == ROLE_ADMIN
    out: list[UserFolderAccessOut] = []
    for f in folders:
        owner = (
            group_owners.get(f.owner_group_id) == target.id
            if f.owner_group_id is not None
            else f.owner_id == target.id
        )
        by_role = is_admin and not f.hidden
        perms = [direct[f.id]] if f.id in direct else []
        perms += [perm for _, perm in via_groups.get(f.id, [])]
        if not (owner or by_role or perms):
            continue
        if f.hidden and get_access(db, admin, f) is None:
            continue
        out.append(
            UserFolderAccessOut(
                item_id=f.id,
                permission=PERM_WRITE if owner or by_role or PERM_WRITE in perms else "read",
                owner=owner,
                admin=by_role and not owner,
                # The owner holds a key of their own on everything they own;
                # calling that a share would read as a second, revocable grant.
                direct=f.id in direct and not owner,
                group_ids=sorted({gid for gid, _ in via_groups.get(f.id, [])}),
            )
        )

    return UserAccessOut(
        user_id=target.id,
        role=target.role,
        groups=[UserAccessGroupOut(id=g.id, name=g.name) for g in groups],
        folders=out,
    )
