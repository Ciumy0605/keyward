from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session as DbSession

from ..audit import log_event
from ..database import get_db
from .. import verification
from ..deps import get_current_user
from ..models import (
    User,
    VaultGroupMember,
    VaultItem,
    VaultItemKey,
    VaultPendingShare,
    VaultUserKey,
)
from ..schemas import EnrollRequest, MyKeysOut, RecoveryRestoreRequest, RecoverySetRequest

router = APIRouter(prefix="/api/vault/keys", tags=["vault-keys"])


@router.get("/me", response_model=MyKeysOut)
def my_keys(user: User = Depends(get_current_user), db: DbSession = Depends(get_db)):
    keys = db.get(VaultUserKey, user.id)
    if not keys:
        return MyKeysOut(enrolled=False, needs_reenroll=user.needs_reenroll)
    return MyKeysOut(
        enrolled=True,
        needs_reenroll=user.needs_reenroll,
        public_key=keys.public_key,
        encrypted_private_key=keys.encrypted_private_key,
        kdf=keys.kdf,
        kdf_iterations=keys.kdf_iterations,
        has_recovery=keys.recovery_private_key is not None,
        recovery_private_key=keys.recovery_private_key if user.needs_reenroll else None,
    )


@router.post("/enroll", response_model=MyKeysOut)
def enroll(
    request: Request,
    body: EnrollRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """First enroll, or re-enroll after a password reset.

    Re-enroll invalidates every wrapped key of the user: item grants become
    pending shares (re-fulfilled by other clients holding the item-keys) and
    group memberships go back to pending. Items nobody else had a key for are
    lost — accepted by design, since admin auto-share makes it unreachable in
    practice. Hidden items are exactly that case (nobody else holds their key,
    and only their owner — this user, now keyless — may hand it over), so they
    get no pending share: they read as lost, not as "arriving". The recovery
    code, through /restore, is what keeps them.
    """
    existing = db.get(VaultUserKey, user.id)
    if existing is not None:
        if not user.needs_reenroll:
            raise HTTPException(
                status_code=409,
                detail="Chiavi già presenti: il re-enroll è consentito solo dopo un reset password.",
            )
        # Convert direct item grants to pending shares (preserving permission).
        grants = db.query(VaultItemKey).filter(VaultItemKey.user_id == user.id).all()
        hidden = {
            r[0]
            for r in db.query(VaultItem.id).filter(
                VaultItem.id.in_(db.query(VaultItemKey.item_id).filter(VaultItemKey.user_id == user.id)),
                VaultItem.hidden == True,  # noqa: E712
            )
        }
        for grant in grants:
            if grant.item_id in hidden:
                continue
            already = (
                db.query(VaultPendingShare)
                .filter(
                    VaultPendingShare.item_id == grant.item_id,
                    VaultPendingShare.target_user_id == user.id,
                )
                .first()
            )
            if not already:
                db.add(
                    VaultPendingShare(
                        item_id=grant.item_id,
                        target_user_id=user.id,
                        permission=grant.permission,
                        created_by_id=user.id,
                    )
                )
        db.query(VaultItemKey).filter(VaultItemKey.user_id == user.id).delete()
        # Group memberships back to pending: another member must re-wrap.
        db.query(VaultGroupMember).filter(VaultGroupMember.user_id == user.id).update(
            {VaultGroupMember.wrapped_group_private_key: None}
        )
        db.delete(existing)
        db.flush()
        log_event(db, "vault_reenrolled", user.id, "user", user.id, request=request)
    else:
        log_event(db, "vault_enrolled", user.id, "user", user.id, request=request)

    db.add(
        VaultUserKey(
            user_id=user.id,
            public_key=body.public_key,
            encrypted_private_key=body.encrypted_private_key,
            kdf=body.kdf,
            kdf_iterations=body.kdf_iterations,
        )
    )
    user.needs_reenroll = False
    db.commit()
    return my_keys(user=user, db=db)


@router.post("/recovery", response_model=MyKeysOut)
def set_recovery(
    request: Request,
    body: RecoverySetRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """Store (or replace) the private key encrypted under the recovery code.

    The code never reaches the server: the client generates it, encrypts the
    private key with it exactly as with the password, and shows it to the user
    once. A new code replaces the old one, which stops working.

    Replacing an existing copy also needs a code from the user's mailbox:
    with the password alone, a thief could swap in a code only they know and
    leave the owner unable to recover after a reset. The first copy (made
    automatically at the first unlock) needs none."""
    keys = db.get(VaultUserKey, user.id)
    if keys is None or user.needs_reenroll:
        raise HTTPException(status_code=409, detail="Sblocca prima il vault.")
    if keys.recovery_private_key is not None:
        verification.consume_code(db, user, verification.RECOVERY_CODE, body.email_code)
    keys.recovery_private_key = body.recovery_private_key
    log_event(db, "vault_recovery_set", user.id, "user", user.id, request=request)
    db.commit()
    return my_keys(user=user, db=db)


@router.post("/restore", response_model=MyKeysOut)
def restore_with_recovery(
    request: Request,
    body: RecoveryRestoreRequest,
    user: User = Depends(get_current_user),
    db: DbSession = Depends(get_db),
):
    """After a password reset: keep the SAME keypair instead of re-enrolling.

    The client opened the recovery copy with the code and re-encrypted the
    private key with the new password; nothing else changes, so every wrap —
    hidden items, group keys — stays valid. Only possible while a reset is
    pending and a recovery copy exists; the server cannot check the new blob
    (it never sees a key), and a client that sent garbage could only lock out
    its own user, as a re-enroll would."""
    keys = db.get(VaultUserKey, user.id)
    if keys is None or not user.needs_reenroll or keys.recovery_private_key is None:
        raise HTTPException(status_code=409, detail="Nessun recupero possibile per questo account.")
    keys.encrypted_private_key = body.encrypted_private_key
    keys.kdf = body.kdf
    keys.kdf_iterations = body.kdf_iterations
    user.needs_reenroll = False
    log_event(db, "vault_recovered", user.id, "user", user.id, request=request)
    db.commit()
    return my_keys(user=user, db=db)
