"""Encrypted-content storage backend.

Large item content (file attachments, note bodies) can live in the DB
(default), in Azure Blob Storage when AZURE_STORAGE_CONNECTION_STRING is set,
or in a local directory when LOCAL_STORAGE_DIR is set (on-premises hosting).
Only ciphertext produced client-side is ever stored — the server never sees
plaintext, so the blob is opaque encrypted bytes.

The local directory uses the SAME names as the blob container
(`item-<id>/v<version>.enc`), so moving off Azure is a plain copy of the
container into the directory: the rows in the DB do not change.

The DB column `content_ciphertext` holds either the ciphertext (blob disabled)
or the blob name (blob enabled), with the boolean flag `content_in_blob`.
"""
import logging
import shutil
import threading
from pathlib import Path

from .config import get_settings

logger = logging.getLogger("vault.storage")

_client_lock = threading.Lock()
_container_client = None
_container_ready = False


def blob_enabled() -> bool:
    s = get_settings()
    return bool(s.local_storage_dir or s.azure_storage_connection_string)


def _local_root() -> Path | None:
    d = get_settings().local_storage_dir
    return Path(d).resolve() if d else None


def _local_path(root: Path, blob_name: str) -> Path:
    # Names are server-generated, but they are read back from the DB: refuse
    # anything that would resolve outside the storage directory.
    path = (root / blob_name).resolve()
    if not path.is_relative_to(root):
        raise ValueError(f"blob name outside storage dir: {blob_name!r}")
    return path


def _container():
    global _container_client, _container_ready
    with _client_lock:
        if _container_client is None:
            from azure.storage.blob import BlobServiceClient  # lazy import

            settings = get_settings()
            svc = BlobServiceClient.from_connection_string(
                settings.azure_storage_connection_string
            )
            _container_client = svc.get_container_client(settings.blob_container)
        if not _container_ready:
            try:
                _container_client.create_container()
            except Exception:  # noqa: BLE001 — already exists / race
                pass
            _container_ready = True
        return _container_client


def put_content(item_id: int, version: int, ciphertext: str) -> str:
    """Upload ciphertext, returning the blob name to store in the DB."""
    name = f"item-{item_id}/v{version}.enc"
    root = _local_root()
    if root is not None:
        path = _local_path(root, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        # Write-then-rename: a crash mid-write never leaves a truncated file
        # under the name the DB points at.
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(ciphertext.encode("utf-8"))
        tmp.replace(path)
        return name
    _container().upload_blob(name, ciphertext.encode("utf-8"), overwrite=True)
    return name


def get_content(blob_name: str) -> str:
    root = _local_root()
    if root is not None:
        return _local_path(root, blob_name).read_bytes().decode("utf-8")
    data = _container().download_blob(blob_name).readall()
    return data.decode("utf-8")


def delete_prefix(item_id: int) -> None:
    """Best-effort removal of every blob version for an item."""
    if not blob_enabled():
        return
    try:
        root = _local_root()
        if root is not None:
            shutil.rmtree(_local_path(root, f"item-{item_id}"), ignore_errors=True)
            return
        container = _container()
        for blob in container.list_blobs(name_starts_with=f"item-{item_id}/"):
            container.delete_blob(blob.name)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Blob cleanup failed for item %s: %s", item_id, exc)
