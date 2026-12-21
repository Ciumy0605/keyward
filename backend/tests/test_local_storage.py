"""LOCAL_STORAGE_DIR: the on-premises stand-in for Azure Blob (see storage.py)."""
import pytest

from app import storage
from app.config import get_settings


@pytest.fixture
def local_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "local_storage_dir", str(tmp_path))
    return tmp_path


def test_round_trip_uses_blob_names(local_dir):
    assert storage.blob_enabled()
    name = storage.put_content(7, 3, "ciphertext-v3")
    # Same name the Azure container uses: a copied container works as is.
    assert name == "item-7/v3.enc"
    assert (local_dir / "item-7" / "v3.enc").read_text() == "ciphertext-v3"
    assert storage.get_content(name) == "ciphertext-v3"
    # Overwrite leaves no temp file behind.
    storage.put_content(7, 3, "again")
    assert sorted(p.name for p in (local_dir / "item-7").iterdir()) == ["v3.enc"]


def test_delete_prefix_removes_every_version(local_dir):
    storage.put_content(8, 1, "a")
    storage.put_content(8, 2, "b")
    storage.put_content(9, 1, "keep")
    storage.delete_prefix(8)
    assert not (local_dir / "item-8").exists()
    assert storage.get_content("item-9/v1.enc") == "keep"


def test_name_outside_dir_is_refused(local_dir):
    with pytest.raises(ValueError):
        storage.get_content("../outside.enc")
