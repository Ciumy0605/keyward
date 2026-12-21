"""Guard against SQL Server's ~2100 bound-parameter cap.

Any IN() built from a list the user can grow — every item in a vault, every
descendant of a folder, every item a group holds — crosses that cap sooner or
later, and SQL Server then refuses the whole statement rather than truncating
it. The failure is all-or-nothing and only shows up on real data, so every
query that feeds ids into an IN() runs through here.

900 leaves room for the other parameters a statement carries alongside the ids.
"""
from collections.abc import Callable, Iterable, Sequence
from typing import TypeVar

CHUNK_SIZE = 900

T = TypeVar("T")


def chunks(seq: Sequence[T], size: int = CHUNK_SIZE) -> Iterable[Sequence[T]]:
    for i in range(0, len(seq), size):
        yield seq[i : i + size]


def query_in(ids: Sequence[int], run: Callable[[Sequence[int]], Iterable[T]]) -> list[T]:
    """Run `run(chunk)` once per chunk and concatenate the rows."""
    out: list[T] = []
    for chunk in chunks(ids):
        out.extend(run(chunk))
    return out


def write_in(ids: Sequence[int], run: Callable[[Sequence[int]], int]) -> int:
    """Run a chunked UPDATE or DELETE, returning the total rows affected."""
    return sum(run(chunk) for chunk in chunks(ids))
