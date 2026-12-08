from __future__ import annotations

from abc import abstractmethod
from typing import TYPE_CHECKING, Protocol, Self

if TYPE_CHECKING:
    from patcherex2.session import PatchSession


class Patch(Protocol):
    """Operation that can modify a configured PatchSession instance."""

    @abstractmethod
    def apply(self: Self, p: PatchSession) -> None:
        """Apply this patch to ``p``."""
        ...
