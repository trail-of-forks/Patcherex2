from __future__ import annotations

from abc import ABC, abstractmethod
from typing import final


class Target(ABC):
    target_classes = []

    def __init__(self, p, binary_path):
        self.binary_path = binary_path
        self.p = p

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        # dedup so importlib.reload doesn't double-register
        if cls not in cls.target_classes:
            cls.target_classes.append(cls)

    @staticmethod
    @abstractmethod
    def detect_target(binary_path: str) -> bool:
        """Return whether this target should be selected automatically for the binary."""

    @classmethod
    @final
    def detect(cls, p, binary_path: str) -> Target:
        """Construct the first registered target that recognizes the binary."""
        for target_class in cls.target_classes:
            if target_class.detect_target(binary_path):
                return target_class(p, binary_path)
        raise ValueError(f"Unknown target for binary {binary_path!r}")

    def get_component(self, component_type, component_name, component_opts=None):
        if component_opts is None:
            component_opts = {}
        return getattr(self, f"get_{component_type}")(component_name, **component_opts)
