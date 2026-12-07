from typing import ClassVar, Protocol, runtime_checkable


@runtime_checkable
class ArchInfo(Protocol):
    """Instruction encodings, ELF identity, and jump limits for a target."""

    elf_arch: ClassVar[dict[str, str]]
    nop_bytes: ClassVar[bytes]
    jmp_asm: ClassVar[str]
    jmp_size: ClassVar[int]
    jmp_max_distance: ClassVar[int | None] = None
    call_asm: ClassVar[str]
    alignment: ClassVar[int]
    bits: ClassVar[int]
    is_variable_length_isa: ClassVar[bool]
    instr_size: ClassVar[int]
    pc_reg_names: ClassVar[frozenset[str]]
    save_context_asm: ClassVar[str]
    restore_context_asm: ClassVar[str]

    @property
    def nop_size(self) -> int:
        """Return the encoded size of one no-op instruction."""
        return len(self.nop_bytes)

    @classmethod
    def is_jump_reachable(cls, source_addr: int, target_addr: int) -> bool:
        if cls.jmp_max_distance is None:
            return True
        return abs(target_addr - source_addr) <= cls.jmp_max_distance


@runtime_checkable
class CArchInfo(ArchInfo, Protocol):
    """Calling conventions and register aliases used to generate C instruction patches."""

    cc: ClassVar[dict[str, tuple[str, ...]]]
    cc_float: ClassVar[dict[str, tuple[str, ...]]]
    callee_saved: ClassVar[dict[str, frozenset[str]]]
    callee_saved_float: ClassVar[dict[str, frozenset[str]]]
    subregisters: ClassVar[dict[str, dict[int, tuple[str, ...]]]]
    subregisters_float: ClassVar[dict[str, dict[int, tuple[str, ...]]]]
    float_types: ClassVar[dict[int, str]]

    @property
    def regs(self) -> frozenset[str]:
        """Return the full-width integer register names."""
        return frozenset(self.subregisters)

    @property
    def regs_float(self) -> frozenset[str]:
        """Return the full-width floating-point register names."""
        return frozenset(self.subregisters_float)
