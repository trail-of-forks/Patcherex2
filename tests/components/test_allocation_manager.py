import pytest
from pydantic import ValidationError

from patcherex2.components.allocation_manager import AllocationManager
from patcherex2.components.allocation_manager.baremetal import (
    BareMetalAddressSpace,
    FlashBlock,
    RamBlock,
)
from patcherex2.components.allocation_manager.baremetal.elf import BareMetalElfAllocationManager
from patcherex2.components.allocation_manager.block import (
    BlockStore,
    FileBlock,
    FiniteBlock,
    MappedBlock,
    MemoryBlock,
    MemoryFlag,
)
from patcherex2.components.allocation_manager.image import ImageDefinedAllocationManager
from tests.support.fakes import FakeBinaryAnalyzer, FakeImageBackend, make_bare_elf_image


def make_manager(image=None):
    if image is None:
        image = FakeImageBackend()
    return ImageDefinedAllocationManager(
        binary_analyzer=FakeBinaryAnalyzer(),
        image=image,
    )


def test_block_store_collects_block_types():
    store = BlockStore()
    assert FileBlock not in store
    assert len(store) == 0

    store.add(FileBlock(addr=1, size=1))
    store.add(FileBlock(addr=0, size=1))
    assert store[FileBlock] == (FileBlock(addr=0, size=2),)
    assert FileBlock in store
    assert list(store) == [FileBlock]
    assert len(store) == 1


def test_claiming_middle_of_mapped_block_preserves_all_address_offsets():
    manager = make_manager()
    original = MappedBlock(
        addr=0x1000, file_addr=0x40, load_addr=0x8000, size=12, flag=MemoryFlag.RX
    )
    manager.add_block(original)
    claimed = manager.allocate(4, flag=MemoryFlag.X, near_addr=0x1004, max_dist=0)
    before, middle, after = manager.blocks[MappedBlock]
    assert middle is claimed
    assert [
        (b.addr, b.file_addr, b.load_addr, b.size, b.is_free) for b in (before, middle, after)
    ] == [
        (0x1000, 0x40, 0x8000, 4, True),
        (0x1004, 0x44, 0x8004, 4, False),
        (0x1008, 0x48, 0x8008, 4, True),
    ]
    assert all(b.flag == MemoryFlag.RX for b in (before, middle, after))
    manager.free(claimed)
    assert manager.blocks[MappedBlock] == (original,)


@pytest.mark.parametrize(("offset", "size"), [(-1, 1), (0, 0), (1, 4), (4, 1)])
def test_subrange_rejects_invalid_extent(offset, size):
    block = MappedBlock(addr=0, file_addr=0, size=4)
    with pytest.raises(ValueError, match="Invalid subrange"):
        block.subrange(offset, size)


@pytest.mark.parametrize(
    "change",
    [{"file_addr": 3}, {"load_addr": 3}, {"addr": 3}, {"flag": MemoryFlag.R}, {"is_free": False}],
)
def test_mapped_coalesce_requires_all_addresses_permissions_and_free_state(change):
    left = MappedBlock(addr=0, file_addr=0, size=2)
    right = MappedBlock(**({"addr": 2, "file_addr": 2, "load_addr": 2, "size": 2} | change))
    assert not left.coalesce(right)
    assert left.size == 2


def test_store_replaces_by_identity_and_exposes_read_only_buckets():
    store = BlockStore()
    original = FileBlock(addr=2, size=2)
    store.add(original)
    with pytest.raises(ValueError, match="not registered"):
        store.replace(original.model_copy(), [])
    with pytest.raises(TypeError, match="FileBlock"):
        store.replace(original, [MemoryBlock(addr=2, size=1)])
    view = store[FileBlock]
    store.replace(original, [FileBlock(addr=3, size=1), FileBlock(addr=1, size=2)])
    assert view == (original,)
    assert tuple(store.values()) == ((FileBlock(addr=1, size=3),),)


def test_mapped_block_defaults_only_an_omitted_load_address():
    assert MappedBlock(addr=0x2000, size=1, file_addr=0).load_addr == 0x2000
    assert MappedBlock(addr=0x2000, size=1, file_addr=0, load_addr=0).load_addr == 0
    with pytest.raises(ValidationError, match="load_addr"):
        MappedBlock.model_validate({"addr": 0x2000, "size": 1, "file_addr": 0, "load_addr": None})


@pytest.mark.parametrize("block_type", [FileBlock, MemoryBlock])
def test_open_ended_block_requires_an_explicit_size(block_type):
    with pytest.raises(ValidationError):
        block_type(addr=0)
    block = block_type(addr=0, size=None)
    block.size = 1
    block.size = None
    assert block.size is None


@pytest.mark.parametrize("size", [0, -1, -2, "-1", -1.0, True])
@pytest.mark.parametrize("block_type", [FileBlock, MemoryBlock])
def test_invalid_extent_sizes_are_rejected(block_type, size):
    with pytest.raises(ValidationError):
        block_type(addr=0, size=size)
    block = block_type(addr=0, size=4)
    with pytest.raises(ValidationError):
        block.size = size
    assert block.size == 4


@pytest.mark.parametrize("block_type", [MappedBlock, FlashBlock, RamBlock])
def test_mapped_and_bare_metal_blocks_require_finite_sizes(block_type):
    fields = {"addr": 0, "file_addr": 0} if block_type is MappedBlock else {"addr": 0}
    with pytest.raises(ValidationError):
        block_type(**fields, size=None)
    block = block_type(**fields, size=4)
    with pytest.raises(ValidationError):
        block.size = None
    assert block.size == 4


@pytest.mark.parametrize("block_type", [FileBlock, MemoryBlock])
def test_coalescing_preserves_the_open_end(block_type):
    manager = make_manager()
    manager.add_block(block_type(addr=0, size=2))
    manager.add_block(block_type(addr=2, size=2))
    manager.add_block(block_type(addr=4, size=None))
    assert [(b.addr, b.size) for b in manager.blocks[block_type]] == [(0, 4), (4, None)]


@pytest.mark.parametrize(
    "left_type,right_type",
    [(FileBlock, MemoryBlock), (FlashBlock, RamBlock), (FiniteBlock, MappedBlock)],
)
@pytest.mark.parametrize("reverse", [False, True])
def test_different_block_types_cannot_merge_or_order(left_type, right_type, reverse):
    if reverse:
        left_type, right_type = right_type, left_type
    left = left_type(addr=0, size=4, **({"file_addr": 0} if left_type is MappedBlock else {}))
    right = right_type(addr=4, size=4, **({"file_addr": 4} if right_type is MappedBlock else {}))

    assert left.coalesce(right) is False
    assert (left.size, right.size) == (4, 4)
    assert left.__lt__(right) is NotImplemented
    with pytest.raises(TypeError):
        _ = left < right


def test_finalize_discards_an_entirely_freed_new_extent():
    manager = make_manager()
    manager.add_block(FileBlock(addr=0x2000, size=None))
    manager.add_block(MemoryBlock(addr=0x3000, size=None))
    block = manager.allocate(16, flag=MemoryFlag.RX)
    manager.free(block)
    manager.finalize()
    assert manager.new_mapped_blocks == []
    assert manager.blocks[MappedBlock] == ()


def test_open_end_allocation_honors_reachable_max_distance():
    image = FakeImageBackend()
    manager = make_manager(image)
    manager.add_block(FileBlock(addr=0x2000, size=None))
    manager.add_block(MemoryBlock(addr=0x3000, size=None))

    block = manager.allocate(
        0x20,
        flag=MemoryFlag.RX,
        near_addr=0x1000,
        max_dist=0x2000,
    )

    assert block.file_addr == 0x2000
    assert block.addr == 0x3000


@pytest.mark.parametrize(
    ("size", "options", "message"),
    [
        (0, {}, "(?s)size.*greater than 0"),
        (1, {"align": 0}, "(?s)align.*greater than 0"),
        (1, {"max_dist": -1}, "(?s)max_dist.*greater than or equal to 0"),
    ],
)
def test_invalid_allocation_request_is_rejected(size, options, message):
    manager = make_manager()

    with pytest.raises(ValueError, match=message):
        manager.allocate(size, **options)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("r", MemoryFlag.R),
        ("xR", MemoryFlag.RX),
        ("RWX", MemoryFlag.RWX),
    ],
)
def test_memory_flags_are_normalized(value, expected):
    assert MemoryFlag.parse(value) == expected


@pytest.mark.parametrize("flag", [MemoryFlag.RW, "rw"])
def test_add_free_space_accepts_enum_and_string_flags(flag):
    manager = make_manager()
    manager.add_free_space(0x1000, 4, flag)
    (block,) = manager.blocks[MappedBlock]
    assert block.flag == MemoryFlag.RW


def test_undefined_memory_flag_does_not_alias_execute():
    assert MemoryFlag.UNDEF == MemoryFlag(0)
    assert MemoryFlag.UNDEF != MemoryFlag.X


@pytest.mark.parametrize("value", ["", "read"])
def test_invalid_memory_flags_are_rejected(value):
    with pytest.raises(ValueError, match="Invalid memory flag"):
        MemoryFlag.parse(value)


def test_open_end_large_allocation_checks_later_validator_candidates():
    image = FakeImageBackend()
    manager = make_manager(image)
    manager.add_block(FileBlock(addr=0x2000, size=None))
    manager.add_block(MemoryBlock(addr=0x3000, size=None))

    block = manager.allocate(
        AllocationManager.CHUNK + 1,
        flag=MemoryFlag.RX,
        align=4,
        near_addr=0x1000,
        max_dist=0x3000,
        address_validator=lambda addr: addr == 0x4000,
    )

    assert block.file_addr == 0x3000
    assert block.addr == 0x4000
    assert manager.new_mapped_blocks[0].size == AllocationManager.CHUNK + 0x1001


def test_open_end_allocation_searches_near_distant_preference():
    image = FakeImageBackend()
    manager = make_manager(image)
    manager.add_block(FileBlock(addr=0x1000, size=None))
    manager.add_block(MemoryBlock(addr=0x2000, size=None))

    block = manager.allocate(
        4,
        flag=MemoryFlag.RX,
        align=4,
        near_addr=0x22000,
        max_dist=0,
        address_validator=lambda addr: addr == 0x22000,
    )

    assert block.file_addr == 0x21000
    assert block.addr == 0x22000


def test_open_end_allocation_falls_back_when_preferred_window_is_invalid():
    image = FakeImageBackend()
    manager = make_manager(image)
    manager.add_block(FileBlock(addr=0x1000, size=None))
    manager.add_block(MemoryBlock(addr=0x2000, size=None))

    block = manager.allocate(
        4,
        flag=MemoryFlag.RX,
        align=4,
        near_addr=0x100000,
        address_validator=lambda addr: addr == 0x2000,
    )

    assert block.file_addr == 0x1000
    assert block.addr == 0x2000


def test_open_end_allocation_handles_alignment_larger_than_search_window():
    image = FakeImageBackend()
    manager = make_manager(image)
    manager.add_block(FileBlock(addr=0, size=None))
    manager.add_block(MemoryBlock(addr=0, size=None))

    block = manager.allocate(
        1,
        flag=MemoryFlag.RX,
        align=0x30000,
        near_addr=0x18000,
        address_validator=lambda addr: addr == 0,
    )

    assert block.file_addr == 0
    assert block.addr == 0


def test_gap_allocation_appends_at_file_end_with_compatible_memory_address():
    image = FakeImageBackend(
        file_size=0x1234,
        minimum_address=lambda offset: offset + 0x1000,
    )
    manager = make_manager(image)
    manager.add_block(FileBlock(addr=0x1234, size=None))
    manager.add_block(MemoryBlock(addr=0x1000, size=0x5000))
    manager.add_block(MemoryBlock(addr=0x8000, size=None))

    block = manager.allocate(
        0x20,
        flag=MemoryFlag.RX,
        near_addr=0x1200,
        max_dist=0x2000,
    )

    assert block.file_addr == 0x1234
    assert block.addr == 0x2234
    assert block.addr - block.file_addr == 0x1000


def test_validator_without_near_address_can_use_finite_gap():
    image = FakeImageBackend(
        file_size=0x1000,
    )
    manager = make_manager(image)
    manager.add_block(FileBlock(addr=0x1000, size=None))
    manager.add_block(MemoryBlock(addr=0x2000, size=0x1000))
    manager.add_block(MemoryBlock(addr=0x30000, size=None))

    block = manager.allocate(
        4,
        flag=MemoryFlag.RX,
        align=4,
        address_validator=lambda addr: addr == 0x2000,
    )

    assert block.file_addr == 0x1000
    assert block.addr == 0x2000


def test_gap_allocation_checks_farther_candidate_after_validator_rejection():
    image = FakeImageBackend(
        file_size=0xF00,
    )
    manager = make_manager(image)
    manager.add_block(FileBlock(addr=0xF00, size=None))
    manager.add_block(MemoryBlock(addr=0x1000, size=0x3000))

    block = manager.allocate(
        0x20,
        flag=MemoryFlag.RX,
        align=4,
        near_addr=0x5000,
        address_validator=lambda addr: addr == 0x2F00,
    )

    assert block.file_addr == 0xF00
    assert block.addr == 0x2F00


def test_existing_mapped_block_checks_farther_validator_candidates():
    manager = make_manager()
    manager.add_block(
        MappedBlock(
            file_addr=0x1000,
            addr=0x1000,
            size=0x2000,
            is_free=True,
            flag=MemoryFlag.RX,
        )
    )

    block = manager.allocate(
        4,
        flag=MemoryFlag.RX,
        align=4,
        near_addr=0x4000,
        max_dist=0x1010,
        address_validator=lambda addr: addr == 0x2FF8,
    )

    assert block.file_addr == 0x2FF8
    assert block.addr == 0x2FF8
    assert manager.new_mapped_blocks == []


def test_open_end_allocation_rejects_unreachable_max_distance():
    image = FakeImageBackend()
    manager = make_manager(image)
    file_block = FileBlock(addr=0x2000, size=None)
    memory_block = MemoryBlock(addr=0x3000, size=None)
    manager.add_block(file_block)
    manager.add_block(memory_block)

    with pytest.raises(MemoryError, match="Insufficient memory"):
        manager.allocate(
            0x20,
            flag=MemoryFlag.RX,
            near_addr=0x1000,
            max_dist=0x1FFF,
        )

    assert file_block.addr == 0x2000
    assert memory_block.addr == 0x3000


def test_aligned_allocation_can_be_freed_and_reused_at_its_original_address():
    manager = make_manager()
    manager.add_block(
        MappedBlock(
            file_addr=0x100,
            addr=0x1002,
            size=0x20,
            is_free=True,
            flag=MemoryFlag.RWX,
        )
    )

    first = manager.allocate(
        0x10,
        flag=MemoryFlag.RX,
        align=4,
    )
    assert first.addr == 0x1004
    assert first.size == 0x10
    assert first.flag == MemoryFlag.RWX

    manager.free(first)
    assert len(manager.blocks[MappedBlock]) == 1
    restored = manager.blocks[MappedBlock][0]
    assert restored.file_addr == 0x100
    assert restored.addr == 0x1002
    assert restored.size == 0x20
    assert restored.is_free
    assert restored.flag == MemoryFlag.RWX

    second = manager.allocate(
        0x12,
        flag=MemoryFlag.RX,
        align=4,
    )
    assert second.addr == first.addr
    assert second.size == 0x12


def test_allocated_block_adjacent_to_occupied_block_remains_tracked():
    manager = make_manager()
    occupied = MappedBlock(
        file_addr=0x100,
        addr=0x1000,
        size=0x10,
        is_free=False,
        flag=MemoryFlag.RX,
    )
    manager.add_block(occupied)
    manager.add_block(
        MappedBlock(
            file_addr=0x110,
            addr=0x1010,
            size=0x20,
            is_free=True,
            flag=MemoryFlag.RX,
        )
    )

    allocated = manager.allocate(0x10, flag=MemoryFlag.RX)

    assert allocated in manager.blocks[MappedBlock]
    assert occupied.size == 0x10

    manager.free(allocated)
    assert manager.blocks[MappedBlock] == (occupied, allocated)
    assert allocated.file_addr == 0x110
    assert allocated.addr == 0x1010
    assert allocated.size == 0x20
    assert allocated.is_free


def test_failed_aligned_allocation_does_not_advance_open_end():
    image = FakeImageBackend()
    manager = make_manager(image)
    file_block = FileBlock(addr=0x2003, size=None)
    memory_block = MemoryBlock(addr=0x3000, size=None)
    manager.add_block(file_block)
    manager.add_block(memory_block)

    with pytest.raises(MemoryError, match="Insufficient memory"):
        manager.allocate(
            1,
            flag=MemoryFlag.RX,
            align=4,
            near_addr=0x3003,
            max_dist=0,
        )

    assert file_block.addr == 0x2003
    assert memory_block.addr == 0x3000
    assert manager.new_mapped_blocks == []


def test_custom_allocator_preserves_rw_load_address():
    manager = BareMetalElfAllocationManager(
        FakeBinaryAnalyzer(),
        make_bare_elf_image(0x1000, 0x1000),
        address_space=BareMetalAddressSpace(unused_flash=(), unused_ram=()),
    )
    manager.add_block(FlashBlock(addr=0x2000, size=0x10000))
    manager.add_block(RamBlock(addr=0x4000, size=0x10000))

    block = manager.allocate(
        0x20,
        flag=MemoryFlag.RW,
        align=4,
        near_addr=0x3000,
        max_dist=0x1000,
        address_validator=lambda addr: addr == 0x4000,
    )

    assert block.file_addr == 0x1000
    assert block.addr == 0x4000
    assert block.load_addr == 0x2000
    assert manager.new_mapped_blocks[0].load_addr == 0x2000

    manager.free(block)
    assert len(manager.blocks[MappedBlock]) == 1
    restored = manager.blocks[MappedBlock][0]
    assert restored.addr == 0x4000
    assert restored.load_addr == 0x2000
    assert restored.size == 0x20


def test_custom_allocator_rejects_allocation_outside_finite_flash_ranges():
    manager = BareMetalElfAllocationManager(
        FakeBinaryAnalyzer(),
        make_bare_elf_image(0x1000, 0x1000),
        address_space=BareMetalAddressSpace(unused_flash=(), unused_ram=()),
    )
    (file_block,) = manager.blocks[FileBlock]
    flash_block = FlashBlock(addr=0x2000, size=0x10000)
    manager.add_block(flash_block)

    with pytest.raises(MemoryError, match="Insufficient memory"):
        manager.allocate(
            4,
            flag=MemoryFlag.RX,
            align=4,
            near_addr=0x12000,
            max_dist=0,
            address_validator=lambda addr: addr == 0x12000,
        )

    assert file_block.addr == 0x1000
    assert flash_block.addr == 0x2000
    assert manager.new_mapped_blocks == []


def test_custom_allocator_sizes_region_for_large_request():
    manager = BareMetalElfAllocationManager(
        FakeBinaryAnalyzer(),
        make_bare_elf_image(0x1000, 0x1000),
        address_space=BareMetalAddressSpace(unused_flash=(), unused_ram=()),
    )
    (file_block,) = manager.blocks[FileBlock]
    flash_block = FlashBlock(addr=0x2000, size=0x20000)
    manager.add_block(flash_block)

    block = manager.allocate(
        AllocationManager.CHUNK + 1,
        flag=MemoryFlag.RX,
    )

    assert block.size == AllocationManager.CHUNK + 1
    assert manager.new_mapped_blocks[0].size == block.size
    assert file_block.addr == 0x1000 + block.size
    assert flash_block not in manager.blocks[FlashBlock]
    remaining_flash = manager.blocks[FlashBlock][0]
    assert remaining_flash.addr == 0x2000 + block.size
    assert remaining_flash.addr + remaining_flash.size == 0x22000


def test_finalize_trims_extents_across_coalesced_free_blocks():
    image = FakeImageBackend()
    manager = make_manager(image)
    manager.add_block(FileBlock(addr=0, size=None))
    manager.add_block(MemoryBlock(addr=0, size=None))

    first = manager.allocate(0x10, flag=MemoryFlag.RX)
    second = manager.allocate(
        0x10,
        flag=MemoryFlag.RX,
        align=0x10,
        near_addr=0x11000,
        max_dist=0,
        address_validator=lambda addr: addr == 0x11000,
    )
    assert first.addr == 0
    assert second.addr == 0x11000

    manager.finalize()

    assert [block.size for block in manager.new_mapped_blocks] == [0x10, 0x1010]
    assert image.file_size == 0x11010
