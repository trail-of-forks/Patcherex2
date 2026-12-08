from patcherex2.components.allocation_manager.baremetal.elf import (
    BareMetalElfAllocationManager,
)
from patcherex2.components.binary_analyzer import BinaryAnalyzer
from patcherex2.components.image.bare_elf import BareMetalElfImageBackend
from patcherex2.targets.arm_bare import ARM_BARE_RUNTIME
from patcherex2.targets.profiles import (
    ARM_BARE,
    standard_analyzer_factory,
)
from patcherex2.targets.target import ComponentFactory, ImageProfile, TargetDefinition


def _elf_bare_backend(binary_path: str) -> BareMetalElfImageBackend:
    return BareMetalElfImageBackend(binary_path)


def _required_allocator(
    binary_analyzer: BinaryAnalyzer, image: BareMetalElfImageBackend
) -> BareMetalElfAllocationManager:
    raise ValueError("Supply a configured BareMetalElfAllocationManager using allocation_manager")


ARM_BARE_ELF_IMAGE = ImageProfile[BareMetalElfImageBackend](
    name="arm-bare-elf",
    backend=ComponentFactory(
        role="image backend",
        default="elf",
        choices={"elf": _elf_bare_backend},
    ),
    allocator=ComponentFactory(
        role="allocation manager",
        default="explicit",
        choices={"explicit": _required_allocator},
    ),
)

ARM_ELF_BARE = TargetDefinition(
    name="arm-elf-bare",
    architecture=ARM_BARE,
    image=ARM_BARE_ELF_IMAGE,
    analyzer=standard_analyzer_factory(),
    runtime=ARM_BARE_RUNTIME,
)
