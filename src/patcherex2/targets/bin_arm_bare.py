from contextlib import AbstractContextManager

from patcherex2.components.allocation_manager.baremetal.raw import (
    BareMetalRawAllocationManager,
)
from patcherex2.components.binary_analyzer import BinaryAnalyzer
from patcherex2.components.binary_analyzer.angr import AngrAnalyzer
from patcherex2.components.image import ImageBackend
from patcherex2.components.image.raw import BareMetalRawImageBackend
from patcherex2.targets.arm_bare import ARM_BARE_RUNTIME
from patcherex2.targets.profiles import ARM_BARE
from patcherex2.targets.target import ComponentFactory, ImageProfile, TargetDefinition


def _raw_backend(binary_path: str) -> BareMetalRawImageBackend:
    raise ValueError("Raw ARM images require an image override: BareMetalRawImageConfig(...).build")


def _raw_analyzer(binary_path: str, image: ImageBackend) -> AbstractContextManager[AngrAnalyzer]:
    if not isinstance(image, BareMetalRawImageBackend):
        raise TypeError("Raw ARM analyzer requires BareMetalRawImageBackend")
    return AngrAnalyzer.load_binary(
        binary_path,
        angr_kwargs={
            "main_opts": {
                "backend": "blob",
                "arch": "ARMEL",
                "base_addr": image.image_base,
                "entry_point": image.image_base,
            },
            "auto_load_libs": False,
        },
        angr_cfg_kwargs={"normalize": True, "data_references": True},
    )


def _required_allocator(
    binary_analyzer: BinaryAnalyzer, image: BareMetalRawImageBackend
) -> BareMetalRawAllocationManager:
    raise ValueError("Supply a configured BareMetalRawAllocationManager using allocation_manager")


ARM_RAW_IMAGE = ImageProfile[BareMetalRawImageBackend](
    name="arm-raw",
    backend=ComponentFactory(
        role="image backend",
        default="raw",
        choices={"raw": _raw_backend},
    ),
    allocator=ComponentFactory(
        role="allocation manager",
        default="explicit",
        choices={"explicit": _required_allocator},
    ),
)

ARM_RAW_BARE = TargetDefinition(
    name="arm-raw-bare",
    architecture=ARM_BARE,
    image=ARM_RAW_IMAGE,
    analyzer=ComponentFactory(
        role="binary analyzer",
        default="angr",
        choices={"angr": _raw_analyzer},
    ),
    runtime=ARM_BARE_RUNTIME,
)
