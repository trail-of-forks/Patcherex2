from typing import Annotated, Self

from pydantic import BeforeValidator, NonNegativeInt

from patcherex2.components.load_model import ArmBareMetalLoadModel
from patcherex2.models import FrozenPatcherexModel
from patcherex2.targets.target import ComponentFactory, RuntimeProfile

type NonNegativeAddress = NonNegativeInt
type InsertPoints = Annotated[tuple[NonNegativeAddress, ...], BeforeValidator(tuple)]


class ArmBareMetalRuntimeConfig(FrozenPatcherexModel):
    """Runtime initialization points for an ARM bare-metal image."""

    insert_points: InsertPoints = ()

    def build(self: Self) -> ArmBareMetalLoadModel:
        """Construct the runtime policy from validated initialization points."""
        return ArmBareMetalLoadModel(self.insert_points)


def _arm_bare_load_model() -> ArmBareMetalLoadModel:
    return ArmBareMetalLoadModel(())


ARM_BARE_RUNTIME = RuntimeProfile(
    name="arm-bare",
    load_model=ComponentFactory(
        role="load model",
        default="bare_metal",
        choices={"bare_metal": _arm_bare_load_model},
    ),
)
