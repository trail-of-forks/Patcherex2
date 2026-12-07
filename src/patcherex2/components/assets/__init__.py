from pathlib import Path
from typing import Protocol, final

from patcherex2.components.assets.assets import Assets


class AssetResolver(Protocol):
    """Locate a toolchain directory by asset name."""

    def resolve(self, name: str) -> Path: ...


@final
class DownloadingAssetResolver:
    """Download a missing toolchain and return its local directory."""

    def resolve(self, name: str) -> Path:
        return Path(Assets(name).path)


DEFAULT_ASSET_RESOLVER = DownloadingAssetResolver()
