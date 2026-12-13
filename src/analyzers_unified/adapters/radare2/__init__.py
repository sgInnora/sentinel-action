"""Radare2 adapter for the unified reverse engineering platform."""

from .adapter import Radare2Adapter
from .pool import R2Pool, get_pooled_r2
from .utils import check_radare2_installed


__all__ = ["Radare2Adapter", "R2Pool", "get_pooled_r2", "check_radare2_installed"]
