"""vibclip 公共接口。"""

from .core import BLOCK_SIZE, FRAGMENT_SIZE, KEY_SIZE, MAX_BLOCKS, cut, issue, read

__all__ = ["issue", "cut", "read", "BLOCK_SIZE", "FRAGMENT_SIZE", "KEY_SIZE", "MAX_BLOCKS"]
__version__ = "1.0.0"
