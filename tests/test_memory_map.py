from __future__ import annotations

import struct

import pytest

import pefile
from tests import _create_pe


def test_memory_mapped_image_includes_truncated_section():
    """A section whose SizeOfRawData overstates the file must still map.

    Only part of the section's raw data is present in the file (#381).
    The mapped image should contain the bytes that are there instead
    of skipping the section altogether.
    """
    raw_size = 0x200
    present = 0x100
    data = _create_pe(0x200, raw_size)
    pe = pefile.PE(data=data[: 0x400 + present])
    image = pe.get_memory_mapped_image()

    va = pe.sections[0].VirtualAddress
    assert image[va:va + present] == b"\xcc" * present


def _create_relocatable_pe():
    """Add one IMAGE_REL_BASED_HIGHLOW relocation, at RVA 0x1010, to a synthetic PE."""
    data = bytearray(_create_pe(0x200, 0x200))
    opt_offset = 64 + 4 + 20
    # IMAGE_DIRECTORY_ENTRY_BASERELOC (index 5): one block at RVA 0x1100
    struct.pack_into("<II", data, opt_offset + 0x60 + 5 * 8, 0x1100, 12)
    struct.pack_into("<IIHH", data, 0x400 + 0x100, 0x1000, 12, (3 << 12) | 0x010, 0)
    struct.pack_into("<I", data, 0x410, 0x00401234)
    return bytes(data)


@pytest.mark.parametrize("from_file", [False, True])
def test_memory_mapped_image_keeps_relocation(tmp_path, from_file):
    """Rebasing is permanent, and the PE object stays usable (#748)."""
    data = _create_relocatable_pe()
    if from_file:
        path = tmp_path / "relocatable.exe"
        path.write_bytes(data)
        pe = pefile.PE(str(path))
    else:
        pe = pefile.PE(data=data)

    image = pe.get_memory_mapped_image(ImageBase=0x500000)

    assert struct.unpack_from("<I", image, 0x1010) == (0x501234,)
    assert pe.OPTIONAL_HEADER.ImageBase == 0x500000
    assert pe.get_dword_at_rva(0x1010) == 0x501234
    assert pe.get_memory_mapped_image() == image
    assert pe.get_memory_mapped_image(ImageBase=0x500000) == image
    pe.close()
