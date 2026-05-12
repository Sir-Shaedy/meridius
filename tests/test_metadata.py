from meridius.scanner import strip_metadata


def test_strip_metadata_odd_marker_offset_does_not_crash():
    bytecode = bytes.fromhex("60") + bytes.fromhex("a2646970667358")
    assert strip_metadata(bytecode) == b"\x60"
