"""JPEG helpers: scaling, raw screencap decoding, PNG input and ScreenshotMeta dimensions."""

from __future__ import annotations

import io
import struct

import pytest
from hypothesis import given
from hypothesis import strategies as st
from PIL import Image

from spare.phones.imaging import (
    ImageError,
    decode_screencap_raw,
    encode_jpeg,
    fit_size,
    png_to_jpeg,
    rgba_to_jpeg,
    screen_to_jpeg,
)


def raw_screencap(width: int, height: int, fmt: int = 1, pixel: bytes = b"\x10\x80\xf0\xff",
                  header: int = 16) -> bytes:
    head = struct.pack("<IIII", width, height, fmt, 0)[:header]
    return head + pixel * (width * height)


def decode(jpeg: bytes) -> Image.Image:
    image = Image.open(io.BytesIO(jpeg))
    assert image.format == "JPEG"
    return image


def test_raw_screencap_to_jpeg_scales_longest_side() -> None:
    jpeg = screen_to_jpeg(raw_screencap(1080, 2400), max_size=1024, quality=75)
    assert (jpeg.width, jpeg.height) == (461, 1024)
    assert (jpeg.source_width, jpeg.source_height) == (1080, 2400)
    assert decode(jpeg.data).size == (461, 1024)
    meta = jpeg.meta()
    assert (meta.width, meta.height, meta.screen_width, meta.screen_height) == (461, 1024, 1080, 2400)


def test_landscape_capture_keeps_orientation() -> None:
    jpeg = screen_to_jpeg(raw_screencap(240, 108), max_size=120, quality=60)
    assert (jpeg.width, jpeg.height) == (120, 54)


def test_small_image_is_not_upscaled() -> None:
    jpeg = screen_to_jpeg(raw_screencap(40, 80), max_size=1024, quality=75)
    assert (jpeg.width, jpeg.height) == (40, 80)


@pytest.mark.parametrize(
    ("fmt", "pixel", "rgb"),
    [(1, b"\xff\x00\x00\xff", (255, 0, 0)), (2, b"\x00\xff\x00\x00", (0, 255, 0)),
     (3, b"\x00\x00\xff", (0, 0, 255)), (5, b"\xff\x00\x00\xff", (0, 0, 255))],
)
def test_pixel_formats(fmt: int, pixel: bytes, rgb: tuple[int, int, int]) -> None:
    jpeg = screen_to_jpeg(raw_screencap(16, 16, fmt, pixel), max_size=64, quality=95)
    got = decode(jpeg.data).convert("RGB").getpixel((8, 8))
    assert all(abs(a - b) <= 8 for a, b in zip(got, rgb, strict=True))


def test_legacy_12_byte_header() -> None:
    image = decode_screencap_raw(raw_screencap(4, 2, header=12))
    assert image.size == (4, 2)


@pytest.mark.parametrize(
    "data",
    [b"", b"\x00" * 8, raw_screencap(4, 4)[:-1], raw_screencap(4, 4, fmt=4, pixel=b"\x00\x00"),
     struct.pack("<IIII", 0, 10, 1, 0), struct.pack("<IIII", 100_000, 100_000, 1, 0)],
)
def test_bad_raw_captures(data: bytes) -> None:
    with pytest.raises(ImageError):
        decode_screencap_raw(data)


def test_png_input() -> None:
    out = io.BytesIO()
    Image.new("RGBA", (300, 200), (1, 2, 3, 128)).save(out, format="PNG")
    jpeg = screen_to_jpeg(out.getvalue(), max_size=150, quality=70)
    assert (jpeg.width, jpeg.height, jpeg.source_width, jpeg.source_height) == (150, 100, 300, 200)
    with pytest.raises(ImageError):
        png_to_jpeg(b"\x89PNG\r\n\x1a\nbroken", max_size=10, quality=50)
    with pytest.raises(ImageError):
        png_to_jpeg(b"GIF89a", max_size=10, quality=50)


def test_rgba_helper_and_quality_bounds() -> None:
    jpeg = rgba_to_jpeg(b"\x00\x00\x00\xff" * 12, 3, 4, max_size=100, quality=50)
    assert (jpeg.width, jpeg.height) == (3, 4)
    with pytest.raises(ImageError):
        rgba_to_jpeg(b"\x00" * 5, 3, 4, max_size=100, quality=50)
    with pytest.raises(ValueError):
        encode_jpeg(Image.new("RGB", (2, 2)), max_size=10, quality=0)


def test_higher_quality_is_larger() -> None:
    image = Image.effect_noise((256, 256), 64).convert("RGB")
    low = encode_jpeg(image, max_size=256, quality=20)
    high = encode_jpeg(image, max_size=256, quality=90)
    assert len(high.data) > len(low.data)


def test_fit_size_validation() -> None:
    with pytest.raises(ValueError):
        fit_size(0, 10, 10)
    with pytest.raises(ValueError):
        fit_size(10, 10, 0)


@given(width=st.integers(1, 5000), height=st.integers(1, 5000), max_size=st.integers(1, 4096))
def test_fit_size_properties(width: int, height: int, max_size: int) -> None:
    w, h = fit_size(width, height, max_size)
    assert 1 <= w <= width and 1 <= h <= height
    assert max(w, h) <= max(max_size, 1) or (w, h) == (width, height)
    if max(width, height) <= max_size:
        assert (w, h) == (width, height)
    else:
        assert max(w, h) == max_size
        # aspect ratio preserved to within rounding of one pixel on the short side
        assert abs(w * height - h * width) <= max(width, height)
