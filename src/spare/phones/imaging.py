"""Screen image helpers shared by the adb phone and the simulated screen (Pillow only).

Everything ends as a JPEG whose longest side is at most ``max_size`` (never upscaled), together with the
dimensions a :class:`~spare.protocol.leases.ScreenshotMeta` needs: the JPEG size and the size of the source
capture, which is the phone's screen in its current orientation (tap coordinates are in that space).
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass

from PIL import Image, UnidentifiedImageError

from ..protocol.leases import ScreenshotMeta

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_SOURCE_PIXELS = 8192 * 8192  # far above any phone screen; guards against hostile headers

# android::PixelFormat values written by `screencap` (raw mode): (bytes per pixel, Pillow mode, rawmode).
_SCREENCAP_FORMATS: dict[int, tuple[int, str, str]] = {
    1: (4, "RGBA", "RGBA"),  # PIXEL_FORMAT_RGBA_8888
    2: (4, "RGB", "RGBX"),  # PIXEL_FORMAT_RGBX_8888
    3: (3, "RGB", "RGB"),  # PIXEL_FORMAT_RGB_888
    5: (4, "RGBA", "BGRA"),  # PIXEL_FORMAT_BGRA_8888
}


class ImageError(ValueError):
    """The input is not a decodable screen image."""


@dataclass(frozen=True)
class JpegImage:
    """An encoded JPEG plus its size and the size of the source it was scaled from."""

    data: bytes
    width: int
    height: int
    source_width: int
    source_height: int

    def meta(self) -> ScreenshotMeta:
        """Screenshot metadata: the JPEG size and the source (screen) size for coordinate mapping."""
        return ScreenshotMeta(width=self.width, height=self.height, screen_width=self.source_width,
                              screen_height=self.source_height)


def fit_size(width: int, height: int, max_size: int) -> tuple[int, int]:
    """Scale ``(width, height)`` so the longest side is at most ``max_size``, keeping the aspect ratio.

    Never upscales; each side is rounded to the nearest pixel and is at least 1."""
    if width <= 0 or height <= 0:
        raise ValueError("width and height must be positive")
    if max_size <= 0:
        raise ValueError("max_size must be positive")
    longest = max(width, height)
    if longest <= max_size:
        return width, height
    # Integer rounding of side * max_size / longest (exact, no float drift).
    scaled_w = max(1, (2 * width * max_size + longest) // (2 * longest))
    scaled_h = max(1, (2 * height * max_size + longest) // (2 * longest))
    return scaled_w, scaled_h


def encode_jpeg(image: Image.Image, *, max_size: int, quality: int) -> JpegImage:
    """Scale ``image`` to fit ``max_size`` and encode it as a baseline JPEG (alpha is dropped)."""
    if not 1 <= quality <= 95:
        raise ValueError("quality must be within 1..95")
    source_w, source_h = image.size
    target = fit_size(source_w, source_h, max_size)
    rgb = image if image.mode == "RGB" else image.convert("RGB")
    if target != (source_w, source_h):
        rgb = rgb.resize(target, Image.Resampling.BILINEAR, reducing_gap=2.0)
    out = io.BytesIO()
    rgb.save(out, format="JPEG", quality=quality, optimize=False)
    return JpegImage(data=out.getvalue(), width=target[0], height=target[1], source_width=source_w,
                     source_height=source_h)


def rgba_to_jpeg(pixels: bytes, width: int, height: int, *, max_size: int, quality: int) -> JpegImage:
    """Encode tightly packed RGBA_8888 pixels (``width * height * 4`` bytes)."""
    _check_dimensions(width, height)
    if len(pixels) != width * height * 4:
        raise ImageError(f"expected {width * height * 4} RGBA bytes, got {len(pixels)}")
    return encode_jpeg(Image.frombuffer("RGBA", (width, height), pixels, "raw", "RGBA", 0, 1),
                       max_size=max_size, quality=quality)


def png_to_jpeg(data: bytes, *, max_size: int, quality: int) -> JpegImage:
    """Decode a PNG and re-encode it as JPEG."""
    if not data.startswith(PNG_SIGNATURE):
        raise ImageError("not a PNG")
    try:
        with Image.open(io.BytesIO(data), formats=["PNG"]) as image:
            _check_dimensions(*image.size)
            image.load()
            return encode_jpeg(image, max_size=max_size, quality=quality)
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise ImageError(f"cannot decode PNG: {exc}") from exc


def jpeg_to_jpeg(data: bytes, *, max_size: int, quality: int) -> JpegImage:
    """Decode a JPEG and encode it again (to make it smaller: a lower quality, or a smaller ``max_size``)."""
    try:
        with Image.open(io.BytesIO(data), formats=["JPEG"]) as image:
            _check_dimensions(*image.size)
            image.load()
            return encode_jpeg(image, max_size=max_size, quality=quality)
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise ImageError(f"cannot decode JPEG: {exc}") from exc


def decode_screencap_raw(data: bytes) -> Image.Image:
    """Decode ``adb exec-out screencap`` raw output.

    The header is ``u32 width, u32 height, u32 format`` plus ``u32 dataspace`` on Android 9 and later, all
    little-endian, followed by tightly packed pixels. The header length is inferred from the payload size.
    """
    if len(data) < 12:
        raise ImageError("screencap output is shorter than its header")
    width, height, pixel_format = struct.unpack_from("<III", data, 0)
    _check_dimensions(width, height)
    if pixel_format not in _SCREENCAP_FORMATS:
        raise ImageError(f"unsupported screencap pixel format {pixel_format}")
    bpp, mode, rawmode = _SCREENCAP_FORMATS[pixel_format]
    payload = width * height * bpp
    for header in (16, 12):
        if len(data) == header + payload:
            return Image.frombuffer(mode, (width, height), data[header:], "raw", rawmode, 0, 1)
    raise ImageError(f"screencap size {len(data)} does not match {width}x{height} format {pixel_format}")


def screen_to_jpeg(data: bytes, *, max_size: int, quality: int) -> JpegImage:
    """Encode a screen capture that is either PNG (``screencap -p``) or raw ``screencap`` output."""
    if data.startswith(PNG_SIGNATURE):
        return png_to_jpeg(data, max_size=max_size, quality=quality)
    return encode_jpeg(decode_screencap_raw(data), max_size=max_size, quality=quality)


def _check_dimensions(width: int, height: int) -> None:
    if width <= 0 or height <= 0 or width * height > MAX_SOURCE_PIXELS:
        raise ImageError(f"implausible image size {width}x{height}")
