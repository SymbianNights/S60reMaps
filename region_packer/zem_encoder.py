"""Smart2Go ZEM encoding from an injected native Terrarium XYZ PNG source."""
import io
import math
import struct
import zlib

from PIL import Image


def encode_zem(z, x, y, png_source, check=lambda: None):
    """Return one 65x65 ZEM. png_source(z, tx, ty) returns bytes; check raises to stop."""
    n = 1 << z
    images = {}
    heights = []
    # Smart2Go rows run south to north. XYZ pixel rows run north to south.
    # Both grid endpoints are included so adjacent grids share their seam.
    for j in range(65):
        check()
        lat = (y + j / 64) * 360 / n - 90
        r = math.radians(max(-85.0511, min(85.0511, lat)))
        v = int((1 - math.log(math.tan(r) + 1 / math.cos(r)) / math.pi) * 128 * n)
        ty, py = divmod(v, 256)
        for i in range(65):
            tx, px = divmod((256 * x + 4 * i) % (256 * n), 256)
            if (tx, ty) not in images:
                check()
                data = png_source(z, tx, ty)
                check()
                with Image.open(io.BytesIO(data)) as im:
                    if im.format != 'PNG' or im.size != (256, 256):
                        raise ValueError('Expected a 256x256 Terrarium PNG')
                    images[tx, ty] = im.convert('RGB')
            red, green, blue = images[tx, ty].getpixel((px, py))
            elevation = round(red * 256 + green + blue / 256 - 32768)
            heights.append(max(0, min(9000, elevation)))
    check()
    raw = struct.pack('<4225h', *heights)
    packed = zlib.compress(raw, 6)
    return b'ZEM\0' + bytes(16) + struct.pack('<HHII', 65, 65, len(packed), len(raw)) + packed
