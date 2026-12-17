python3 - <<'PY'
import re
import ast
import struct

# Extract the desired_output string from the C source.
source = open("cimg.c").read()
match = re.search(
    r'char desired_output\[\]\s*=\s*("(?:\\.|[^"\\])*")\s*;',
    source
)
assert match, "Could not find desired_output in cimg.c"

target = ast.literal_eval(match.group(1)).encode("latin1")

# Extract each 24-byte ANSI terminal pixel.
pattern = rb'\x1b\[38;2;(\d{3});(\d{3});(\d{3})m(.)\x1b\[0m'
matches = re.findall(pattern, target)

width = 31
height = 30

assert len(matches) == width * height, (
    f"Expected {width * height} pixels, found {len(matches)}"
)

pixels = [
    (int(r), int(g), int(b), char[0])
    for r, g, b, char in matches
]

# Find horizontal runs of non-space pixels.
patches = []

for y in range(height):
    x = 0

    while x < width:
        # Spaces already match the initialized framebuffer.
        if pixels[y * width + x][3] == ord(' '):
            x += 1
            continue

        # Find the next contiguous run of non-space pixels.
        start = x

        while x < width and pixels[y * width + x][3] != ord(' '):
            x += 1

        run_width = x - start
        patches.append((start, y, run_width))

# Build the cIMG file.
data = bytearray()

# Header: magic, version, width, height, number of directives.
data += struct.pack(
    "<4sHBBI",
    b"cIMG",
    3,
    width,
    height,
    len(patches)
)

# One patch directive for each horizontal run.
for x, y, run_width in patches:
    # Directive: code, x, y, width, height.
    data += struct.pack("<HBBBB", 46696, x, y, run_width, 1)

    # Add the pixels for this patch.
    for col in range(x, x + run_width):
        r, g, b, char = pixels[y * width + col]
        data += struct.pack("BBBB", r, g, b, char)

# Save in /tmp because /challenge is not writable.
output_path = "/tmp/solution.cimg"

with open(output_path, "wb") as f:
    f.write(data)

print(f"Image dimensions: {width}x{height}")
print(f"Patch directives: {len(patches)}")
print(f"Patched pixels: {sum(p[2] for p in patches)}")
print(f"File size: {len(data)} bytes")
print(f"Saved to: {output_path}")
PY
