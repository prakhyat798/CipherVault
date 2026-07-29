import os
from PIL import Image, ImageDraw

os.makedirs('icons', exist_ok=True)

def draw_icon(size):
    img = Image.new('RGBA', (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Background rounded rectangle
    margin = max(1, size // 16)
    radius = size // 4
    draw.rounded_rectangle([margin, margin, size - margin, size - margin], radius=radius, fill=(15, 23, 42, 255))

    # Inner shield drawing
    shield_top = size * 0.25
    shield_bottom = size * 0.8
    shield_left = size * 0.25
    shield_right = size * 0.75
    shield_mid_x = size * 0.5
    shield_mid_y = size * 0.45

    points = [
        (shield_left, shield_top),
        (shield_right, shield_top),
        (shield_right, shield_mid_y),
        (shield_mid_x, shield_bottom),
        (shield_left, shield_mid_y)
    ]
    draw.polygon(points, fill=(16, 185, 129, 255)) # Emerald green

    # Inner Lock / Keyhole
    lock_w = max(2, size // 5)
    lock_h = max(2, size // 5)
    lock_x = shield_mid_x - lock_w // 2
    lock_y = shield_mid_y - lock_h // 3

    draw.rectangle([lock_x, lock_y, lock_x + lock_w, lock_y + lock_h], fill=(255, 255, 255, 255))
    
    # Keyhole dot
    dot_r = max(1, size // 16)
    draw.ellipse([shield_mid_x - dot_r, lock_y + dot_r, shield_mid_x + dot_r, lock_y + 3 * dot_r], fill=(15, 23, 42, 255))

    return img

for sz in [16, 48, 128]:
    icon = draw_icon(sz)
    icon.save(f'icons/icon{sz}.png', 'PNG')

print("Icons created successfully!")
