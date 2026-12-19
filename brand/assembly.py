"""Render the original three-layer workspace model for Panoptes.

Run from a scratch directory with Blender 5.2 in background mode. See the
brand guide for export sizes. This file uses only Blender's built-in modules.
"""

import math
import os
from math import cos, pi, sin
from pathlib import Path

import bpy
from mathutils import Vector

if not bpy.app.background:
    raise RuntimeError("Use a separate background Blender process.")
exports = {"assembly": (1800, 90, 84), "assembly-small": (800, 93, 64)}
image = os.environ.get("IMAGE", "assembly")
if image not in exports:
    raise ValueError("Use IMAGE=assembly or IMAGE=assembly-small.")
width, quality, samples = exports[image]
output = Path.cwd() / (image + ".webp")
if output.exists() or output.is_symlink():
    raise FileExistsError(
        f"Choose a clean export folder. {output.name} already exists."
    )
bpy.ops.wm.read_factory_settings(use_empty=True)
scene = bpy.context.scene
scene.render.engine = "CYCLES"
scene.cycles.samples = samples
scene.cycles.use_denoising = True
scene.cycles.max_bounces = 8
scene.cycles.transmission_bounces = 5
scene.cycles.glossy_bounces = 4
scene.cycles.sample_clamp_indirect = 4.0
scene.render.resolution_percentage = 100
scene.render.resolution_x = width
scene.render.resolution_y = round(scene.render.resolution_x * 0.94)
scene.render.image_settings.file_format = "WEBP"
scene.render.image_settings.quality = quality
scene.render.image_settings.color_mode = "RGBA"
scene.render.film_transparent = True
scene.render.filepath = str(output)
scene.view_settings.view_transform = "Standard"
scene.view_settings.look = "None"
scene.view_settings.exposure = -1.45
if os.environ.get("METAL"):
    hardware = bpy.context.preferences.addons["cycles"].preferences
    hardware.compute_device_type = "METAL"
    hardware.refresh_devices()
    for device in hardware.devices:
        device.use = device.type == "METAL"
    scene.cycles.device = "GPU"
scene.world = bpy.data.worlds.new("Studio")
if not scene.world.node_tree:
    scene.world.use_nodes = True
env = scene.world.node_tree.nodes.get("Background")
env.inputs["Color"].default_value = (0.19, 0.21, 0.27, 1)
env.inputs["Strength"].default_value = 0.25


def stock(name, base, roughness, metal=0, glow=0, transmit=0, grit=False):
    material = bpy.data.materials.new(name)
    if not material.node_tree:
        material.use_nodes = True
    tree = material.node_tree
    bsdf = tree.nodes.get("Principled BSDF")
    bsdf.inputs["Base Color"].default_value = (*base, 1)
    bsdf.inputs["Roughness"].default_value = roughness
    bsdf.inputs["Metallic"].default_value = metal
    bsdf.inputs["IOR"].default_value = 1.47
    bsdf.inputs["Transmission Weight"].default_value = transmit
    bsdf.inputs["Emission Color"].default_value = (*base, 1)
    bsdf.inputs["Emission Strength"].default_value = glow
    if grit:
        noise = tree.nodes.new("ShaderNodeTexNoise")
        uv = tree.nodes.new("ShaderNodeTexCoord")
        noise.inputs["Scale"].default_value = 180
        noise.inputs["Detail"].default_value = 2
        tree.links.new(uv.outputs["Object"], noise.inputs["Vector"])
        bump = tree.nodes.new("ShaderNodeBump")
        bump.inputs["Strength"].default_value = 0.19
        bump.inputs["Distance"].default_value = 0.0011
        tree.links.new(noise.outputs["Fac"], bump.inputs["Height"])
        tree.links.new(bump.outputs["Normal"], bsdf.inputs["Normal"])
    return material


silver = stock("Bead-blasted aluminium", (0.58, 0.56, 0.53), 0.38, 0.92, grit=True)
chrome = stock("Rim", (0.66, 0.68, 0.7), 0.22, 0.91)
gun = stock("Machined graphite", (0.109, 0.116, 0.132), 0.29, 0.92, grit=True)
slate = stock("Anodized face", (0.05, 0.051, 0.057), 0.33, 0.83, grit=True)
dark = stock("Black ceramic", (0.008, 0.008, 0.01), 0.55, 0.78)
black = stock("Recess", (0.003, 0.003, 0.003), 0.65)
tint = stock("Etching", (0.245, 0.246, 0.228), 0.42, 0.68)
amber = stock("Amber", (1, 0.145, 0.019), 0.085, 0.06, 0.11, 0.85)
ceramic = stock("Burnt orange", (1, 0.11, 0.012), 0.28, 0.12, 1.55)
orange = stock("Orange resin", (1, 0.15, 0.018), 0.14, 0.25, 0.47, 0.56)
light = stock("Illuminated edge", (1, 0.19, 0.035), 0.19, 0, 3.4)
core = stock("Light guide", (1, 0.32, 0.095), 0.09, 0, 9)
copper = stock("Copper", (0.73, 0.16, 0.04), 0.21, 0.84)
paths = stock("Trace", (0.75, 0.095, 0.001), 0.33, 0.44)
white = stock("Ceramic", (0.97, 0.96, 0.92), 0.23, 0.34)
cache = {}


def solid(name, shape, locator, mat, vertices, faces, bevel=0):
    key = (shape, mat.name, bevel)
    if key not in cache:
        mesh = bpy.data.meshes.new(name)
        mesh.from_pydata(vertices, [], faces)
        mesh.materials.append(mat)
        mesh.update()
        cache[key] = mesh
    ob = bpy.data.objects.new(name, cache[key])
    scene.collection.objects.link(ob)
    ob.location = locator
    if bevel:
        edge = ob.modifiers.new("Light catch", "BEVEL")
        edge.width = bevel
        edge.segments = 4
        edge.limit_method = "ANGLE"
        edge.angle_limit = 0.36
        edge.harden_normals = True
        ob.modifiers.new("Normals", "WEIGHTED_NORMAL")
    return ob


def slab(x, y, z, w, d, h, r, mat, bevel=0, angle=0):
    corners = []
    r = min(w / 2 - 0.00005, d / 2 - 0.00005, r)
    steps = 16 if r > 0.09 else 5
    for j, (dx, dy) in enumerate([(1, 1), (-1, 1), (-1, -1), (1, -1)]):
        for i in range(steps + 1):
            a = (j + i / steps) * pi / 2
            corners.append(
                (dx * (w / 2 - r) + r * cos(a), dy * (d / 2 - r) + r * sin(a))
            )
    n = len(corners)
    vec = [(i, j, k) for k in [-h / 2, h / 2] for i, j in corners]
    faces = [tuple(reversed(range(n))), tuple(range(n, 2 * n))]
    faces.extend((i, (i + 1) % n, (i + 1) % n + n, i + n) for i in range(n))
    ob = solid("Layer", ("slab", w, d, h, r), (x, y, z), mat, vec, faces, bevel)
    ob.rotation_euler.z = angle
    return ob


def disc(x, y, z, r, h, mat, bevel=0, n=64):
    v = [
        (r * cos(i * 2 * pi / n), r * sin(i * 2 * pi / n), b * h / 2)
        for b in [-1, 1]
        for i in range(n)
    ]
    f = [tuple(reversed(range(n))), tuple(range(n, n * 2))]
    f.extend((i, (i + 1) % n, (i + 1) % n + n, i + n) for i in range(n))
    return solid("Terminal", ("disc", r, h, n), (x, y, z), mat, v, f, bevel)


def trace(points, depth, mat):
    data = bpy.data.curves.new("Channel", type="CURVE")
    data.dimensions = "3D"
    data.resolution_u = 8
    data.bevel_depth = depth
    data.bevel_resolution = 3
    data.use_fill_caps = True
    part = data.splines.new("POLY")
    part.points.add(len(points) - 1)
    for p, pos in zip(part.points, points):
        p.co = (*pos, 1)
    data.materials.append(mat)
    ob = bpy.data.objects.new("Channel", data)
    scene.collection.objects.link(ob)
    return ob


def frame(z, size, radius, depth, mat):
    points = []
    for j, (dx, dy) in enumerate([(1, 1), (-1, 1), (-1, -1), (1, -1)]):
        for i in range(17):
            a = (j + i / 16) * pi / 2
            points.append(
                (
                    dx * (size / 2 - radius) + radius * cos(a),
                    dy * (size / 2 - radius) + radius * sin(a),
                    z,
                )
            )
    trace(points + [points[0]], depth, mat)


def line(x, y, z, x2, y2, width, mat):
    slab(
        (x + x2) / 2,
        (y + y2) / 2,
        z,
        math.hypot(x2 - x, y2 - y) + width,
        width,
        0.004,
        width / 2,
        mat,
        angle=math.atan2(y2 - y, x2 - x),
    )


def lamp(name, pos, aim, width, height, watts, color=(1, 1, 1)):
    data = bpy.data.lights.new(name, "AREA")
    data.shape = "RECTANGLE"
    data.color = color
    data.energy = watts
    data.size = width
    data.size_y = height
    ob = bpy.data.objects.new(name, data)
    scene.collection.objects.link(ob)
    ob.location = pos
    ob.rotation_euler = (Vector(aim) - ob.location).to_track_quat("-Z", "Y").to_euler()
    return ob


# One shared component and three app terminals.
def routes(z, channel, inset, node, signal):
    for x in (-1.12, 0, 1.12):
        if x:
            line(0, -0.01, z, x * 0.86, -0.01, 0.105, channel)
            side = 1 if x > 0 else -1
            trace(
                [
                    (
                        x - side * 0.157 * (1 - sin(a * pi / 40)),
                        -0.01 + 0.157 * (1 - cos(a * pi / 40)),
                        z - 0.033,
                    )
                    for a in range(21)
                ],
                0.054,
                channel,
            )
        line(x, 0.146 if x else -1.03, z + 0.001, x, 0.80, 0.105, channel)
    for i, (x, y) in enumerate([(-1.12, 0.84), (0, 0.84), (1.12, 0.84), (0, -1.03)]):
        r = 0.399 if i == 3 else 0.282
        disc(x, y, z, r, 0.026, channel, 0.01)
        disc(x, y, z + 0.013, r - 0.042, 0.014, inset, 0.005)
        disc(x, y, z + 0.015, r - 0.085, 0.026, signal if i == 3 else node, 0.012)


def screws(z, edge, face):
    for j, (x, y) in enumerate(corners):
        disc(x, y, z, 0.124, 0.007, edge)
        disc(x, y, z + 0.003, 0.10, 0.009, black)
        disc(x, y, z + 0.01, 0.09, 0.023, face, 0.010)
        disc(x, y, z + 0.023, 0.049, 0.004, black, n=6).rotation_euler.z = j
        disc(x, y, z + 0.025, 0.037, 0.003, dark, n=6).rotation_euler.z = j


corners = [(i * 1.78, j * 1.78) for i in (-1, 1) for j in (-1, 1)]
top = 1.62
base = -1.60
# Top plate. Layered rims and side cutouts.
slab(0, 0, top - 0.055, 4.20, 4.20, 0.275, 0.39, gun, 0.056)
slab(0, 0, top - 0.07, 4.22, 4.22, 0.034, 0.39, dark, 0.006)
slab(0, 0, top - 0.158, 4.19, 4.19, 0.028, 0.39, chrome, 0.006)
slab(0, 0, top, 4.26, 4.26, 0.125, 0.42, chrome, 0.028)
slab(0, 0, top + 0.109, 4.29, 4.29, 0.242, 0.42, silver, 0.055)
frame(top + 0.229, 4.035, 0.31, 0.008, tint)
screws(top + 0.23, tint, gun)
routes(top + 0.232, dark, silver, dark, ceramic)
for i in range(41):
    # Precision reference ticks on both visible sides
    x = (i - 20) * 0.066
    length = 0.155 if i % 5 == 0 else 0.075
    line(x, -1.878, top + 0.233, x, -1.878 + length, 0.012, gun)
    line(1.878, x, top + 0.233, 1.878 - length, x, 0.012, gun)
    line(x, 1.878, top + 0.233, x, 1.878 - length, 0.012, tint)
    line(-1.878, x, top + 0.233, -1.878 + length, x, 0.012, tint)
for j in range(2):
    for k in range(7):
        for a in range(4):
            disc(
                (-1 if j == 0 else 1) * (0.83 + 0.114 * k),
                -0.99 + 0.11 * a,
                top + 0.234,
                0.017,
                0.003,
                tint,
                n=16,
            )
for i in range(19):
    x = -1.3 + i * 0.075
    slab(x, -2.146, top + 0.108, 0.026, 0.010, 0.097, 0.003, black, 0.002)
for i in range(4):
    slab(0.98 + i * 0.12, -2.144, top + 0.115, 0.072, 0.014, 0.054, 0.004, dark, 0.004)
slab(0.98, -2.154, top + 0.115, 0.054, 0.008, 0.032, 0.002, light)
for i in (-1, 1):
    slab(2.144, i * 1.15, top + 0.10, 0.014, 0.57, 0.068, 0.006, gun, 0.005)
    slab(2.151, i * 1.15, top + 0.10, 0.011, 0.43, 0.042, 0.005, dark, 0.004)
    slab(2.156, i * 1.15, top + 0.10, 0.006, 0.33, 0.014, 0.002, copper)
# A translucent amber interposer.
slab(0, 0, 0, 4.255, 4.255, 0.315, 0.415, amber, 0.064)
slab(0, 0, -0.025, 4.28, 4.28, 0.055, 0.42, orange, 0.023)
slab(0, 0, 0.165, 4.10, 4.10, 0.035, 0.37, amber, 0.014)
frame(0.184, 4.014, 0.34, 0.014, light)
frame(0.058, 4.251, 0.42, 0.009, core)
frame(-0.102, 4.223, 0.41, 0.009, light)
for i in range(-12, 13):
    line(-1.54, i * 0.126, 0.183, 1.54, i * 0.126, 0.006, paths)
    line(i * 0.126, -1.54, 0.184, i * 0.126, 1.54, 0.006, paths)
routes(0.189, light, orange, light, core)
screws(0.182, light, copper)
# Separate app plane and fine cooling fins.
slab(0, 0, base - 0.19, 4.18, 4.18, 0.25, 0.40, gun, 0.076)
slab(0, 0, base - 0.11, 4.27, 4.27, 0.13, 0.42, dark, 0.035)
slab(0, 0, base, 4.24, 4.24, 0.146, 0.42, black, 0.012)
for i in range(-27, 28):
    slab(i * 0.061, -2.08, base, 0.022, 0.146, 0.162, 0.01, gun, 0.004)
    slab(2.085, i * 0.061, base, 0.15, 0.023, 0.162, 0.01, gun, 0.004)
slab(0, 0, base + 0.095, 4.32, 4.32, 0.13, 0.43, gun, 0.031)
slab(0, 0, base + 0.175, 4.23, 4.23, 0.087, 0.40, slate, 0.032)
frame(base + 0.219, 4.01, 0.34, 0.009, chrome)
frame(base + 0.034, 4.232, 0.42, 0.015, light)
screws(base + 0.218, chrome, dark)
for i in range(14):
    x = -1.455 + i * 0.223
    line(x, -1.82, base + 0.22, x, -1.69, 0.02, copper)
    line(1.82, x, base + 0.22, 1.69, x, 0.02, copper)
routes(base + 0.22, chrome, slate, silver, light)
for x, y in corners:
    for z in (base + 0.255, 0.233, top - 0.23):
        disc(x, y, z, 0.058, 0.089, copper, 0.006)
    for idx in range(2):
        start = base + 0.27 if idx == 0 else 0.26
        for j in range(8):
            low = start + j * 0.128
            trace([(x, y, low), (x, y, low + 0.066)], 0.004, light)

lamp("Softbox", (-4, -4, 9), (0, 0, 1), 7, 3, 690, (1, 0.94, 0.88))
lamp("Cove", (-3, 6, 5), (0, 0, 0), 3.1, 5, 308, (0.92, 0.96, 1))
lamp("Edge", (3, 5, 2), (0, 0, 0), 1.25, 5, 475)
lamp("Side", (6, -1, 2), (0, 0, 1), 1.5, 5, 665, (0.98, 0.97, 1))
lamp("Apron", (-6, -2, 0), (0, 0, 0), 1.25, 6, 490)
lamp("Bead", (6, -8, 0), (0, 0, -1), 4.5, 1, 120)
lamp("Under", (0, 0, 0.22), (0, 0, 1.2), 3.2, 3.2, 135, (1, 0.191, 0.03))
lamp("Over", (0, 0, -0.20), (0, 0, -1.2), 3.2, 3.2, 130, (1, 0.191, 0.03))
lens = bpy.data.cameras.new("Portrait")
camera = bpy.data.objects.new("Camera", lens)
scene.collection.objects.link(camera)
camera.location = Vector((9, -12, 7.6))
camera.rotation_euler = (
    (Vector((0, 0, -0.035)) - camera.location).to_track_quat("-Z", "Y").to_euler()
)
lens.type = "ORTHO"
lens.ortho_scale = 7.05
scene.camera = camera
bpy.ops.render.render(write_still=True)
