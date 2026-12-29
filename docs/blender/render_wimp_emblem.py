# SPDX-License-Identifier: MIT OR Apache-2.0
"""Studio-lit machined Blender Cycles emblem for WIMP (Wire Integrity & Memory-safe Programming).

Run with a Python environment providing `bpy`:
    D:\\AppPlaybook\\env\\Scripts\\python.exe -B docs/blender/render_wimp_emblem.py --out <dir> --samples 96

Object:
  Precision CNC-machined hexagonal shield ring (dark slate titanium + brushed steel inner collar
  + six stainless hex fasteners) framing a deep ocean-teal anodised geometric `W` monogram,
  standing upright on a seamless white daylight cyclorama floor with a soft studio shadow.
"""
from __future__ import annotations

import argparse
import math
import pathlib

import bpy
from mathutils import Vector

TAU = math.tau


def srgb(hex_color: str) -> tuple[float, float, float]:
    h = hex_color.lstrip("#")
    vals = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    return tuple(c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in vals)


def setup_scene(samples: int, res: tuple[int, int] = (1200, 960)):
    bpy.ops.wm.read_factory_settings(use_empty=True)
    scene = bpy.context.scene
    scene.render.engine = "CYCLES"
    prefs = bpy.context.preferences.addons["cycles"].preferences
    for backend in ("OPTIX", "CUDA"):
        try:
            prefs.compute_device_type = backend
        except TypeError:
            continue
        prefs.get_devices()
        if any(d.type == backend for d in prefs.devices):
            for d in prefs.devices:
                d.use = d.type == backend
            scene.cycles.device = "GPU"
            break
    c = scene.cycles
    c.samples = samples
    c.use_adaptive_sampling = True
    c.adaptive_threshold = 0.015
    c.use_denoising = True
    c.denoiser = "OPENIMAGEDENOISE"
    c.denoising_input_passes = "RGB_ALBEDO_NORMAL"
    c.denoising_use_gpu = True
    c.max_bounces = 8
    c.glossy_bounces = 4
    c.diffuse_bounces = 4
    c.caustics_reflective = False
    c.caustics_refractive = False

    scene.render.resolution_x, scene.render.resolution_y = res
    scene.render.resolution_percentage = 100
    scene.render.film_transparent = True
    scene.render.image_settings.file_format = "PNG"
    scene.render.image_settings.color_mode = "RGBA"
    scene.render.image_settings.color_depth = "8"
    scene.view_settings.view_transform = "AgX"
    scene.view_settings.look = "AgX - Base Contrast"
    scene.view_settings.exposure = 0.35

    world = bpy.data.worlds.new("daylight_studio")
    scene.world = world
    bg = world.node_tree.nodes.get("Background")
    if bg is not None:
        bg.inputs[0].default_value = (*srgb("#f4f6f9"), 1.0)
        bg.inputs[1].default_value = 0.85
    return scene


def bsdf(name: str, **inputs):
    mat = bpy.data.materials.new(name)
    node = mat.node_tree.nodes.get("Principled BSDF")
    for k, v in inputs.items():
        node.inputs[k].default_value = v
    return mat


def bevel(obj, width: float = 0.03, segments: int = 4):
    for p in obj.data.polygons:
        p.use_smooth = True
    mod = obj.modifiers.new("bevel", "BEVEL")
    mod.width = width
    mod.segments = segments
    mod.limit_method = "ANGLE"
    mod.angle_limit = math.radians(32.0)
    return obj


def set_mat(obj, mat):
    obj.data.materials.clear()
    obj.data.materials.append(mat)
    return obj


def hex_collar(radius: float, thick: float, depth: float, mat, bevel_w: float = 0.035):
    bpy.ops.mesh.primitive_cylinder_add(vertices=6, radius=radius, depth=depth, location=(0.0, 0.0, 0.0), rotation=(math.radians(90.0), 0.0, 0.0))
    outer = bpy.context.object
    bpy.ops.mesh.primitive_cylinder_add(vertices=6, radius=radius - thick, depth=depth * 1.6, location=(0.0, 0.0, 0.0), rotation=(math.radians(90.0), 0.0, 0.0))
    inner = bpy.context.object
    mod = outer.modifiers.new("cut", "BOOLEAN")
    mod.operation = "DIFFERENCE"
    mod.solver = "EXACT"
    mod.object = inner
    bpy.context.view_layer.objects.active = outer
    bpy.ops.object.modifier_apply(modifier="cut")
    bpy.data.objects.remove(inner)
    set_mat(outer, mat)
    return bevel(outer, bevel_w, 4)


def segment_bar(a: tuple[float, float], b: tuple[float, float], width: float, depth: float, mat):
    ax, az = a
    bx, bz = b
    cx, cz = (ax + bx) / 2.0, (az + bz) / 2.0
    length = math.hypot(bx - ax, bz - az) + width * 0.52
    angle = math.atan2(bz - az, bx - ax)
    bpy.ops.mesh.primitive_cube_add(size=1.0, location=(cx, 0.0, cz))
    o = bpy.context.object
    o.scale = (length, depth, width)
    o.rotation_euler = (0.0, -angle, 0.0)
    bpy.ops.object.transform_apply(location=False, rotation=True, scale=True)
    set_mat(o, mat)
    return bevel(o, 0.022, 3)


def softbox(loc, target, size_xy, power: float, color_hex: str):
    ld = bpy.data.lights.new("box", "AREA")
    ld.shape = "RECTANGLE"
    ld.size, ld.size_y = size_xy
    ld.energy = power
    ld.color = srgb(color_hex)
    lo = bpy.data.objects.new("box", ld)
    bpy.context.collection.objects.link(lo)
    lo.location = loc
    lo.rotation_euler = (Vector(target) - Vector(loc)).to_track_quat("-Z", "Y").to_euler()
    lo.visible_camera = False
    return lo


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--samples", type=int, default=96)
    args = ap.parse_args()

    scene = setup_scene(samples=args.samples)
    m_titanium = bsdf("titanium", **{"Base Color": (*srgb("#2c3947"), 1.0), "Metallic": 0.90, "Roughness": 0.30, "Coat Weight": 0.15})
    m_steel = bsdf("steel", **{"Base Color": (*srgb("#cbd5e1"), 1.0), "Metallic": 0.96, "Roughness": 0.22})
    m_teal = bsdf("teal_anod", **{"Base Color": (*srgb("#0b6b61"), 1.0), "Metallic": 0.84, "Roughness": 0.26, "Coat Weight": 0.32})
    m_back = bsdf("backplate", **{"Base Color": (*srgb("#f2f5f8"), 1.0), "Metallic": 0.0, "Roughness": 0.42})
    m_floor = bsdf("studio_white", **{"Base Color": (*srgb("#ffffff"), 1.0), "Metallic": 0.0, "Roughness": 0.88, "Specular IOR Level": 0.25})

    # Clean matte white seamless studio floor set as Cycles shadow catcher
    bpy.ops.mesh.primitive_plane_add(size=80.0, location=(0.0, 0.0, -2.42))
    fl = set_mat(bpy.context.object, m_floor)
    fl.is_shadow_catcher = True

    # Assembly root standing upright slightly angled to reveal CNC chamfer thickness
    bpy.ops.object.empty_add(location=(0.0, 0.0, 0.0))
    rig = bpy.context.object
    rig.rotation_euler = (0.0, 0.0, math.radians(-14.0))

    def add(o):
        o.parent = rig
        return o

    # Outer machined dark-slate titanium hex ring
    add(hex_collar(2.28, 0.40, 0.56, m_titanium, bevel_w=0.038))
    # Inner satin brushed-steel collar standing proud slightly for crisp catchlight
    add(hex_collar(1.90, 0.14, 0.64, m_steel, bevel_w=0.020))
    # Matte satin inner recessed backing disk so the geometric W sits sharply
    bpy.ops.mesh.primitive_cylinder_add(vertices=6, radius=1.78, depth=0.16, location=(0.0, 0.18, 0.0), rotation=(math.radians(90.0), 0.0, 0.0))
    add(bevel(set_mat(bpy.context.object, m_back), 0.015, 2))

    # Six stainless machined hex bolts at outer ring vertices
    for k in range(6):
        ang = k * TAU / 6.0 + math.radians(30.0)
        bx = 2.08 * math.cos(ang)
        bz = 2.08 * math.sin(ang)
        bpy.ops.mesh.primitive_cylinder_add(vertices=6, radius=0.09, depth=0.66, location=(bx, 0.0, bz), rotation=(math.radians(90.0), 0.0, 0.0))
        add(bevel(set_mat(bpy.context.object, m_steel), 0.012, 2))

    # Single clean extruded solid `W` polygon (zero overlapping/Z-fighting joints)
    w_outer = [
        (-1.14, 0.62),
        (-0.80, 0.62),
        (-0.46, -0.30),
        (-0.12, 0.42),
        (0.12, 0.42),
        (0.46, -0.30),
        (0.80, 0.62),
        (1.14, 0.62),
        (0.62, -0.72),
        (0.32, -0.72),
        (0.0, -0.02),
        (-0.32, -0.72),
        (-0.62, -0.72),
    ]
    curve = bpy.data.curves.new("w_mono", "CURVE")
    curve.dimensions = "2D"
    curve.fill_mode = "BOTH"
    curve.extrude = 0.21
    curve.bevel_depth = 0.028
    curve.bevel_resolution = 4
    spline = curve.splines.new("POLY")
    spline.points.add(len(w_outer) - 1)
    for i, (px, pz) in enumerate(w_outer):
        spline.points[i].co = (px, pz, 0.0, 1.0)
    spline.use_cyclic_u = True
    w_obj = bpy.data.objects.new("w_mono", curve)
    bpy.context.collection.objects.link(w_obj)
    w_obj.location = (0.0, -0.06, 0.06)
    w_obj.rotation_euler = (math.radians(90.0), 0.0, 0.0)
    set_mat(w_obj, m_teal)
    add(w_obj)

    # Clean horizontal crossbar accent underneath the W
    add(segment_bar((-0.46, -0.98), (0.46, -0.98), width=0.11, depth=0.34, mat=m_steel))

    # Classic bright daylight product photography softboxes
    softbox((-5.5, -5.0, 6.2), (0.0, 0.0, 0.0), (5.5, 4.0), 340.0, "#ffffff")
    softbox((6.2, -4.2, 3.0), (0.0, 0.0, 0.0), (4.5, 4.5), 180.0, "#eef5ff")
    softbox((0.0, 3.0, 6.5), (0.0, 0.0, 0.0), (7.0, 3.5), 220.0, "#ffffff")

    cd = bpy.data.cameras.new("cam")
    cd.lens = 64.0
    co = bpy.data.objects.new("cam", cd)
    bpy.context.collection.objects.link(co)
    co.location = (0.45, -13.2, 0.28)
    co.rotation_euler = (Vector((0.0, 0.0, -0.08)) - Vector(co.location)).to_track_quat("-Z", "Y").to_euler()
    scene.camera = co

    out_png = pathlib.Path(args.out) / "wimp_emblem.png"
    out_png.parent.mkdir(parents=True, exist_ok=True)
    scene.render.filepath = str(out_png)
    bpy.ops.render.render(write_still=True)
    print(f"RENDERED {out_png}", flush=True)


if __name__ == "__main__":
    main()
