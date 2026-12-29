# SPDX-License-Identifier: MIT OR Apache-2.0
"""Sculpted 3D Blender Cycles render of WIMP's permanent emblem: "The Slash".

Run with a Python environment providing `bpy`:
    D:\\AppPlaybook\\env\\Scripts\\python.exe -B docs/blender/render_wimp_slash.py --out <dir> --samples 112

Material:
  Deep royal vibranium-violet anodized metallic gradient (#1E0A3C -> #6D28D9 -> #9333EA)
  with machined chamfer bevels catching crisp amethyst/white daylight highlights,
  standing upright on a transparent shadow catcher (composited onto pure #FFFFFF).
"""
from __future__ import annotations

import argparse
import math
import pathlib

import bpy
from mathutils import Vector

# Exact 2D silhouette of Concept 1 ("The Slash"), pixel coords flipped Y-up and centered
SLASH_2D = [
    (112, 278), (218, 604), (274, 604), (366, 392),
    (448, 606), (506, 606), (636, 232), (576, 270),
    (478, 520), (392, 304), (344, 304), (250, 522),
    (176, 314),
]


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
    c.adaptive_threshold = 0.012
    c.use_denoising = True
    c.denoiser = "OPENIMAGEDENOISE"
    c.denoising_input_passes = "RGB_ALBEDO_NORMAL"
    c.denoising_use_gpu = True
    c.max_bounces = 8
    c.glossy_bounces = 6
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
    scene.view_settings.look = "AgX - Medium High Contrast"
    scene.view_settings.exposure = 0.45

    world = bpy.data.worlds.new("studio")
    scene.world = world
    bg = world.node_tree.nodes.get("Background")
    if bg is not None:
        bg.inputs[0].default_value = (*srgb("#f2effa"), 1.0)
        bg.inputs[1].default_value = 0.72
    return scene


def vibranium_material():
    mat = bpy.data.materials.new("vibranium_purple")
    tree = mat.node_tree
    bsdf = tree.nodes.get("Principled BSDF")
    bsdf.inputs["Metallic"].default_value = 0.90
    bsdf.inputs["Roughness"].default_value = 0.22
    bsdf.inputs["Coat Weight"].default_value = 0.55
    bsdf.inputs["Coat Roughness"].default_value = 0.08
    bsdf.inputs["Specular IOR Level"].default_value = 0.75

    # Horizontal gradient: deep obsidian-indigo on left -> vibrant royal violet -> bright amethyst right
    tc = tree.nodes.new("ShaderNodeTexCoord")
    sep = tree.nodes.new("ShaderNodeSeparateXYZ")
    map_r = tree.nodes.new("ShaderNodeMapRange")
    map_r.inputs["From Min"].default_value = -2.2
    map_r.inputs["From Max"].default_value = 2.2
    ramp = tree.nodes.new("ShaderNodeValToRGB")
    elems = ramp.color_ramp.elements
    elems[0].position = 0.0
    elems[0].color = (*srgb("#1d0b3d"), 1.0)
    elems[1].position = 1.0
    elems[1].color = (*srgb("#8b5cf6"), 1.0)
    mid = ramp.color_ramp.elements.new(0.52)
    mid.color = (*srgb("#5b21b6"), 1.0)

    tree.links.new(tc.outputs["Object"], sep.inputs["Vector"])
    tree.links.new(sep.outputs["X"], map_r.inputs["Value"])
    tree.links.new(map_r.outputs["Result"], ramp.inputs["Fac"])
    tree.links.new(ramp.outputs["Color"], bsdf.inputs["Base Color"])

    # Subtle internal brushed micro-grain so surfaces look milled, not plastic
    noise = tree.nodes.new("ShaderNodeTexNoise")
    noise.inputs["Scale"].default_value = 650.0
    noise.inputs["Detail"].default_value = 2.0
    bump = tree.nodes.new("ShaderNodeBump")
    bump.inputs["Strength"].default_value = 0.06
    bump.inputs["Distance"].default_value = 0.002
    tree.links.new(tc.outputs["Object"], noise.inputs["Vector"])
    tree.links.new(noise.outputs["Fac"], bump.inputs["Height"])
    tree.links.new(bump.outputs["Normal"], bsdf.inputs["Normal"])
    return mat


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
    ap.add_argument("--samples", type=int, default=112)
    args = ap.parse_args()

    scene = setup_scene(samples=args.samples)
    mat_v = vibranium_material()

    # Center & scale SLASH_2D around origin in world units (~4.4 units wide)
    xs = [p[0] for p in SLASH_2D]
    ys = [p[1] for p in SLASH_2D]
    cx, cy = 0.5 * (min(xs) + max(xs)), 0.5 * (min(ys) + max(ys))
    scale = 4.4 / (max(xs) - min(xs))

    # Build thick extruded bevelled curve object (clean sharp corners + polished bevel!)
    curve = bpy.data.curves.new("wimp_slash", "CURVE")
    curve.dimensions = "2D"
    curve.fill_mode = "BOTH"
    curve.extrude = 0.28
    curve.bevel_depth = 0.045
    curve.bevel_resolution = 5
    curve.resolution_u = 12
    spline = curve.splines.new("POLY")
    spline.points.add(len(SLASH_2D) - 1)
    for i, (px, py) in enumerate(SLASH_2D):
        wx = (px - cx) * scale
        wz = (cy - py) * scale
        spline.points[i].co = (wx, wz, 0.0, 1.0)
    spline.use_cyclic_u = True

    obj = bpy.data.objects.new("wimp_slash", curve)
    bpy.context.collection.objects.link(obj)
    obj.data.materials.append(mat_v)
    # Stand upright facing camera with subtle sculpted 3/4 turn to catch bevel highlights
    obj.rotation_euler = (math.radians(86.0), math.radians(-3.0), math.radians(-16.0))
    obj.location = (0.0, 0.0, 0.22)

    # Invisible shadow catcher plane directly beneath the lowest point of the slash
    bpy.ops.mesh.primitive_plane_add(size=80.0, location=(0.0, 0.0, -1.66))
    fl = bpy.context.object
    m_fl = bpy.data.materials.new("sc")
    fl.data.materials.append(m_fl)
    fl.is_shadow_catcher = True

    # Sculpted studio softboxes (white key + soft violet rim + crisp top-right highlight)
    softbox((-5.2, -5.6, 5.4), (0.0, 0.0, 0.2), (5.2, 3.6), 460.0, "#ffffff")
    softbox((5.6, -4.4, 2.8), (0.0, 0.0, 0.2), (4.0, 4.4), 320.0, "#dcd0ff")
    softbox((0.5, 4.5, 5.8), (0.0, 0.0, 0.2), (6.8, 3.0), 340.0, "#c4b5fd")
    softbox((0.0, -6.5, -0.4), (0.0, 0.0, 0.2), (6.5, 2.2), 140.0, "#f5f3ff")

    cd = bpy.data.cameras.new("cam")
    cd.lens = 64.0
    co = bpy.data.objects.new("cam", cd)
    bpy.context.collection.objects.link(co)
    co.location = (0.35, -10.8, 0.55)
    co.rotation_euler = (Vector((0.0, 0.0, 0.08)) - Vector(co.location)).to_track_quat("-Z", "Y").to_euler()
    scene.camera = co

    out_png = pathlib.Path(args.out) / "wimp_slash.png"
    out_png.parent.mkdir(parents=True, exist_ok=True)
    scene.render.filepath = str(out_png)
    bpy.ops.render.render(write_still=True)
    print(f"RENDERED {out_png}", flush=True)


if __name__ == "__main__":
    main()
