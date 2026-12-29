# SPDX-License-Identifier: MIT OR Apache-2.0
"""Generate WIMP's three museum-grade Blender Cycles sculptures.

Run with the Python environment that has `bpy` installed:
    D:\\AppPlaybook\\env\\Scripts\\python.exe -B docs/blender/render_wimp.py --out <dir> --samples 112

Sculptures:
  1. hero_d / hero_p : Real 27-byte RFC 1035 DNS query for `wimp.test.`
                       (57 49 01 00 00 01 00 00 00 00 00 00 | 04 wimp 04 test 00 | 00 01 00 01).
                       Verified against `seclang.runtime.DnsMessage.parse(pkt, expand_budget=4096)`.
  2. gate_d          : Physical boundary gate — hostile `-f/et` (0x2D 66 2F 65 74) stopped
                       at a gold bulkhead while validated `wimp` (glass) proceeds right.
  3. wimp_d          : Four spaced fused-silica glass octet plates spelling `W I M P`
                       (0x57, 0x49, 0x4D, 0x50) with internal gold bit-pins.

Every gold pin is a set bit (MSB at the top, LSB at the bottom).
"""
from __future__ import annotations

import argparse
import json
import math
import pathlib

import bpy
from bpy_extras.object_utils import world_to_camera_view
from mathutils import Vector

# Real, verified 27-byte DNS query for `wimp.test.` (A / IN)
DNS_HEADER = bytes([0x57, 0x49, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
DNS_QNAME = bytes([0x04]) + b"wimp" + bytes([0x04]) + b"test" + bytes([0x00])
DNS_TAIL = bytes([0x00, 0x01, 0x00, 0x01])
DNS_QUERY = DNS_HEADER + DNS_QNAME + DNS_TAIL
assert len(DNS_QUERY) == 27

PITCH, THICK, HIGH, DEEP = 0.255, 0.220, 2.24, 0.84


def bits_of(octet: int) -> list[int]:
    return [(octet >> (7 - i)) & 1 for i in range(8)]


def reset_scene(samples: int, bounces: int = 16, exposure: float = 0.15):
    bpy.ops.wm.read_factory_settings(use_empty=True)
    s = bpy.context.scene
    s.render.engine = "CYCLES"
    prefs = bpy.context.preferences.addons["cycles"].preferences
    for kind in ("OPTIX", "CUDA"):
        try:
            prefs.compute_device_type = kind
        except TypeError:
            continue
        prefs.get_devices()
        if any(d.type == kind for d in prefs.devices):
            for d in prefs.devices:
                d.use = d.type == kind
            s.cycles.device = "GPU"
            break
    c = s.cycles
    c.samples = samples
    c.use_adaptive_sampling = True
    c.adaptive_threshold = 0.015
    c.use_denoising = True
    c.denoiser = "OPENIMAGEDENOISE"
    c.denoising_input_passes = "RGB_ALBEDO_NORMAL"
    c.denoising_use_gpu = True
    c.max_bounces = bounces
    c.transmission_bounces = bounces
    c.transparent_max_bounces = bounces
    c.glossy_bounces = 8
    c.diffuse_bounces = 3
    c.sample_clamp_indirect = 6.0
    c.blur_glossy = 0.55
    c.caustics_reflective = False
    c.caustics_refractive = False
    s.render.film_transparent = False
    s.render.image_settings.file_format = "PNG"
    s.render.image_settings.color_mode = "RGB"
    s.render.image_settings.color_depth = "8"
    s.view_settings.view_transform = "AgX"
    s.view_settings.look = "AgX - Medium High Contrast"
    s.view_settings.exposure = exposure
    s.render.use_persistent_data = True
    w = bpy.data.worlds.new("obsidian")
    w.use_nodes = True
    w.node_tree.nodes["Background"].inputs[0].default_value = (0.0, 0.0, 0.0, 1.0)
    s.world = w
    return s


def _principled(name: str, **kwargs):
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    b = m.node_tree.nodes["Principled BSDF"]
    for key, val in kwargs.items():
        b.inputs[key].default_value = val
    return m, m.node_tree, b


def metal(name: str, color: tuple[float, float, float], rough: float, grain: float = 0.0, vary: float = 0.05):
    m, t, b = _principled(name, **{"Base Color": (*color, 1.0), "Metallic": 1.0, "Roughness": rough})
    co = t.nodes.new("ShaderNodeTexCoord")
    big = t.nodes.new("ShaderNodeTexNoise")
    big.inputs["Scale"].default_value = 3.2
    big.inputs["Detail"].default_value = 5
    t.links.new(co.outputs["Object"], big.inputs["Vector"])
    r = t.nodes.new("ShaderNodeMapRange")
    r.inputs["To Min"].default_value = max(0.04, rough - vary)
    r.inputs["To Max"].default_value = min(0.95, rough + vary)
    t.links.new(big.outputs[0], r.inputs["Value"])
    t.links.new(r.outputs[0], b.inputs["Roughness"])
    if grain:
        n = t.nodes.new("ShaderNodeTexNoise")
        n.inputs["Scale"].default_value = 820.0
        n.inputs["Detail"].default_value = 2
        t.links.new(co.outputs["Object"], n.inputs["Vector"])
        bump = t.nodes.new("ShaderNodeBump")
        bump.inputs["Strength"].default_value = grain
        bump.inputs["Distance"].default_value = 0.002
        t.links.new(n.outputs[0], bump.inputs["Height"])
        t.links.new(bump.outputs[0], b.inputs["Normal"])
    return m


def make_materials() -> dict:
    return {
        "aluminium": metal("aluminium", (0.64, 0.635, 0.62), 0.34, 0.22),
        "titanium": metal("titanium", (0.36, 0.345, 0.33), 0.29, 0.18),
        "steel": metal("steel", (0.50, 0.505, 0.525), 0.20, 0.10),
        "black": metal("black", (0.065, 0.067, 0.075), 0.33, 0.26),
        "gold": metal("gold", (1.0, 0.64, 0.27), 0.18, 0.0, vary=0.03),
        "glass": _principled(
            "glass",
            **{
                "Base Color": (0.97, 0.985, 1.0, 1.0),
                "Transmission Weight": 1.0,
                "Roughness": 0.015,
                "IOR": 1.46,
            },
        )[0],
        "floor": _principled(
            "floor",
            **{
                "Base Color": (0.002, 0.002, 0.0025, 1.0),
                "Roughness": 0.15,
                "Specular IOR Level": 0.48,
            },
        )[0],
    }


def smooth(o, mat, bevel: float = 0.0, segments: int = 3, angle: float = 35.0):
    o.data.materials.clear()
    o.data.materials.append(mat)
    for p in o.data.polygons:
        p.use_smooth = True
    if bevel:
        b = o.modifiers.new("bevel", "BEVEL")
        b.width = bevel
        b.segments = segments
        b.limit_method = "ANGLE"
        b.angle_limit = math.radians(angle)
        b.harden_normals = True
    return o


def box(size, at, mat, bevel: float = 0.011, segments: int = 3):
    bpy.ops.mesh.primitive_cube_add(size=1.0, location=at)
    o = bpy.context.object
    o.scale = size
    bpy.ops.object.transform_apply(location=False, rotation=False, scale=True)
    return smooth(o, mat, bevel, segments)


def rod(r: float, a, b, mat, bevel: float = 0.0, verts: int = 36):
    va, vb = Vector(a), Vector(b)
    bpy.ops.mesh.primitive_cylinder_add(radius=r, depth=(vb - va).length, vertices=verts, location=(va + vb) / 2.0)
    o = bpy.context.object
    o.rotation_euler = (vb - va).to_track_quat("Z", "Y").to_euler()
    return smooth(o, mat, bevel, 3)


def cut(o, cutters):
    bpy.ops.object.select_all(action="DESELECT")
    for c in cutters:
        c.select_set(True)
    bpy.context.view_layer.objects.active = cutters[0]
    if len(cutters) > 1:
        bpy.ops.object.join()
    tool = bpy.context.object
    mod = o.modifiers.new("cut", "BOOLEAN")
    mod.object = tool
    mod.solver = "EXACT"
    o.modifiers.move(len(o.modifiers) - 1, 0)
    bpy.context.view_layer.objects.active = o
    bpy.ops.object.modifier_apply(modifier="cut")
    bpy.data.objects.remove(tool)
    for p in o.data.polygons:
        p.use_smooth = True


def floor_plane(m, z: float = 0.0):
    bpy.ops.mesh.primitive_plane_add(size=80.0, location=(0.0, 0.0, z))
    o = bpy.context.object
    o.data.materials.append(m["floor"])
    return o


def softbox(at, size, power: float, target=(0, 0, 1), color=(1, 1, 1), fade: str = "both", hide=()):
    d = bpy.data.lights.new("softbox", "AREA")
    d.shape = "RECTANGLE"
    d.size, d.size_y = size
    d.energy = power
    d.color = color
    o = bpy.data.objects.new("softbox", d)
    bpy.context.collection.objects.link(o)
    o.location = at
    o.rotation_euler = (Vector(target) - Vector(at)).to_track_quat("-Z", "Y").to_euler()
    o.visible_camera = False
    if fade:
        d.use_nodes = True
        t = d.node_tree
        e = next(n for n in t.nodes if n.type == "EMISSION")
        geo = t.nodes.new("ShaderNodeNewGeometry")
        sep = t.nodes.new("ShaderNodeSeparateXYZ")
        t.links.new(geo.outputs["Parametric"], sep.inputs[0])
        last = None
        for axis in ("X", "Y"):
            if fade != "both" and fade.upper() != axis:
                continue
            inv = t.nodes.new("ShaderNodeMath")
            inv.operation = "SUBTRACT"
            inv.inputs[0].default_value = 1.0
            t.links.new(sep.outputs[axis], inv.inputs[1])
            mul = t.nodes.new("ShaderNodeMath")
            mul.operation = "MULTIPLY"
            t.links.new(sep.outputs[axis], mul.inputs[0])
            t.links.new(inv.outputs[0], mul.inputs[1])
            pw = t.nodes.new("ShaderNodeMath")
            pw.operation = "MULTIPLY"
            t.links.new(mul.outputs[0], pw.inputs[0])
            pw.inputs[1].default_value = 4.0
            if last:
                both = t.nodes.new("ShaderNodeMath")
                both.operation = "MULTIPLY"
                t.links.new(last.outputs[0], both.inputs[0])
                t.links.new(pw.outputs[0], both.inputs[1])
                pw = both
            last = pw
        t.links.new(last.outputs[0], e.inputs["Strength"])
    if hide:
        col = bpy.data.collections.new("exclude")
        for x in hide:
            col.objects.link(x)
        for item in col.collection_objects:
            item.light_linking.link_state = "EXCLUDE"
        o.light_linking.receiver_collection = col
    return o


def set_camera(s, at, target, lens: float, size: tuple[int, int], shift=(0.0, 0.0), fstop=None, focus=None):
    d = bpy.data.cameras.new("camera")
    d.lens = lens
    d.sensor_fit = "HORIZONTAL"
    d.shift_x, d.shift_y = shift
    o = bpy.data.objects.new("camera", d)
    bpy.context.collection.objects.link(o)
    o.location = at
    o.rotation_euler = (Vector(target) - Vector(at)).to_track_quat("-Z", "Y").to_euler()
    if fstop and focus:
        d.dof.use_dof = True
        d.dof.aperture_fstop = fstop
        d.dof.focus_distance = (Vector(focus) - Vector(at)).length
    s.camera = o
    s.render.resolution_x, s.render.resolution_y = size
    s.render.resolution_percentage = 100
    return o


def plate(m, finish: str, octet: int, x: float, y: float = 0.0, z_base: float = 0.0, thick: float = THICK, high: float = HIGH, deep: float = DEEP):
    o = box((thick, deep, high), (x, y, z_base + high / 2.0), m[finish], bevel=0.0)
    front = y - deep / 2.0
    holes = []
    for i, bit in enumerate(bits_of(octet)):
        z = z_base + high - 0.12 - 0.125 - i * (high - 0.24) / 8.0
        if finish == "glass":
            if bit:
                rod(0.062, (x, front + 0.05, z), (x, y + deep / 2.0 - 0.05, z), m["gold"], bevel=0.016)
            continue
        holes.append(rod(0.072, (x, front - 0.09, z), (x, front + 0.34, z), m["black"]))
        if bit:
            rod(0.064, (x, front - 0.022, z), (x, front + 0.32, z), m["gold"], bevel=0.018)
    if holes:
        cut(o, holes)
    smooth(o, m[finish], bevel=0.009, segments=3)
    return o


def render_with_anchors(s, out_png: pathlib.Path, anchors: dict[str, tuple[float, float, float]]):
    out_png.parent.mkdir(parents=True, exist_ok=True)
    s.render.filepath = str(out_png)
    bpy.context.view_layer.update()
    spots = {}
    for k, p in anchors.items():
        v = world_to_camera_view(s, s.camera, Vector(p))
        spots[k] = [round(100.0 * v.x, 3), round(100.0 * (1.0 - v.y), 3)]
    out_png.with_suffix(".json").write_text(json.dumps(spots, indent=2), encoding="utf-8")
    bpy.ops.render.render(write_still=True)
    print(f"RENDERED {out_png} ({s.render.resolution_x}x{s.render.resolution_y})", flush=True)


def render_hero(out_dir: pathlib.Path, samples: int, phone: bool = False):
    s = reset_scene(samples=samples, bounces=14, exposure=0.20)
    m = make_materials()
    fl = floor_plane(m)

    n = len(DNS_QUERY)
    x0 = -(n - 1) * PITCH / 2.0

    def px(i: int) -> float:
        return x0 + i * PITCH

    for i, octet in enumerate(DNS_QUERY):
        if i < 2:
            fin = "titanium"       # ID: 0x5749 ("WI")
        elif i < 4:
            fin = "aluminium"      # Flags: 0x0100 (RD=1)
        elif i < 12:
            fin = "steel"          # Counts (QD=1, AN/NS/AR=0)
        elif i < 23:
            fin = "glass"          # QNAME: 04 wimp 04 test 00
        else:
            fin = "black"          # QTYPE=A, QCLASS=IN
        plate(m, fin, octet, px(i))

    # Studio softboxes — warm key upper left, cool rim behind, gentle reflections
    softbox((-5.4, -4.8, 5.8), (6.8, 2.8), 640, (0.0, 0.0, 1.1), (1.0, 0.96, 0.90), "both", [fl])
    softbox((0.2, 5.6, 4.4), (11.0, 1.8), 540, (0.2, 0.0, 1.3), (0.86, 0.93, 1.0), "both", [fl])
    softbox((0.0, -7.8, 1.2), (12.0, 2.8), 160, (0.0, 0.0, 1.1), (1.0, 0.98, 0.94), "both", [fl])
    softbox((6.5, -2.0, 3.0), (2.2, 4.8), 240, (1.0, 0.0, 1.2), (0.94, 0.97, 1.0), "both", [fl])
    # Subtle warm backlight solely for the glass QNAME section
    softbox((px(17), 3.4, 1.25), (3.4, 2.6), 34, (px(17), 0.0, 1.2), (1.0, 0.86, 0.66), "both", [fl])

    anchors = {
        "id": (0.5 * (px(0) + px(1)), -DEEP / 2.0, 0.0),
        "flags": (0.5 * (px(2) + px(3)), -DEEP / 2.0, 0.0),
        "counts": (0.5 * (px(4) + px(11)), -DEEP / 2.0, 0.0),
        "qname": (0.5 * (px(12) + px(22)), -DEEP / 2.0, 0.0),
        "tail": (0.5 * (px(23) + px(26)), -DEEP / 2.0, 0.0),
    }
    if not phone:
        set_camera(s, (-1.85, -10.4, 1.48), (0.25, 0.0, 0.96), 44.0, (1920, 820), shift=(0.0, -0.04))
        render_with_anchors(s, out_dir / "hero_d.png", anchors)
    else:
        # Tight frame around the 11 luminous glass `wimp.test.` plates
        set_camera(s, (px(16.6), -5.6, 1.40), (px(17.2), 0.0, 1.05), 50.0, (1080, 960), shift=(0.0, -0.03))
        render_with_anchors(s, out_dir / "hero_p.png", anchors)


def render_gate(out_dir: pathlib.Path, samples: int):
    s = reset_scene(samples=samples, bounces=14, exposure=0.22)
    m = make_materials()
    fl = floor_plane(m)

    # Machined rail spanning both sides of the gold boundary gate
    box((9.8, 0.36, 0.09), (0.0, 0.0, 0.045), m["steel"], bevel=0.010)
    # Recessed dark base flange on the left (untrusted lane)
    box((4.1, 1.35, 0.06), (-2.45, 0.0, 0.03), m["black"], bevel=0.008)

    # Central precision boundary gantry + gold stop-bulkhead at x = 0 (rear pillar keeps front clear)
    box((0.24, 0.32, 3.20), (0.0, 0.96, 1.60), m["titanium"], bevel=0.012)
    box((0.36, 2.15, 0.22), (0.0, 0.08, 3.12), m["titanium"], bevel=0.014)
    # Gold vertical stop blade separating untrusted bytes (left) from validated glass (right)
    box((0.12, 1.40, 2.58), (0.0, 0.0, 1.42), m["gold"], bevel=0.012)
    # Locking pin bolts on top of the gate
    rod(0.085, (-0.14, -0.35, 2.86), (0.14, -0.35, 2.86), m["steel"], bevel=0.014)
    rod(0.085, (-0.14, 0.35, 2.86), (0.14, 0.35, 2.86), m["steel"], bevel=0.014)

    # Left lane (blocked): raw `-f/et` bytes (0x2D 66 2F 65 74) in black anodised
    bad_bytes = b"-f/et"
    for i, octet in enumerate(bad_bytes):
        x = -0.38 - (len(bad_bytes) - 1 - i) * 0.36
        plate(m, "black", octet, x, y=0.0, z_base=0.09, thick=0.22, high=2.16, deep=0.80)

    # Right lane (validated): `wimp` bytes (0x77 69 6D 70) in luminous fused silica glass
    good_bytes = b"wimp"
    for i, octet in enumerate(good_bytes):
        x = 0.72 + i * 0.42
        plate(m, "glass", octet, x, y=0.0, z_base=0.09, thick=0.22, high=2.16, deep=0.80)

    softbox((-5.2, -5.0, 5.2), (5.5, 2.4), 560, (-0.5, 0.0, 1.2), (1.0, 0.96, 0.90), "both", [fl])
    softbox((1.2, 5.2, 4.2), (9.5, 1.8), 490, (0.5, 0.0, 1.3), (0.86, 0.93, 1.0), "both", [fl])
    softbox((0.8, -7.2, 1.3), (9.0, 2.6), 160, (0.0, 0.0, 1.2), (1.0, 0.98, 0.94), "both", [fl])
    softbox((5.2, -2.5, 2.8), (2.2, 4.2), 260, (1.2, 0.0, 1.2), (0.95, 0.98, 1.0), "both", [fl])
    softbox((1.35, 3.0, 1.25), (2.8, 2.4), 24, (1.35, 0.0, 1.2), (1.0, 0.87, 0.67), "both", [fl])

    anchors = {
        "bad": (-0.38 - 2 * 0.36, -0.40, 2.28),
        "gate": (0.0, -0.60, 3.24),
        "good": (0.72 + 1.5 * 0.42, -0.40, 2.28),
    }
    set_camera(s, (-1.15, -9.6, 1.72), (0.08, 0.0, 1.42), 36.0, (1920, 760), shift=(0.0, -0.02))
    render_with_anchors(s, out_dir / "gate_d.png", anchors)


def render_wimp_plates(out_dir: pathlib.Path, samples: int):
    s = reset_scene(samples=samples, bounces=16, exposure=0.18)
    m = make_materials()
    fl = floor_plane(m)

    word = b"WIMP"
    gap = 0.86
    x0 = -(len(word) - 1) * gap / 2.0
    anchors = {}
    for i, octet in enumerate(word):
        x = x0 + i * gap
        plate(m, "glass", octet, x, y=0.0, z_base=0.0, thick=0.27, high=2.36, deep=0.88)
        anchors[f"p{i}"] = (x, -0.44, 0.0)

    softbox((-4.6, -4.4, 5.2), (4.8, 2.2), 520, (0.0, 0.0, 1.2), (1.0, 0.96, 0.89), "both", [fl])
    softbox((0.0, 5.2, 4.0), (8.2, 1.6), 520, (0.0, 0.0, 1.2), (0.86, 0.93, 1.0), "both", [fl])
    softbox((0.0, -6.6, 1.0), (7.5, 2.4), 130, (0.0, 0.0, 1.1), (1.0, 0.97, 0.92), "both", [fl])
    softbox((4.8, -1.8, 2.8), (1.8, 4.2), 230, (0.5, 0.0, 1.2), (0.94, 0.97, 1.0), "both", [fl])
    softbox((0.0, 3.0, 1.2), (4.4, 2.4), 18, (0.0, 0.0, 1.2), (1.0, 0.86, 0.66), "both", [fl])

    set_camera(s, (0.0, -12.4, 1.48), (0.0, 0.0, 1.08), 40.0, (1920, 760), shift=(0.0, -0.02))
    render_with_anchors(s, out_dir / "wimp_d.png", anchors)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--samples", type=int, default=112)
    ap.add_argument("--only", choices=("all", "hero_d", "hero_p", "gate_d", "wimp_d"), default="all")
    args = ap.parse_args()
    out = pathlib.Path(args.out)
    if args.only in ("all", "hero_d"):
        render_hero(out, args.samples, phone=False)
    if args.only in ("all", "hero_p"):
        render_hero(out, args.samples, phone=True)
    if args.only in ("all", "gate_d"):
        render_gate(out, args.samples)
    if args.only in ("all", "wimp_d"):
        render_wimp_plates(out, args.samples)


if __name__ == "__main__":
    main()
