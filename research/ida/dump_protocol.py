"""
IDAPython headless pass #2: recover the PROTOCOL layer.

We know the device I/O primitives:
  - sub_43B950 : app's device finder (matches VID/PID + UsagePage 0xFFFF/Usage 1)
  - sub_44B390 : hidapi hid_get_feature_report (IOCTL_HID_GET_FEATURE)
  - sub_44B1C0 : hidapi hid_open_path
  - sub_44AD40 : hidapi hid_enumerate
  - GetProcAddress-loaded HidD_SetFeature / HidD_GetFeature / hid.dll funcs

Goal: find the higher-level callers that BUILD report buffers and SEND them,
and resolve the GetProcAddress function pointers so we can name the
hid_send_feature_report / hid_write / hid_read wrappers, then decompile all
of the protocol-layer callers.

Output file passed as ARGV[1].
"""
import ida_auto, ida_hexrays, ida_funcs, idautils, idc, idaapi, ida_bytes, ida_name

OUT = idc.ARGV[1] if len(idc.ARGV) > 1 else "protocol.txt"

ida_auto.auto_wait()
hx = ida_hexrays.init_hexrays_plugin()

def fname(ea):
    return idc.get_func_name(ea) or ("0x%X" % ea)

def callers_of(ea):
    out = set()
    for x in idautils.XrefsTo(ea, 0):
        f = ida_funcs.get_func(x.frm)
        if f:
            out.add(f.start_ea)
    return out

def decomp(ea):
    if hx:
        try:
            cf = ida_hexrays.decompile(ea)
            if cf:
                return str(cf)
        except Exception as e:
            return "<decompile failed: %s>" % e
    return "<no hexrays>"

# --- 1. Resolve GetProcAddress-loaded hid.dll pointers by string ---------
proc_strings = [
    "HidD_SetFeature", "HidD_GetFeature", "HidD_GetAttributes",
    "HidD_GetPreparsedData", "HidP_GetCaps", "HidD_FreePreparsedData",
    "HidD_GetProductString", "HidD_GetManufacturerString",
    "HidD_GetSerialNumberString", "HidD_GetIndexedString",
    "HidD_SetNumInputBuffers", "HidD_FlushQueue",
]
string_eas = {}   # text -> ea
for s in idautils.Strings():
    txt = str(s)
    if txt in proc_strings:
        string_eas[txt] = s.ea

lines = []
lines.append("=== GetProcAddress hid.dll string references ===")
for txt, ea in sorted(string_eas.items()):
    refs = [ "0x%X in %s" % (x.frm, fname(x.frm)) for x in idautils.XrefsTo(ea, 0) ]
    lines.append("  %-28s @0x%X  refs: %s" % (txt, ea, refs))

# --- 2. Seed device-layer functions; collect their callers (protocol) ----
# names may not resolve; use fixed EAs discovered in pass #1
SEEDS = {
    "app_find_device(sub_43B950)": 0x43B950,
    "hid_get_feature(sub_44B390)": 0x44B390,
    "hid_open_path(sub_44B1C0)":   0x44B1C0,
    "hid_enumerate(sub_44AD40)":   0x44AD40,
    "read4(sub_43C0D0)":           0x43C0D0,
}

protocol_funcs = set()
lines.append("\n=== callers of device-layer functions (protocol layer) ===")
for label, ea in SEEDS.items():
    cs = callers_of(ea)
    lines.append("  %s <- %s" % (label, ", ".join(sorted(fname(c) for c in cs)) or "(none)"))
    protocol_funcs |= cs

# also add callers-of-callers for the device finder (2 levels) to catch the
# top-level "connect + handshake" routine
level2 = set()
for c in list(callers_of(0x43B950)) + list(callers_of(0x44B1C0)):
    level2 |= callers_of(c)
protocol_funcs |= level2

lines.append("\n=== protocol-layer functions to decompile: %d ===" % len(protocol_funcs))
for ea in sorted(protocol_funcs):
    lines.append("  %s @ 0x%X" % (fname(ea), ea))

# --- 3. Decompile them ----------------------------------------------------
body = []
for ea in sorted(protocol_funcs):
    body.append("\n\n" + "=" * 90)
    body.append("FUNCTION %s @ 0x%X" % (fname(ea), ea))
    body.append("=" * 90)
    body.append(decomp(ea))

with open(OUT, "w") as fh:
    fh.write("\n".join(lines))
    fh.write("\n")
    fh.write("\n".join(body))

print("[dump_protocol] wrote %s (%d protocol funcs)" % (OUT, len(protocol_funcs)))
idc.qexit(0)
