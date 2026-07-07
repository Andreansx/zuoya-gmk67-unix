"""
Pass #3: pin down the SEND path (HidD_SetFeature) and the app's HID device class.

1. Disassemble sub_44AC30 to find the global that receives the
   GetProcAddress("HidD_SetFeature") result, then follow: global -> callers
   (= hid_send_feature_report) -> their callers (= protocol commands).
2. Dump every function whose start EA is in the app's HID device-class cluster
   [0x43B700, 0x43C200) plus the hidapi wrappers sub_449B80/sub_449EF0/sub_44A130.
3. For the send wrapper, also list its callers so we can find command builders.
"""
import ida_auto, ida_hexrays, ida_funcs, idautils, idc, idaapi, ida_ua

OUT = idc.ARGV[1] if len(idc.ARGV) > 1 else "protocol3.txt"
ida_auto.auto_wait()
hx = ida_hexrays.init_hexrays_plugin()

def fname(ea): return idc.get_func_name(ea) or ("0x%X" % ea)
def decomp(ea):
    if hx:
        try:
            cf = ida_hexrays.decompile(ea)
            if cf: return str(cf)
        except Exception as e:
            return "<decompile failed: %s>" % e
    return "<no hexrays>"
def callers_of(ea):
    out = set()
    for x in idautils.XrefsTo(ea, 0):
        f = ida_funcs.get_func(x.frm)
        if f: out.add(f.start_ea)
    return out

lines = []

# --- 1. find the global storing HidD_SetFeature ptr -----------------------
# GetProcAddress result is in EAX right after the call at 0x44ACAE-ish; the
# following 'mov <global>, eax' is the store. Walk instructions in sub_44AC30
# and record mov [global], eax that follow a call to GetProcAddress, pairing
# with the immediately-preceding pushed string.
set_feature_global = None
func = ida_funcs.get_func(0x44AC30)
if func:
    last_str = None
    ea = func.start_ea
    while ea < func.end_ea:
        mnem = idc.print_insn_mnem(ea)
        if mnem == "push":
            op = idc.get_operand_value(ea, 0)
            s = idc.get_strlit_contents(op)
            if s:
                try: last_str = s.decode()
                except: last_str = str(s)
        elif mnem == "mov":
            # mov dword_XXXX, eax
            if idc.get_operand_type(ea, 1) == idc.o_reg and idc.print_operand(ea,1) == "eax" \
               and idc.get_operand_type(ea, 0) == idc.o_mem:
                tgt = idc.get_operand_value(ea, 0)
                lines.append("  store -> %s (0x%X) after string=%r" % (idc.get_name(tgt) or hex(tgt), tgt, last_str))
                if last_str == "HidD_SetFeature":
                    set_feature_global = tgt
        ea = idc.next_head(ea, func.end_ea)

lines.insert(0, "=== stores in sub_44AC30 (GetProcAddress -> global) ===")
lines.append("\nHidD_SetFeature global = %s" % (hex(set_feature_global) if set_feature_global else "NOT FOUND"))

send_wrappers = set()
if set_feature_global:
    cs = callers_of(set_feature_global)
    lines.append("callers of HidD_SetFeature ptr (hid_send_feature_report): %s" %
                 ", ".join(sorted(fname(c) for c in cs)))
    send_wrappers |= cs

# callers of the send wrapper = protocol command builders
cmd_builders = set()
for w in send_wrappers:
    cs = callers_of(w)
    lines.append("  callers of %s: %s" % (fname(w), ", ".join(sorted(fname(c) for c in cs))))
    cmd_builders |= cs

# --- 2. gather functions to decompile ------------------------------------
targets = set()
# device-class cluster
for f_ea in idautils.Functions(0x43B700, 0x43C200):
    targets.add(f_ea)
# hidapi wrappers + send wrappers + command builders
for e in [0x449B80, 0x449EF0, 0x44A130, 0x443820]:
    targets.add(e)
targets |= send_wrappers
targets |= cmd_builders

lines.append("\n=== functions to decompile: %d ===" % len(targets))
for ea in sorted(targets):
    lines.append("  %s @ 0x%X  callers=[%s]" %
                 (fname(ea), ea, ", ".join(sorted(fname(c) for c in callers_of(ea)))))

body = []
for ea in sorted(targets):
    body.append("\n\n" + "="*90)
    body.append("FUNCTION %s @ 0x%X" % (fname(ea), ea))
    body.append("="*90)
    body.append(decomp(ea))

with open(OUT, "w") as fh:
    fh.write("\n".join(lines) + "\n" + "\n".join(body))
print("[dump_protocol3] wrote %s" % OUT)
idc.qexit(0)
