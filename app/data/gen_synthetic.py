# -*- coding: utf-8 -*-
"""生成带完整 kallsyms(6.4+ 布局) + 内嵌 .BTF 的合成 kernel Image，用于端到端冒烟测试。
BTF 的结构偏移取上游 6.6 模板值，使 WacomCalib.validate 的几何约束成立。"""
import struct, json, os

BASE = 0xffffffc008000000
N, M = 32768, 128
SPECIAL = ["_text", "prepare_creds", "kmem_cache_alloc", "cap_last_cap",
           "uhid_device_add_worker", "input_inject_event", "selinux_state", "init_cred",
           "__per_cpu_offset", "runqueues", "input_dev_list", "cred"]
names = [SPECIAL[i] if i < len(SPECIAL) else "sym_%d" % i for i in range(N)]
idx = {n: i for i, n in enumerate(names)}

# ---- BTF ----
STR = bytearray(b"\x00")
stroff = {}
def s(x):
    if x not in stroff:
        stroff[x] = len(STR)
        STR.extend(x.encode() + b"\x00")
    return stroff[x]

K_STRUCT, K_PTR, K_INT = 4, 2, 1
types = []          # (name, kind, size_or_type, members[(name, type_id, byte_off)], extra_bytes)
def add(name, kind, size=0, members=(), extra=b""):
    types.append([name, kind, size, list(members), extra])
    return len(types)   # id 从 1 起

INT = add("", K_INT, 4, (), struct.pack("<I", 0x01000000))
RCU = add("rcu_head", K_STRUCT, 16)
WQH = add("wait_queue_head", K_STRUCT, 16, [("head", INT, 0)])
WORK = add("work_struct", K_STRUCT, 32, [("func", INT, 24)])
UHID_EV = add("uhid_event", K_STRUCT, 8)
PTR_EV = add("", K_PTR, UHID_EV)

tpl = json.load(open(os.path.join(os.path.dirname(__file__), '..', 'assets', 'payload', 'wacom', 'profile-6.6.json')))
def k(x): return tpl[x]

CRED = add("cred", K_STRUCT, k("cred_bytes"), [
    ("uid", INT, k("cred_uid_off")), ("euid", INT, k("cred_euid_off")),
    ("securebits", INT, k("cred_securebits_off")),
    ("cap_permitted", INT, k("cred_cap_permitted_off")),
    ("cap_effective", INT, k("cred_cap_effective_off")),
    ("cap_bset", INT, k("cred_cap_bset_off")),
    ("security", INT, k("cred_security_off")), ("user", INT, k("cred_user_off")),
    ("user_ns", INT, k("cred_user_ns_off")), ("rcu", INT, k("cred_rcu_off"))])
TASK = add("task_struct", K_STRUCT, 8192, [
    ("cred", INT, k("ts_off_cred")), ("real_cred", INT, k("ts_off_real_cred")),
    ("comm", INT, k("ts_off_comm"))])
RQ = add("rq", K_STRUCT, 8192, [("curr", INT, k("rq_off_curr")), ("idle", INT, k("rq_off_idle"))])
IDEV = add("input_dev", K_STRUCT, k("input_dev_size"), [
    (n, INT, k(key)) for n, key in
    (("evbit", "input_dev_evbit_off"), ("swbit", "input_dev_swbit_off"),
     ("grab", "input_dev_grab_off"), ("event_lock", "input_dev_event_lock_off"),
     ("num_vals", "input_dev_num_vals_off"), ("max_vals", "input_dev_max_vals_off"),
     ("vals", "input_dev_vals_off"), ("absbit", "input_dev_absbit_off"),
     ("absinfo", "input_dev_absinfo_off"), ("event", "input_dev_event_off"),
     ("h_list", "input_dev_hlist_off"), ("inhibited", "input_dev_inhibited_off"),
     ("id", "input_dev_id_off"), ("node", "input_dev_node_off"))])
IH = add("input_handle", K_STRUCT, k("input_handle_size"), [
    ("dev", INT, k("input_handle_dev_off")), ("handler", INT, k("input_handle_handler_off")),
    ("events", INT, k("input_handle_events_off"))])
ABSI = add("input_absinfo", K_STRUCT, k("absinfo_size"))
IHANDLER = add("input_handler", K_STRUCT, 128, [("event", INT, 8)])
UHID = add("uhid_device", K_STRUCT, 10000, [
    ("waitq", WQH, k("uhid_waitq_self")),
    ("outq", PTR_EV, k("uhid_outq_off")),
    ("worker", WORK, k("uhid_worker_off"))])

tbuf = bytearray()
for name, kind, size, members, extra in types:
    tbuf += struct.pack("<III", s(name) if name else 0, len(members) | (kind << 24), size)
    for mn, mt, bo in members:
        tbuf += struct.pack("<III", s(mn), mt, bo * 8)
    tbuf += extra
btf = bytearray(struct.pack("<HBBIIIII", 0xeb9f, 1, 0, 24, 0, len(tbuf), len(tbuf), len(STR)))
btf += tbuf + STR

# ---- kallsyms (6.4+ 布局) ----
toks = [bytes([0x21 + (i % 94)]) for i in range(256)]
tmap = {}
for i, t in enumerate(toks):
    if t not in tmap: tmap[t] = i
type_tok = tmap[b"T"]
nm = bytearray()
marker_pos = []
for i, n in enumerate(names):
    if i % 256 == 0: marker_pos.append(len(nm))
    nm.append(len(n) + 1)
    nm.append(type_tok)
    for c in n.encode(): nm.append(tmap.get(bytes([c]), type_tok))
names_start = 0x1000
markers_off = (names_start + len(nm) + 3) & ~3
table_off = (markers_off + 4 * M + 7) & ~7
ti_off = table_off + 512
offsets_off = (ti_off + 512 + 3) & ~3
base_off = (offsets_off + 4 * N + 7) & ~7
img = bytearray(base_off + 8)
img[names_start:names_start + len(nm)] = nm
for i, v in enumerate(marker_pos): struct.pack_into("<I", img, markers_off + 4 * i, v)
for i, t in enumerate(toks): img[table_off + 2 * i:table_off + 2 * i + 2] = t + b"\x00"
for i in range(256): struct.pack_into("<H", img, ti_off + 2 * i, 2 * i)
for i in range(N): struct.pack_into("<I", img, offsets_off + 4 * i, i * 4)
struct.pack_into("<Q", img, base_off, BASE)
pc = idx["prepare_creds"] * 4
tgt = idx["kmem_cache_alloc"] * 4
struct.pack_into("<I", img, pc, 0x94000000 | (((tgt - pc) // 4) & 0x03ffffff))
struct.pack_into("<I", img, idx["cap_last_cap"] * 4, 40)
img += btf

out = os.path.join(os.path.dirname(__file__), '..', 'test', 'synthetic_kernel.bin')
open(out, 'wb').write(img)
print("wrote", out, len(img), "bytes; BTF", len(btf), "bytes;", len(types), "types")
print("names@%d markers@%d table@%d offsets@%d base@%d btf@%d" %
      (names_start, markers_off, table_off, offsets_off, base_off, base_off + 8))
