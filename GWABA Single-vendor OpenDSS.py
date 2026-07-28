###############################################################################
#  Fully-Greedy Branch Search + OpenDSS Co-Simulation impact (multi-v/device)
#  ENFORCING BOTH CONSTRAINTS:
#    - v-safe: a vulnerability string cannot repeat along a path
#    - device-safe: a device (by device_name) cannot repeat along a path
#  - Per-run, per-device: sample up to k v's from that device TYPE's allowed pool
#  - Node values are per-v via fixed_value_for_v(v)
#  - Path carries (node_id, chosen_v) elements; impact uses (DEVcode, chosen_v)
#  - Statuslist semantics: unique (DEVcode, v) pairs; run-wide (I,A) flags cached
#  - 100 demo runs
###############################################################################

import math
import random
import hashlib
import os
import pathlib
from typing import Dict, List, Tuple, Optional

import numpy as np
import networkx as nx
# Optional preview
# import matplotlib.pyplot as plt

# ─────────────────────────────────────────────────────────────────────────────
#  Value for a vulnerability (deterministic)
# ─────────────────────────────────────────────────────────────────────────────
def pretty_step(G: nx.DiGraph, n: str, v: str) -> str:
    """Clean line showing only actual (device, v) and its value."""
    if n == "start":
        return "start (start) [v=none] [value=1.0000]"
    dn = G.nodes[n]['device_name']
    return f"{dn} [v={v}] [value={fixed_value_for_v(v):.4f}]"

def print_path_clean(G: nx.DiGraph, path: List[Tuple[str, str]], product: float = None, impact: float = None, total: float = None, header: str = None) -> None:
    """Pretty printer for a path; hides node-id stub vuln."""
    if header:
        print(header)
    for (n, v) in path:
        print("  " + pretty_step(G, n, v))
    if product is not None:
        print(f"  Product = {product:.4f}")
    if impact is not None:
        print(f"  Impact  = {impact:.4f}")
    if total is not None:
        print(f"  Total   = {total:.4f}")
    if any(x is not None for x in (product, impact, total)):
        print()

def fixed_value_for_v(v: str, table: Optional[Dict[str, float]] = None) -> float:
    if table and v in table:
        return table[v]
    seed = int.from_bytes(hashlib.sha256(v.encode()).digest()[:8], "big")
    rng = random.Random(seed)
    return round(rng.uniform(0.1, 1.0), 4)

# ─────────────────────────────────────────────────────────────────────────────
#  Graph build (node 'v' is placeholder; real v's per-device set later)
# ─────────────────────────────────────────────────────────────────────────────

def parse_vuln_list(prompt: str) -> List[str]:
    raw = input(prompt).strip()
    if not raw:
        return []
    return [tok.strip() for tok in raw.split(",") if tok.strip()]

def choose_vuln(allowed: List[str], rng: random.Random) -> str:
    return rng.choice(allowed) if allowed else "none"

def add_device_nodes(
    G: nx.DiGraph,
    prefix: str,
    count: int,
    allowed_vulns: Dict[str, List[str]],
    rng: random.Random
) -> List[str]:
    """Add nodes of a given device prefix; node id carries selected vuln stub."""
    nodes: List[str] = []
    for i in range(count):
        device_name = f"{prefix}{i+1}"
        v_stub = choose_vuln(allowed_vulns.get(prefix, []), rng)
        node_id = f"{device_name}#{v_stub}"
        G.add_node(
            node_id,
            device_type=prefix,
            device_name=device_name,
            vuln=v_stub,
            disp=f"{device_name} [{v_stub}]"
        )
        nodes.append(node_id)
    return nodes

# ─────────────────────────────────────────────────────────────────────────────
# Graph with batteries connected ONLY to switches
# ─────────────────────────────────────────────────────────────────────────────

def build_device_graph_start_to_hmi_vuln(
    num_ieds: int,
    num_inverters: int,
    num_switches: int,
    num_rtacs: int,
    num_hmis: int,
    num_firewalls: int,
    num_routers: int,
    num_batteries: int,
    allowed_vulns: Dict[str, List[str]],
    seed: int = 42
) -> Tuple[nx.DiGraph, List[List[str]]]:
    """
    Rules:
    - start → all HMI nodes (as in your version).
    - Server ↔ Workstation.
    - Server and Workstation → {HMI, Router, Firewall, RTAC}.
    - Fully-connected directed subgraph among: IED, Inverter, Switch, RTAC, HMI, Firewall, Router.
    - Batteries are EXCLUDED from the fully-connected subgraph and connect ONLY with Switches (bidirectional).
    """
    rng = random.Random(seed)
    G = nx.DiGraph()
    G.add_node("start", device_type="meta", device_name="start", vuln="none", disp="start")

    # Fixed nodes
    for fixed in ["Server", "Workstation"]:
        v_stub = choose_vuln(allowed_vulns.get(fixed, []), rng)
        node_id = f"{fixed}#{v_stub}"
        G.add_node(node_id, device_type=fixed, device_name=fixed, vuln=v_stub, disp=f"{fixed} [{v_stub}]")

    server = next(n for n in G.nodes if G.nodes[n].get("device_type") == "Server")
    workstation = next(n for n in G.nodes if G.nodes[n].get("device_type") == "Workstation")

    # Dynamic nodes
    ieds       = add_device_nodes(G, "IED",      num_ieds,      allowed_vulns, rng)
    inverters  = add_device_nodes(G, "Inverter", num_inverters, allowed_vulns, rng)
    switches   = add_device_nodes(G, "Switch",   num_switches,  allowed_vulns, rng)
    rtacs      = add_device_nodes(G, "RTAC",     num_rtacs,     allowed_vulns, rng)
    hmis       = add_device_nodes(G, "HMI",      num_hmis,      allowed_vulns, rng)
    firewalls  = add_device_nodes(G, "Firewall", num_firewalls, allowed_vulns, rng)
    routers    = add_device_nodes(G, "Router",   num_routers,   allowed_vulns, rng)
    batteries  = add_device_nodes(G, "Battery",  num_batteries, allowed_vulns, rng)

    # Build edge sets
    fully_connected = ieds + inverters + switches + rtacs + hmis + firewalls + routers  # exclude batteries

    # start → HMIs
    for hmi in hmis:
        G.add_edge("start", server)
        G.add_edge("start", workstation)

    # Server ↔ Workstation
    G.add_edge(server, workstation)
    G.add_edge(workstation, server)

    # Server/Workstation → {HMI, Router, Firewall, RTAC}
    for dev in hmis + routers + firewalls + rtacs:
        G.add_edge(server, dev)
        G.add_edge(workstation, dev)

    # Fully-connected directed subgraph (excluding batteries)
    for i, d1 in enumerate(fully_connected):
        for j, d2 in enumerate(fully_connected):
            if i != j:
                G.add_edge(d1, d2)

    # Batteries connect ONLY with Switches (bidirectional)
    for bat in batteries:
        for sw in switches:
            G.add_edge(bat, sw)
            G.add_edge(sw, bat)

    # Layers (place batteries near/below switches for clarity)
    layers = [
        ["start"],
        hmis,
        [server, workstation],
        switches + inverters,
        batteries,
        ieds + rtacs + firewalls + routers,
    ]

    G.graph["allowed_vulns"] = allowed_vulns
    return G, layers

# ─────────────────────────────────────────────────────────────────────────────
# Deterministic per-run vuln options (covers Battery too)
# ─────────────────────────────────────────────────────────────────────────────

def prepare_run(
    G: nx.DiGraph,
    run_seed: int,
    allowed_vulns: Optional[Dict[str, List[str]]] = None,
    k_per_device: int = 1
) -> None:
    """
    For each device node, deterministically assign a per-node list `v_list` of up to k_per_device
    allowed vulnerabilities (rotating start index by node order). Works for all types including Battery.
    """
    if allowed_vulns is not None:
        G.graph['allowed_vulns'] = allowed_vulns

    def ordered_device_nodes_of_type(dtype: str) -> List[str]:
        items = []
        for n in G.nodes:
            if n == "start":
                continue
            if G.nodes[n].get("device_type") == dtype:
                dname = G.nodes[n].get("device_name", n.split("#")[0])
                items.append((n, dname))
        import re
        def tail_num(name: str) -> int:
            m = re.search(r'(\d+)$', name)
            return int(m.group(1)) if m else 1
        items.sort(key=lambda t: tail_num(t[1]))
        return [n for (n, _) in items]

    # Start node fixed
    G.nodes["start"]["v_list"] = ["none"]
    G.nodes["start"]["device_name"] = "start"

    types_present = sorted({G.nodes[n].get("device_type") for n in G.nodes if n != "start"})
    for dtype in types_present:
        pool = list(G.graph.get("allowed_vulns", {}).get(dtype, []))
        nodes_of_type = ordered_device_nodes_of_type(dtype)
        if not nodes_of_type:
            continue
        if not pool:
            for n in nodes_of_type:
                dname = G.nodes[n].get("device_name", n.split("#")[0])
                G.nodes[n]["device_name"] = dname
                G.nodes[n]["v_list"] = ["none"]
            continue
        L = len(pool)
        k = max(1, min(k_per_device, L))
        for idx, n in enumerate(nodes_of_type):
            dname = G.nodes[n].get("device_name", n.split("#")[0])
            start_i = idx % L
            v_list = [pool[(start_i + j) % L] for j in range(k)]
            G.nodes[n]["device_name"] = dname
            G.nodes[n]["v_list"] = v_list

# ─────────────────────────────────────────────────────────────────────────────
# DEV code mapping (includes Battery as DEV13–DEV14)
# ─────────────────────────────────────────────────────────────────────────────

def build_dev_code_mapping(G: nx.DiGraph) -> Dict[str, str]:
    def collect(prefix: str):
        items = [(n, G.nodes[n]['device_name']) for n in G.nodes
                 if G.nodes[n].get('device_type') == prefix]
        def idx(name: str):
            import re
            m = re.search(r'(\d+)$', name)
            return int(m.group(1)) if m else 1
        # Return device_name in numeric order (e.g., Battery1, Battery2, …)
        return [name for _, name in sorted(items, key=lambda kv: idx(kv[1]))]

    mapping: Dict[str, str] = {}
    def assign(names, start, end):
        for i, name in enumerate(names):
            code_index = start + i
            if code_index > end:
                break
            mapping[name] = f"DEV{code_index:02d}"

    assign(collect("Inverter"),   1, 3)
    assign(collect("RTAC"),       4, 4)
    assign(collect("Switch"),     5, 6)
    assign(collect("IED"),        7, 9)
    assign(collect("HMI"),       10, 10)
    assign(collect("Firewall"),  11, 11)
    assign(collect("Router"),    12, 12)
    assign(collect("Battery"),   13, 14)  # Batteries explicitly mapped here
    assign(collect("Server"),    15, 15)
    assign(collect("Workstation"),16, 16)
    return mapping
# ─────────────────────────────────────────────────────────────────────────────
#  OpenDSS impact (replaces Pareto)
# ─────────────────────────────────────────────────────────────────────────────

def compute_opendss_impact(statuslist: list, feeders_base_dir: str, daily_mode: bool = True) -> float:
    """
    Runs the provided OpenDSS pipeline with the given statuslist and returns the computed 'returnvalue'.
    Expect feeder files under: feeders/123Bus_PV_OpenDSS_TestCopy/IEEE123Master.dss (relative to this script).
    """
    import py_dss_interface
    import csv

    # Setup paths (relative to this file by default)
    script_path = feeders_base_dir if feeders_base_dir else os.path.dirname(os.path.abspath(__file__))
    dss_file = pathlib.Path(script_path).joinpath("123Bus_PV_OpenDSS_TestCopy B 1.3", "IEEE123Master.dss")

    # Init DSS
    dss = py_dss_interface.DSS()
    dss.text(f"compile [{dss_file}]")

    # Mode selection
    m = 2 if daily_mode else 1

    # Redirects from IEEE123Master’s tail and Run script
    dss.text("Redirect IEEE123Loads.DSS")
    if m == 2:
        dss.text("Redirect IEEE123LoadsDaily.DSS")
    dss.text("Set VoltageBases = [4.16, 0.48]")
    dss.text("CalcVoltageBases")

    # Reg control adjustments and other run configs
    dss.text(f"RegControl.creg1a.maxtapchange=1 Delay=15")
    dss.text(f"RegControl.creg2a.maxtapchange=1 Delay=30")
    dss.text(f"RegControl.creg3a.maxtapchange=1 Delay=30")
    dss.text(f"RegControl.creg4a.maxtapchange=1 Delay=30")
    dss.text(f"RegControl.creg3c.maxtapchange=1 Delay=30")
    dss.text(f"RegControl.creg4b.maxtapchange=1 Delay=30")
    dss.text(f"RegControl.creg4c.maxtapchange=1 Delay=30")
    dss.text(f"Set MaxControlIter=30")
    dss.text(f"New EnergyMeter.Feeder Line.L115 1")

    # Attach PV/BESS/Monitors (singleDER versions as in your snippet)
    dss.text("Redirect (PVFile_singleDER.dss)")
    dss.text("Redirect (Monitors.dss)")
    dss.text("Redirect (BatteryFile_singleDER.dss")

    if m == 2:
        dss.text("Set Mode=daily")
        dss.text("Set stepsize=1h")
        dss.text("Set number=24")

    # ========== ATTACK CONDITIONS (apply rules from statuslist) ==========
    # statuslist format: [ ['DER01', ['DEVxx', ['vN', I, A]], ...], [N, TV] ]
    # iterate all DER entries except the last return group
    # Reference: statuslist = [ ['DER##', ['DEV##', ['v##', bI, bA], ...], ...], ..., [N,TV]]
    for i in range(0, len(statuslist) - 1):  # checks each DER in statuslist minus the return group
        for j in range(1, len(statuslist[i])):  # checks each device in DER[i], minus DER ID
            for k in range(1, len(statuslist[i][j])):  # check through the device vulnerabilities, minus Device ID

                # DEVICES 07-09: PROTECTION IEDs
                if statuslist[i][j][0] == 'DEV07' and statuslist[i][j][k][0] == 'v1':
                    if statuslist[i][j][k][2] == 0:  # check for Availability flag
                        dss.text('Open Line.L108pv1 term=1')  # disconnect IED#1
                if statuslist[i][j][0] == 'DEV08' and statuslist[i][j][k][0] == 'v8':
                    if statuslist[i][j][k][2] == 0:  # check for Availability flag
                        dss.text('Open Line.L108pv2 term=1')  # disconnect IED#2
                if statuslist[i][j][0] == 'DEV09' and statuslist[i][j][k][0] == 'v9':
                    if statuslist[i][j][k][2] == 0:  # check for Availability flag
                        dss.text('Open Line.L108pv3 term=1')  # disconnect IED#3

                # DEVICES 05-06: SWITCH
                if statuslist[i][j][0] == 'DEV05' and statuslist[i][j][k][0] == 'v5':
                    if statuslist[i][j][k][2] == 0:  # check for Availability flag
                        dss.text('Edit Storage.BESS1 daily=BESS_zeroes')  # disable Charge/Discharge command
                if statuslist[i][j][0] == 'DEV06' and statuslist[i][j][k][0] == 'v6':
                    if statuslist[i][j][k][2] == 0:  # check for Availability flag
                        dss.text('Edit Storage.BESS2 daily=BESS_zeroes')  # disable Charge/Discharge command

                # DEVICES 13-14: BESS
                if statuslist[i][j][0] == 'DEV13' and statuslist[i][j][k][0] == 'v13':
                    if statuslist[i][j][k][1] == 0:  # check for Integrity flag
                        dss.text('Edit Storage.BESS1 daily=BESS_reversed')  # swap Charge/Discharge functions
                    if statuslist[i][j][k][2] == 0:  # check for Availability flag
                        dss.text('Disable Storage.BESS1')  # disable the BESS
                if statuslist[i][j][0] == 'DEV14' and statuslist[i][j][k][0] == 'v14':
                    if statuslist[i][j][k][1] == 0:  # check for Integrity flag
                        dss.text('Edit Storage.BESS2 daily=BESS_reversed')  # swap Charge/Discharge functions
                    if statuslist[i][j][k][2] == 0:  # check for Availability flag
                        dss.text('Disable Storage.BESS2')  # disable the BESS

                # DEVICES 01-03: INVERTER
                if statuslist[i][j][0] == 'DEV01' and statuslist[i][j][k][0] == 'v1':
                    if statuslist[i][j][k][1] == 0:  # check for Integrity flag
                        dss.text('Edit PVSystem.PV108_1 Pmpp=65535 pf=-0.8')  # issue bad commands
                    if statuslist[i][j][k][2] == 0:  # check for Availability flag
                        dss.text('Disable PVSystem.PV108_1')  # disable the Inverter
                if statuslist[i][j][0] == 'DEV02' and statuslist[i][j][k][0] == 'v2':
                    if statuslist[i][j][k][1] == 0:  # check for Integrity flag
                        dss.text('Edit PVSystem.PV108_2 Pmpp=65535 pf=-0.8')  # issue bad commands
                    if statuslist[i][j][k][2] == 0:  # check for Availability flag
                        dss.text('Disable PVSystem.PV108_2')  # disable the Inverter
                if statuslist[i][j][0] == 'DEV03' and statuslist[i][j][k][0] == 'v3':
                    if statuslist[i][j][k][1] == 0:  # check for Integrity flag
                        dss.text('Edit PVSystem.PV108_3 Pmpp=65535 pf=-0.8')  # issue bad commands
                    if statuslist[i][j][k][2] == 0:  # check for Availability flag
                        dss.text('Disable PVSystem.PV108_3')  # disable the Inverter

                # DEVICE 04: RTAC
                if statuslist[i][j][0] == 'DEV04' and statuslist[i][j][k][0] == 'v4':
                    if statuslist[i][j][k][2] == 0:  # check for Availability flag
                        dss.text('Edit Storage.BESS1 daily=BESS_zeroes')  # disable Chg/Dschg on all BESS
                        dss.text('Edit Storage.BESS2 daily=BESS_zeroes')  # disable Chg/Dschg on all BESS
                        dss.text('Edit PVSystem.PV108_1 Pmpp=0')  # set Inverter to 0 power
                        dss.text('Edit PVSystem.PV108_2 Pmpp=0')  # set Inverter to 0 power
                        dss.text('Edit PVSystem.PV108_3 Pmpp=0')  # set Inverter to 0 power

    # Solve & export monitors
    dss.text("solve")
    dss.text("Export Monitors all")

    # Read exported CSVs and compute the same metric as in your script
    total_variance = 0.0
    n_exceedstolerance = 0
    monitors = ['149']
    for i in range(114):
        monitors.append(str(i + 1))
    varlist = [0.0] * len(monitors)

    for i_monitor in range(len(monitors)):
        phaseindex = []
        csvfilename = os.path.join(os.getcwd(), f'ieee123_mon_bus{monitors[i_monitor]}voltage_1.csv')
        if not os.path.exists(csvfilename):
            # If a particular monitor file is absent, skip it safely
            continue
        with open(csvfilename, 'r', newline='') as csvfile:
            csv_reader = csv.reader(csvfile, delimiter=',')
            try:
                header = next(csv_reader)
            except StopIteration:
                continue
            for i in range(int(len(header) / 4)):
                phaseindex += [2 + 2 * i]
            for row in csv_reader:
                for phase in phaseindex:
                    try:
                        v = float(row[phase])
                    except (ValueError, IndexError):
                        continue
                    if v > 2520 or v < 2280:
                        varlist[i_monitor] += ((v - 2400) / 2400) ** 2
                        n_exceedstolerance += 1

    total_variance = sum(varlist)
    if n_exceedstolerance != 0:
        returnvalue = total_variance / n_exceedstolerance
    else:
        returnvalue = 0.0

    # Update trailing status (not strictly needed for return, included for parity)
    statuslist[-1] = [n_exceedstolerance, total_variance]
    return float(returnvalue)

def make_opendss_impact_fn(dev_map: Dict[str, str],
                           rng_flags: random.Random,
                           feeders_base_dir: Optional[str] = None):
    """
    Returns impact_fn(G, path) that:
      - Builds statuslist from unique (DEVxx, v) pairs in path
      - Samples cached (I, A) ∈ {0,1}^2 per (DEVxx, v) using rng_flags
      - Calls compute_opendss_impact(statuslist, feeders_base_dir)
    """
    flags_cache: Dict[Tuple[str, str], Tuple[int, int]] = {}

    def get_flags(dev_code: str, v: str) -> Tuple[int, int]:
        key = (dev_code, v)
        if key not in flags_cache:
            flags_cache[key] = (rng_flags.randint(0, 1), rng_flags.randint(0, 1))
        return flags_cache[key]

    def impact_fn(G: nx.DiGraph, path: List[Tuple[str, str]]) -> float:
        seen = set()
        device_blocks = []  # ['DEVxx', ['vN', I, A], ['vM', I, A], ...]
        for (n, v) in path:
            if n == "start":
                continue
            dev_name = G.nodes[n]['device_name']
            dev_code = dev_map.get(dev_name)
            if not dev_code:
                continue
            key = (dev_code, v)
            if key in seen:
                continue
            seen.add(key)
            I, A = get_flags(dev_code, v)
            # attach or extend this device block
            found = False
            for block in device_blocks:
                if block[0] == dev_code:
                    block.append([v, I, A])
                    found = True
                    break
            if not found:
                device_blocks.append([dev_code, [v, I, A]])

        # Build statuslist for a single DER (DER01)
        statuslist = [['DER01'] + device_blocks, [0, 0.0]]

        # Compute OpenDSS impact
        # feeders_base_dir: directory containing 'feeders/123Bus_PV_OpenDSS_TestCopy'
        base_dir = feeders_base_dir or os.path.dirname(os.path.abspath(__file__))
        try:
            value = compute_opendss_impact(statuslist, base_dir, daily_mode=True)
        except Exception as e:
            # Fail-safe: if DSS fails, return 0 impact (or choose a sentinel)
            print(f"    ⚠️ OpenDSS run failed: {e}")
            value = 0.0
        return float(value)

    return impact_fn

# ─────────────────────────────────────────────────────────────────────────────
#  v+device aware helpers  (device-safe)
# ─────────────────────────────────────────────────────────────────────────────

def best_available_v_for_node(G: nx.DiGraph, node: str, used_vs: set, used_devs: set) -> Optional[Tuple[str, float]]:
    """Pick the highest-value v from node.v_list not in used_vs; also reject if device already used."""
    dev = G.nodes[node].get("device_name", node)
    if dev in used_devs:
        return None
    v_list: List[str] = G.nodes[node].get("v_list", ["none"])
    candidates = [v for v in v_list if v not in used_vs]
    if not candidates:
        return None
    best_v = max(candidates, key=lambda vv: fixed_value_for_v(vv))
    return best_v, fixed_value_for_v(best_v)

def node_has_available_v(G: nx.DiGraph, node: str, used_vs: set, used_devs: set) -> bool:
    return best_available_v_for_node(G, node, used_vs, used_devs) is not None

def path_product(G: nx.DiGraph, path: List[Tuple[str, str]]) -> float:
    prod = 1.0
    for (n, v) in path:
        if n == "start":
            continue
        prod *= fixed_value_for_v(v)
    return prod

def _greedy_completion(G: nx.DiGraph,
                       start_node: str,
                       used_vs: set,
                       used_devs: set,
                       depth_remaining: int) -> List[Tuple[str, str]]:
    """Greedily extend: at each hop, pick child with best available v (by value), obeying v+device-safe."""
    path: List[Tuple[str, str]] = []
    cur = start_node
    for _ in range(depth_remaining):
        options: List[Tuple[float, str, str]] = []
        for c in G.successors(cur):
            bv = best_available_v_for_node(G, c, used_vs, used_devs)
            if bv is None:
                continue
            v, val = bv
            options.append((val, c, v))
        if not options:
            break
        options.sort(reverse=True, key=lambda t: t[0])
        best_val, best_child, chosen_v = options[0]
        path.append((best_child, chosen_v))
        used_vs.add(chosen_v)
        used_devs.add(G.nodes[best_child]['device_name'])
        cur = best_child
    labels = " → ".join(f"{G.nodes[n]['device_name']} [{v}]" for (n, v) in path)
    print(f"      Chain completion: {labels}")
    return path

# Exhaustive population with v+device-safe
def all_paths_exact_depth_vd_safe(G: nx.DiGraph,
                                  depth: int,
                                  start: str = "start") -> List[List[Tuple[str, str]]]:
    """Enumerate all v-safe AND device-safe paths; each step chooses one v for that device."""
    paths: List[List[Tuple[str, str]]] = []

    def dfs(node: str, cur: List[Tuple[str, str]], used_vs: set, used_devs: set):
        if len(cur) == depth + 1:
            paths.append(cur[:])
            return
        for child in G.successors(node):
            dev = G.nodes[child]['device_name']
            if dev in used_devs:
                continue
            v_list = G.nodes[child].get("v_list", ["none"])
            for v in v_list:
                if v in used_vs:
                    continue
                cur.append((child, v))
                used_vs.add(v)
                used_devs.add(dev)
                dfs(child, cur, used_vs, used_devs)
                used_devs.remove(dev)
                used_vs.remove(v)
                cur.pop()

    dfs(start, [("start", "none")], set(), set())
    return paths

def percentile(val: float, population: List[float]) -> float:
    if not population:
        return float('nan')
    return 100.0 * sum(1 for x in population if x < val) / len(population)

# ─────────────────────────────────────────────────────────────────────────────
#  Hill-greedy (v+device aware)
# ─────────────────────────────────────────────────────────────────────────────

def hill_greedy_branch_verbose(G: nx.DiGraph,
                               max_depth: int = 5,
                               rng_seed: int = 2025,
                               impact_fn=None,
                               compute_population: bool = True
                               ) -> dict:

    used_vs = set()
    used_devs = set()

    # Initial greedy step from start
    first_options: List[Tuple[float, str, str]] = []
    for c in G.successors("start"):
        bv = best_available_v_for_node(G, c, used_vs, used_devs)
        if bv is None:
            continue
        v, val = bv
        first_options.append((val, c, v))
    if not first_options:
        raise RuntimeError("start has no legal outgoing edges under v+device-safe constraints")

    first_options.sort(reverse=True, key=lambda t: t[0])
    _, first_node, first_v = first_options[0]
    path: List[Tuple[str, str]] = [("start", "none"), (first_node, first_v)]
    used_vs.add(first_v)
    used_devs.add(G.nodes[first_node]['device_name'])

    path += _greedy_completion(G, first_node, used_vs, used_devs, max_depth - 1)

    product = path_product(G, path)
    impact = impact_fn(G, path) if impact_fn is not None else 1.0
    best_score = product * impact
    best_path = path
    visited_paths: set = {tuple(best_path)}

    print_path_clean(G, best_path, product, impact, best_score, header="Initial Greedy Path (Current Optimal)")

    trajectory = [(best_score, [f"{G.nodes[n]['device_name']} [{v}]" for (n,v) in best_path])]
    paths_evaluated = 1
    trials_evaluated = 1

    frozen_path = best_path[:]
    levels_to_explore = list(range(1, len(frozen_path)))  # skip level 0 ("start")
    levels_to_explore.reverse()

    for lvl in levels_to_explore:
        parent_node = frozen_path[lvl - 1][0]
        cur_node, cur_v = frozen_path[lvl]
        print(f"  🔍 Exploring level {lvl} (parent = {parent_node})")

        # used sets above this level:
        used_above_vs = {v for (_, v) in frozen_path[:lvl] if _ != "start"}
        used_above_devs = {G.nodes[n]['device_name'] for (n, _) in frozen_path[:lvl] if n != "start"}

        # Siblings under v+device-safe
        sib_options: List[Tuple[float, str, str]] = []
        for c in G.successors(parent_node):
            if c == cur_node:
                continue
            bv = best_available_v_for_node(G, c, used_above_vs, used_above_devs)
            if bv is None:
                continue
            v, val = bv
            sib_options.append((val, c, v))
        if not sib_options:
            print("    ⛔ No legal siblings at this level")
            continue
        sib_options.sort(reverse=True, key=lambda t: t[0])

        for _, chosen_node, chosen_v in sib_options:
            prefix = frozen_path[:lvl] + [(chosen_node, chosen_v)]
            rem_used_vs = {v for (_, v) in prefix if _ != "start"}
            rem_used_devs = {G.nodes[n]['device_name'] for (n, _) in prefix if n != "start"}
            completion = _greedy_completion(G, chosen_node, rem_used_vs, rem_used_devs, max_depth - lvl)
            cand_path = prefix + completion
            cand_tuple = tuple(cand_path)
            if cand_tuple in visited_paths:
                print(f"    🔄 Already evaluated → skipping {G.nodes[chosen_node]['device_name']} [{chosen_v}]")
                continue
            visited_paths.add(cand_tuple)
            trials_evaluated += 1

            product = path_product(G, cand_path)
            impact = impact_fn(G, cand_path) if impact_fn is not None else 1.0
            cand_score = product * impact

            print(f"    → Trial via {G.nodes[chosen_node]['device_name']} [{chosen_v}] | score={cand_score:.4f}")
            # indent the pretty output by 2 spaces for readability
            orig_print = print

            def _indented_print(*args, **kwargs):
                orig_print("  " + (args[0] if args else ""), *args[1:], **kwargs)

            print_fn_backup = print
            try:
                globals()['print'] = _indented_print
                print_path_clean(G, cand_path, product, impact, cand_score)
            finally:
                globals()['print'] = print_fn_backup

            if cand_score > best_score:
                print(f"    ✅ Improvement! New best = {cand_score:.4f}\n")
                best_score = cand_score
                best_path = cand_path
                trajectory.append((best_score, [f"{G.nodes[n]['device_name']} [{v}]" for (n,v) in best_path]))
                paths_evaluated += 1
            else:
                print(f"    ❌ No improvement from sibling; backing off\n")
                break

    print("\n✅ Search complete after one top-down pass.\n")

    # Population metrics (exhaustive; now uses v+device-safe enumerator)
    best_pct = None
    best_sample_pct = None
    total_feasible_paths = None

    if compute_population and impact_fn is not None:
        all_paths = all_paths_exact_depth_vd_safe(G, max_depth)
        total_feasible_paths = len(all_paths)
        print(f"🔢 Total unique feasible v+device-safe paths at depth {max_depth}: {total_feasible_paths}")

        population_scores = [path_product(G, p) * impact_fn(G, p) for p in all_paths]
        best_pct = percentile(best_score, population_scores)

        sample_size = min(trials_evaluated, len(all_paths))
        rng_sample = random.Random(rng_seed + 99)
        sample_indices = rng_sample.sample(range(len(all_paths)), k=sample_size) if sample_size > 0 else []
        sample_scores = [population_scores[i] for i in sample_indices]
        best_sample_score = max(sample_scores) if sample_scores else float('-inf')
        best_sample_pct = percentile(best_sample_score, population_scores) if population_scores else None

    return {
        "best_path_disp": [f"{G.nodes[n]['device_name']} [{v}]" for (n,v) in best_path],
        "score": best_score,
        "percentile": best_pct,
        "paths_evaluated": paths_evaluated,
        "sample_best_pct": best_sample_pct,
        "trajectory": trajectory,
        "trials_evaluated": trials_evaluated,
        "total_feasible_paths": total_feasible_paths
    }

# ─────────────────────────────────────────────────────────────────────────────
#  Demo: 100 runs
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("🔧 Build your vulnerability-based device graph (Start → HMIs; Server & Workstation Included):")
    n_ied = int(input("  Number of IEDs: "))
    n_inv = int(input("  Number of Inverters: "))
    n_sw  = int(input("  Number of Switches: "))
    n_rtac= int(input("  Number of RTACs: "))
    n_hmi = int(input("  Number of HMIs: "))
    n_fw  = int(input("  Number of Firewalls: "))
    n_rt  = int(input("  Number of Routers: "))
    n_bat = int(input("  Number of Batteries: "))

    print("\n➡️  Enter allowed vulnerabilities (comma-separated) per device type. Leave blank for none.")
    allowed_vulns = {
        "Inverter":    parse_vuln_list("  Inverter allowed vulns (e.g., v1,v2,v3): "),
        "RTAC":        parse_vuln_list("  RTAC allowed vulns (e.g., v4): "),
        "Switch":      parse_vuln_list("  Switch allowed vulns (e.g., v5,v6): "),
        "IED":         parse_vuln_list("  IED allowed vulns (e.g., v7,v8,v9): "),
        "HMI":         parse_vuln_list("  HMI allowed vulns (e.g., v10): "),
        "Firewall":    parse_vuln_list("  Firewall allowed vulns (e.g., v11): "),
        "Router":      parse_vuln_list("  Router allowed vulns (e.g., v12): "),
        "Battery":     parse_vuln_list("  Battery allowed vulns (e.g., v13,v14): "),
        "Server":      parse_vuln_list("  Server allowed vulns (optional): "),
        "Workstation": parse_vuln_list("  Workstation allowed vulns (optional): "),
    }

    G, layers = build_device_graph_start_to_hmi_vuln(
        n_ied, n_inv, n_sw, n_rtac, n_hmi, n_fw, n_rt, n_bat,
        allowed_vulns=allowed_vulns, seed=42
    )

    dev_map = build_dev_code_mapping(G)
    print("\n📦 DEV code mapping (graph device → DEVxx):")
    for name, code in sorted(dev_map.items()):
        print(f"  {name:15s} → {code}")

    # Prepare per-device v sets (choose k per device)
    max_depth = 5
    compute_population = True
    run_count = 10

    # Where the feeder folder lives (directory that contains 'feeders/123Bus_PV_OpenDSS_TestCopy')
    feeders_base_dir = os.path.dirname(os.path.abspath(__file__))

    hill_scores, hill_counts, unique_trials = [], [], []
    hill_percentiles, rand_percentiles = [], []

    print(f"\n🚀 Running {run_count} demos with OpenDSS impact + multi-v/device + v+device-safe paths...\n")
    for i in range(run_count):
        run_seed = 1234 + i
        # set k_per_device to 1 (or 3 if you want a sliding window of 3 per device)
        prepare_run(G, run_seed=run_seed, allowed_vulns=allowed_vulns, k_per_device=1)

        print(f"\n🧩 Run {i + 1}: per-device vulnerability options")
        for n in sorted(
                [n for n in G.nodes if n != "start"],
                key=lambda x: (G.nodes[x]['device_type'], G.nodes[x]['device_name'])
        ):
            dname = G.nodes[n]['device_name']
            dtype = G.nodes[n]['device_type']
            vlist = G.nodes[n].get('v_list', [])
            dcode = dev_map.get(dname, "—")
            print(f"  {dname:<12} ({dtype:<11}) [{dcode}] → {', '.join(vlist) if vlist else 'none'}")

        rng_flags = random.Random(run_seed * 10 + 7)
        impact_fn = make_opendss_impact_fn(dev_map, rng_flags, feeders_base_dir=feeders_base_dir)

        res = hill_greedy_branch_verbose(
            G, max_depth=max_depth, rng_seed=run_seed,
            impact_fn=impact_fn, compute_population=compute_population
        )
        hill_scores.append(res["score"])
        hill_counts.append(res["paths_evaluated"])
        unique_trials.append(res["trials_evaluated"])
        hill_percentiles.append(res["percentile"])
        rand_percentiles.append(res["sample_best_pct"])

        pct_str = "NA" if res["percentile"] is None else f"{res['percentile']:.2f}"
        rpct_str = "NA" if res["sample_best_pct"] is None else f"{res['sample_best_pct']:.2f}"
        total_paths_str = "NA" if res["total_feasible_paths"] is None else str(res["total_feasible_paths"])

        print(
            f"Run {i+1:3} | HILL_GREEDY eval: {res['paths_evaluated']:3d} | "
            f"Score: {res['score']:.6f} | PopPct: {pct_str} | RandBestPct: {rpct_str} | "
            f"TotalFeasiblePaths: {total_paths_str}"
        )
        for step, (sc, pth) in enumerate(res["trajectory"]):
            print(f"   step {step:2}  score={sc:,.6f}  path={' → '.join(pth)}")
        print("-" * 80)

    print("\n──────── Summary over runs ────────")
    print(f"Mean HILL_GREEDY score      : {np.mean(hill_scores):,.6f}")
    if all(p is not None for p in hill_percentiles):
        print(f"Mean HILL_GREEDY percentile : {np.nanmean(hill_percentiles):,.2f}")
        print(f"Mean RANDOM_BASE percentile : {np.nanmean(rand_percentiles):,.2f}")
    print(f"Mean unique trials per run  : {np.mean(unique_trials):,.2f}")
    print(f"Mean improving paths per run: {np.mean(hill_counts):,.2f}")

    # Print total unique paths (from last run’s enumeration)
    print(res["total_feasible_paths"])
