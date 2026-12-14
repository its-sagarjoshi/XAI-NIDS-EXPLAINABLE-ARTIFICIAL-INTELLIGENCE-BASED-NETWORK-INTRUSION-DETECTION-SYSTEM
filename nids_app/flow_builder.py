"""
flow_builder.py - turns raw packets into the 47 CIC-IDS2018 flow features.

This is a Python port of the original CICFlowMeter (Java) logic, written from its public source
(FlowGenerator.java / BasicFlow.java), because the model was trained on features produced by that tool.
Quirks of the original are copied ON PURPOSE so live features match the training data:

  * Flow timeout 120 s, activity timeout 5 s (same defaults as the original tool).
  * A flow ends at: first FIN sent by the *responder* (backward direction), any RST, or the 120 s timeout.
  * The first packet's payload is added TWICE to the combined packet-length statistics, so
    `Pkt Len Mean` = total_bytes / (packets + 1) and `Pkt Len Var` is computed over packets + 1 values.
  * `Fwd PSH Flags` / `Fwd URG Flags` only look at the FIRST packet of the flow.
  * `Init Bwd Win Byts` is the TCP window of the LAST backward packet (not the first).
  * `Fwd Act Data Pkts` does not count the first packet.
  * Standard deviations / variances are the sample versions (n-1), like Apache Commons Math.
  * Packet length = TCP/UDP payload bytes; header length = TCP header (data offset x 4) or 8 for UDP.
  * Flows with a single packet, or with zero duration (rates would be infinite) are not emitted,
    because such rows were removed when the training data was cleaned.

Known differences from the training pipeline (see README / report):
  * Real-time use needs an extra rule: flows idle for `idle_flush` seconds are emitted early.
  * Flag-count features (FIN/RST/PSH/ACK/URG Flag Cnt) are binary (0/1) in the training data; here they are
    1 when the flag appears in at least one packet of the flow. The exact rule used by the tool that made the
    dataset could not be verified offline.
"""
import math
import threading

# ---------------------------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------------------------
FLOW_TIMEOUT_US = 120_000_000       # 120 s  (CICFlowMeter default)
ACTIVITY_TIMEOUT_US = 5_000_000     # 5 s    (CICFlowMeter default)

# TCP flag bits
F_FIN, F_SYN, F_RST, F_PSH, F_ACK, F_URG, F_ECE, F_CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80

# The 47 features in the exact order used for training
FEATURE_NAMES = [
    'Fwd Act Data Pkts', 'Fwd Seg Size Min', 'Bwd Pkt Len Std', 'RST Flag Cnt', 'Fwd Header Len',
    'Bwd Pkt Len Mean', 'Dst Port', 'PSH Flag Cnt', 'Fwd IAT Std', 'Tot Bwd Pkts', 'Bwd Pkts/s',
    'Pkt Len Var', 'TotLen Fwd Pkts', 'Protocol', 'Bwd Header Len', 'Fwd PSH Flags', 'Fwd Pkt Len Max',
    'Tot Fwd Pkts', 'Init Bwd Win Byts', 'TotLen Bwd Pkts', 'Pkt Len Mean', 'Bwd IAT Min',
    'Init Fwd Win Byts', 'URG Flag Cnt', 'Fwd Pkt Len Min', 'Active Min', 'ACK Flag Cnt', 'Flow Byts/s',
    'Bwd Pkt Len Max', 'Flow IAT Max', 'Flow Duration', 'Bwd IAT Tot', 'FIN Flag Cnt', 'Fwd Pkt Len Std',
    'Fwd URG Flags', 'Down/Up Ratio', 'Bwd IAT Max', 'Flow IAT Std', 'Fwd Pkt Len Mean', 'Flow IAT Mean',
    'Active Mean', 'Flow Pkts/s', 'Bwd IAT Std', 'Bwd IAT Mean', 'Bwd Pkt Len Min', 'Active Std', 'Idle Std',
]
META_NAMES = ["Flow ID", "Src IP", "Src Port", "Dst IP", "Start Time", "End Reason"]


# ---------------------------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------------------------
class Pkt:
    """The few fields of one packet that the flow features need."""
    __slots__ = ("ts", "src", "dst", "sport", "dport", "proto", "payload", "header", "window", "flags")

    def __init__(self, ts, src, dst, sport, dport, proto, payload, header, window, flags):
        self.ts, self.src, self.dst = ts, src, dst              # ts = microseconds since epoch
        self.sport, self.dport, self.proto = sport, dport, proto
        self.payload, self.header = payload, header
        self.window, self.flags = window, flags                  # window = -1 for non-TCP

    def fwd_id(self):
        return f"{self.src}-{self.dst}-{self.sport}-{self.dport}-{self.proto}"

    def bwd_id(self):
        return f"{self.dst}-{self.src}-{self.dport}-{self.sport}-{self.proto}"


class Stats:
    """Running statistics that behave like Apache Commons Math SummaryStatistics."""
    __slots__ = ("n", "sum", "mean", "m2", "min", "max")

    def __init__(self):
        self.n, self.sum, self.mean, self.m2 = 0, 0.0, 0.0, 0.0
        self.min, self.max = math.inf, -math.inf

    def add(self, x):
        self.n += 1
        self.sum += x
        d = x - self.mean
        self.mean += d / self.n
        self.m2 += d * (x - self.mean)
        if x < self.min: self.min = x
        if x > self.max: self.max = x

    def var(self):
        return self.m2 / (self.n - 1) if self.n > 1 else 0.0

    def std(self):
        return math.sqrt(self.var())


# ---------------------------------------------------------------------------------------------
# One flow  (port of BasicFlow.java)
# ---------------------------------------------------------------------------------------------
class Flow:
    def __init__(self, pkt, activity_timeout=ACTIVITY_TIMEOUT_US):
        self.activity_timeout = activity_timeout
        self.fwd_len, self.bwd_len, self.flow_len = Stats(), Stats(), Stats()
        self.flow_iat, self.fwd_iat, self.bwd_iat = Stats(), Stats(), Stats()
        self.active, self.idle = Stats(), Stats()
        self.fwd_count = self.bwd_count = 0
        self.fwd_bytes = self.bwd_bytes = 0
        self.fwd_header = self.bwd_header = 0
        self.f_psh = self.f_urg = 0                     # forward PSH / URG: first packet only
        self.fin_fwd = self.fin_bwd = 0                 # FIN counters used for flow termination
        self.flag_counts = dict.fromkeys(("FIN", "SYN", "RST", "PSH", "ACK", "URG", "CWR", "ECE"), 0)
        self.act_data_pkts = 0
        self.init_win_fwd, self.init_win_bwd = -1, -1
        self.sf_last_ts = -1                            # sub-flow detector state
        self.last_activity_wall = 0.0                   # wall-clock time of last packet (for idle flush)

        # --- first packet (BasicFlow.firstPacket) ---
        self._detect_subflows(pkt)
        self._check_flags(pkt)
        self.start = self.last_seen = self.start_active = self.end_active = pkt.ts
        self.flow_len.add(pkt.payload)                  # <- added here ...
        self.src, self.dst, self.sport, self.dport = pkt.src, pkt.dst, pkt.sport, pkt.dport
        self.proto = pkt.proto
        self.min_seg_fwd = pkt.header
        self.init_win_fwd = pkt.window
        self.flow_len.add(pkt.payload)                  # <- ... and AGAIN (original behaviour)
        self.fwd_len.add(pkt.payload)
        self.fwd_header = pkt.header
        self.fwd_last = pkt.ts
        self.fwd_bytes += pkt.payload
        self.fwd_count = 1
        if pkt.flags & F_PSH: self.f_psh += 1
        if pkt.flags & F_URG: self.f_urg += 1
        self.flow_id = pkt.fwd_id()

    # ---- helpers ----
    def _is_fwd(self, pkt):
        return pkt.src == self.src and pkt.sport == self.sport

    def _check_flags(self, p):
        f, c = p.flags, self.flag_counts
        if f & F_FIN: c["FIN"] += 1
        if f & F_SYN: c["SYN"] += 1
        if f & F_RST: c["RST"] += 1
        if f & F_PSH: c["PSH"] += 1
        if f & F_ACK: c["ACK"] += 1
        if f & F_URG: c["URG"] += 1
        if f & F_CWR: c["CWR"] += 1
        if f & F_ECE: c["ECE"] += 1

    def update_active_idle(self, now, threshold):
        """BasicFlow.updateActiveIdleTime"""
        if now - self.end_active > threshold:
            if self.end_active - self.start_active > 0:
                self.active.add(self.end_active - self.start_active)
            self.idle.add(now - self.end_active)
            self.start_active = self.end_active = now
        else:
            self.end_active = now

    def _detect_subflows(self, p):
        """BasicFlow.detectUpdateSubflows: a gap > 1 s also triggers the active/idle update."""
        if self.sf_last_ts == -1:
            self.sf_last_ts = p.ts
        if (p.ts - self.sf_last_ts) / 1e6 > 1.0:
            self.update_active_idle(p.ts, self.activity_timeout)
        self.sf_last_ts = p.ts

    # ---- add a packet (BasicFlow.addPacket) ----
    def add_packet(self, p):
        self._detect_subflows(p)
        self._check_flags(p)
        self.flow_len.add(p.payload)
        if self._is_fwd(p):
            if p.payload >= 1:
                self.act_data_pkts += 1
            self.fwd_len.add(p.payload)
            self.fwd_header += p.header
            self.fwd_count += 1
            self.fwd_bytes += p.payload
            if self.fwd_count > 1:
                self.fwd_iat.add(p.ts - self.fwd_last)
            self.fwd_last = p.ts
            self.min_seg_fwd = min(p.header, self.min_seg_fwd)
        else:
            self.bwd_len.add(p.payload)
            self.init_win_bwd = p.window                # last backward packet wins (original behaviour)
            self.bwd_header += p.header
            self.bwd_count += 1
            self.bwd_bytes += p.payload
            if self.bwd_count > 1:
                self.bwd_iat.add(p.ts - self.bwd_last)
            self.bwd_last = p.ts
        self.flow_iat.add(p.ts - self.last_seen)
        self.last_seen = p.ts

    # ---- results ----
    @property
    def packet_count(self):
        return self.fwd_count + self.bwd_count

    @property
    def duration(self):
        return self.last_seen - self.start

    def features(self, binary_flags=True):
        """The 47 model features as a dict, or None if the flow must not be emitted."""
        dur = self.duration
        if self.packet_count <= 1 or dur <= 0:
            return None                                  # training data had no such rows
        sec = dur / 1e6
        fc = self.flag_counts
        flag = (lambda k: 1 if fc[k] > 0 else 0) if binary_flags else (lambda k: fc[k])
        fl, bl = self.fwd_len, self.bwd_len
        has_b = bl.n > 0
        a, i = self.active, self.idle
        return {
            'Fwd Act Data Pkts': self.act_data_pkts,
            'Fwd Seg Size Min': self.min_seg_fwd,
            'Bwd Pkt Len Std': bl.std() if has_b else 0,
            'RST Flag Cnt': flag("RST"),
            'Fwd Header Len': self.fwd_header,
            'Bwd Pkt Len Mean': bl.mean if has_b else 0,
            'Dst Port': self.dport,
            'PSH Flag Cnt': flag("PSH"),
            'Fwd IAT Std': self.fwd_iat.std() if self.fwd_count > 1 else 0,
            'Tot Bwd Pkts': bl.n,
            'Bwd Pkts/s': self.bwd_count / sec,
            'Pkt Len Var': self.flow_len.var(),
            'TotLen Fwd Pkts': fl.sum,
            'Protocol': self.proto,
            'Bwd Header Len': self.bwd_header,
            'Fwd PSH Flags': self.f_psh,
            'Fwd Pkt Len Max': fl.max,
            'Tot Fwd Pkts': fl.n,
            'Init Bwd Win Byts': self.init_win_bwd,
            'TotLen Bwd Pkts': bl.sum,
            'Pkt Len Mean': self.flow_len.mean,
            'Bwd IAT Min': self.bwd_iat.min if self.bwd_count > 1 else 0,
            'Init Fwd Win Byts': self.init_win_fwd,
            'URG Flag Cnt': flag("URG"),
            'Fwd Pkt Len Min': fl.min,
            'Active Min': a.min if a.n > 0 else 0,
            'ACK Flag Cnt': flag("ACK"),
            'Flow Byts/s': (self.fwd_bytes + self.bwd_bytes) / sec,
            'Bwd Pkt Len Max': bl.max if has_b else 0,
            'Flow IAT Max': self.flow_iat.max,
            'Flow Duration': dur,
            'Bwd IAT Tot': self.bwd_iat.sum if self.bwd_count > 1 else 0,
            'FIN Flag Cnt': flag("FIN"),
            'Fwd Pkt Len Std': fl.std(),
            'Fwd URG Flags': self.f_urg,
            'Down/Up Ratio': float(self.bwd_count // self.fwd_count) if self.fwd_count > 0 else 0,
            'Bwd IAT Max': self.bwd_iat.max if self.bwd_count > 1 else 0,
            'Flow IAT Std': self.flow_iat.std(),
            'Fwd Pkt Len Mean': fl.mean,
            'Flow IAT Mean': self.flow_iat.mean,
            'Active Mean': a.mean if a.n > 0 else 0,
            'Flow Pkts/s': self.packet_count / sec,
            'Bwd IAT Std': self.bwd_iat.std() if self.bwd_count > 1 else 0,
            'Bwd IAT Mean': self.bwd_iat.mean if self.bwd_count > 1 else 0,
            'Bwd Pkt Len Min': bl.min if has_b else 0,
            'Active Std': a.std() if a.n > 0 else 0,
            'Idle Std': i.std() if i.n > 0 else 0,
        }


# ---------------------------------------------------------------------------------------------
# Flow table  (port of FlowGenerator.java)
# ---------------------------------------------------------------------------------------------
class FlowGenerator:
    """
    Feed packets with add_packet(). Finished flows are passed to `on_flow(row_dict)`.
    row_dict holds META_NAMES + FEATURE_NAMES.
    """

    def __init__(self, on_flow, flow_timeout=FLOW_TIMEOUT_US, activity_timeout=ACTIVITY_TIMEOUT_US,
                 binary_flags=True):
        self.on_flow = on_flow
        self.flow_timeout = flow_timeout
        self.activity_timeout = activity_timeout
        self.binary_flags = binary_flags
        self.current = {}
        self.lock = threading.RLock()
        self.n_packets = 0
        self.n_flows = 0

    # ---- emit ----
    def _emit(self, flow, reason):
        feats = flow.features(self.binary_flags)
        if feats is None:
            return
        row = {"Flow ID": flow.flow_id, "Src IP": flow.src, "Src Port": flow.sport, "Dst IP": flow.dst,
               "Start Time": flow.start / 1e6, "End Reason": reason}
        row.update(feats)
        self.n_flows += 1
        self.on_flow(row)

    # ---- main entry ----
    def add_packet(self, p, wall_time=None):
        with self.lock:
            self.n_packets += 1
            fid, bid = p.fwd_id(), p.bwd_id()
            key = fid if fid in self.current else (bid if bid in self.current else None)

            if key is None:                                           # new flow
                f = Flow(p, self.activity_timeout)
                f.last_activity_wall = wall_time or 0.0
                self.current[fid] = f
                return

            flow = self.current[key]
            flow.last_activity_wall = wall_time or flow.last_activity_wall

            if p.ts - flow.start > self.flow_timeout:                 # 120 s timeout
                self._emit(flow, "timeout")
                del self.current[key]
                nf = Flow(p, self.activity_timeout)
                nf.last_activity_wall = wall_time or 0.0
                self.current[fid] = nf
                return

            if p.flags & F_FIN:
                if flow._is_fwd(p):
                    flow.fin_fwd += 1
                    if flow.fin_fwd == 1:
                        if flow.fin_bwd == 1:                         # (original: bwd + bwd == 2)
                            flow.add_packet(p)
                            self._emit(flow, "fin")
                            del self.current[key]
                        else:
                            flow.update_active_idle(p.ts, self.activity_timeout)
                            flow.add_packet(p)
                    # second FIN from the same side is ignored (the original drops it)
                else:
                    flow.fin_bwd += 1
                    if flow.fin_bwd == 1:                             # first backward FIN ends the flow
                        flow.add_packet(p)
                        self._emit(flow, "fin")
                        del self.current[key]
            elif p.flags & F_RST:                                     # any RST ends the flow
                flow.add_packet(p)
                self._emit(flow, "rst")
                del self.current[key]
            else:
                flow.update_active_idle(p.ts, self.activity_timeout)
                flow.add_packet(p)

    # ---- real-time helpers (NOT in the original tool) ----
    def flush_idle(self, now_wall, idle_seconds):
        """Emit flows that received no packet for `idle_seconds` of wall-clock time."""
        with self.lock:
            stale = [k for k, f in self.current.items()
                     if f.last_activity_wall and now_wall - f.last_activity_wall >= idle_seconds]
            for k in stale:
                self._emit(self.current.pop(k), "idle")
            return len(stale)

    def flush_idle_pcap(self, now_ts_us, idle_us):
        """Same as flush_idle but measured in PACKET time (used when replaying a pcap file)."""
        with self.lock:
            stale = [k for k, f in self.current.items() if now_ts_us - f.last_seen >= idle_us]
            for k in stale:
                self._emit(self.current.pop(k), "idle")
            return len(stale)

    def flush_all(self):
        """Emit every open flow (end of a pcap file or end of capture)."""
        with self.lock:
            for k in list(self.current):
                self._emit(self.current.pop(k), "end")


# ---------------------------------------------------------------------------------------------
# Packet extraction from scapy packets
# ---------------------------------------------------------------------------------------------
def load_scapy():
    """Import scapy with ALL protocol layers. Required before opening a pcap or sniffing: if only
    scapy.utils is imported, Ethernet frames are read as raw bytes and no packets are recognised."""
    import scapy.all  # noqa: F401


def scapy_to_pkt(sp, allow_ipv6=False):
    """Convert a scapy packet into Pkt, or None if it is not TCP/UDP over IP (IPv4 by default)."""
    from scapy.layers.inet import IP, TCP, UDP
    ts = int(round(float(sp.time) * 1e6))

    if sp.haslayer(IP):
        ip = sp[IP]
        src, dst = ip.src, ip.dst
        ip_payload_len = (ip.len - ip.ihl * 4) if ip.len else None   # None when NIC offload left len = 0
        l4_raw_len = len(bytes(ip.payload))
        ip_payload_len = ip_payload_len if ip_payload_len is not None else l4_raw_len
    elif allow_ipv6 and sp.haslayer("IPv6"):
        ip = sp["IPv6"]
        src, dst = ip.src, ip.dst
        ip_payload_len = ip.plen if ip.plen else len(bytes(ip.payload))
    else:
        return None

    if sp.haslayer(TCP):
        t = sp[TCP]
        header = t.dataofs * 4
        payload = max(0, ip_payload_len - header)
        return Pkt(ts, src, dst, int(t.sport), int(t.dport), 6, payload, header, int(t.window), int(t.flags))
    if sp.haslayer(UDP):
        u = sp[UDP]
        payload = max(0, (u.len if u.len else ip_payload_len) - 8)
        return Pkt(ts, src, dst, int(u.sport), int(u.dport), 17, payload, 8, -1, 0)
    return None


def pcap_to_rows(path, allow_ipv6=False, max_packets=None, binary_flags=True, progress=None):
    """Read a pcap/pcapng file and return a list of flow rows (dicts)."""
    load_scapy()
    from scapy.utils import PcapReader
    rows = []
    gen = FlowGenerator(rows.append, binary_flags=binary_flags)
    with PcapReader(path) as reader:
        for n, sp in enumerate(reader, 1):
            if max_packets and n > max_packets:
                break
            p = scapy_to_pkt(sp, allow_ipv6)
            if p is not None:
                gen.add_packet(p)
            if progress and n % 20000 == 0:
                progress(n)
    gen.flush_all()
    return rows, gen
