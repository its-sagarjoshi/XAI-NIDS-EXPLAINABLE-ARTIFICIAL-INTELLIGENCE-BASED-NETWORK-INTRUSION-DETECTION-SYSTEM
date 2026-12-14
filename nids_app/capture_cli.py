"""
capture_cli.py - capture packets, build flows, and write them to a CSV that the Streamlit
"Live capture" tab reads and classifies.

LIVE capture (needs administrator rights to read the network card):
    sudo python nids_app/capture_cli.py --iface en0 --out live_flows.csv
    (use the python of your virtual environment, e.g.  sudo nids_env/bin/python nids_app/capture_cli.py ...)

List network interfaces:
    python nids_app/capture_cli.py --list-ifaces

Convert a recorded .pcap / .pcapng file (no admin rights needed):
    python nids_app/capture_cli.py --pcap recording.pcap --out flows.csv

Only capture on networks you own or are authorised to monitor.
"""
import argparse
import csv
import os
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import flow_builder as fb

COLUMNS = fb.META_NAMES + fb.FEATURE_NAMES


class CsvSink:
    """Thread-safe CSV writer that flushes after every flow, so the dashboard sees flows immediately."""

    def __init__(self, path, append=False):
        new = (not append) or (not os.path.exists(path)) or os.path.getsize(path) == 0
        self.f = open(path, "w" if new else "a", newline="")
        self.w = csv.DictWriter(self.f, fieldnames=COLUMNS)
        if new:
            self.w.writeheader()
            self.f.flush()
        self.lock = threading.Lock()
        self.count = 0

    def __call__(self, row):
        with self.lock:
            self.w.writerow(row)
            self.f.flush()
            self.count += 1

    def close(self):
        self.f.close()


def list_ifaces():
    from scapy.all import get_if_list
    print("Network interfaces:")
    for name in get_if_list():
        print("  ", name)
    print("\nOn a Mac, Wi-Fi is usually 'en0'.")


def run_pcap(args):
    sink = CsvSink(args.out)
    size_mb = os.path.getsize(args.pcap) / 1e6
    print(f"Reading {args.pcap} ({size_mb:.1f} MB) ...")
    t0 = time.time()
    fb.load_scapy()
    from scapy.utils import PcapReader
    gen = fb.FlowGenerator(sink, binary_flags=not args.flag_counts)
    with PcapReader(args.pcap) as rd:
        for n, sp in enumerate(rd, 1):
            if args.max_packets and n > args.max_packets:
                break
            p = fb.scapy_to_pkt(sp, args.ipv6)
            if p is not None:
                gen.add_packet(p)
            if n % 50000 == 0:
                print(f"  {n:,} packets, {sink.count:,} flows ...", flush=True)
    gen.flush_all()
    sink.close()
    print(f"Done: {gen.n_packets:,} packets -> {sink.count:,} flows in {time.time() - t0:.1f}s -> {args.out}")


def run_live(args):
    fb.load_scapy()
    from scapy.all import AsyncSniffer
    sink = CsvSink(args.out, append=args.append)
    gen = fb.FlowGenerator(sink, binary_flags=not args.flag_counts)

    def on_packet(sp):
        p = fb.scapy_to_pkt(sp, args.ipv6)
        if p is not None:
            gen.add_packet(p, wall_time=time.time())

    # Non-TCP/UDP packets are discarded in Python (scapy_to_pkt). An optional kernel-level BPF filter
    # (e.g. --bpf "tcp or udp") needs libpcap/tcpdump and is therefore off by default.
    sniffer = AsyncSniffer(iface=args.iface, filter=args.bpf, prn=on_packet, store=False)
    try:
        sniffer.start()
    except PermissionError:
        sys.exit("Permission denied: capturing needs administrator rights. Re-run the command with sudo.")
    time.sleep(0.5)
    if sniffer.thread is not None and not sniffer.running:
        sys.exit("Capture failed to start (wrong interface name or missing permission). Try --list-ifaces and sudo.")

    print(f"Capturing on '{args.iface or 'default'}'  ->  {args.out}")
    print(f"Flows are emitted on FIN / RST / 120 s timeout, or after {args.idle:.0f} s without packets. Ctrl+C to stop.")
    start = time.time()
    try:
        while True:
            time.sleep(1.0)
            if getattr(sniffer, "exception", None) is not None:
                print(f"\nCapture stopped with an error: {sniffer.exception}")
                break
            gen.flush_idle(time.time(), args.idle)
            if int(time.time() - start) % 10 == 0:
                print(f"  packets={gen.n_packets:,}  open flows={len(gen.current):,}  flows written={sink.count:,}",
                      flush=True)
            if args.duration and time.time() - start >= args.duration:
                break
    except KeyboardInterrupt:
        print("\nStopping ...")
    finally:
        try:
            sniffer.stop()
        except Exception:
            pass
        gen.flush_all()
        sink.close()
        print(f"Finished. {gen.n_packets:,} packets, {sink.count:,} flows written to {args.out}")


def main():
    ap = argparse.ArgumentParser(description="Packet capture -> CIC-IDS2018-style flow features (CSV)")
    ap.add_argument("--iface", help="interface to capture on, e.g. en0 (Mac Wi-Fi)")
    ap.add_argument("--pcap", help="read this pcap/pcapng file instead of capturing live")
    ap.add_argument("--out", default="live_flows.csv", help="output CSV path (default live_flows.csv)")
    ap.add_argument("--idle", type=float, default=10.0,
                    help="live mode: emit a flow after this many seconds without packets (default 10)")
    ap.add_argument("--duration", type=float, default=0, help="live mode: stop after N seconds (0 = until Ctrl+C)")
    ap.add_argument("--append", action="store_true", help="live mode: append to an existing CSV")
    ap.add_argument("--bpf", default=None, help='optional BPF capture filter, e.g. "tcp or udp" (needs libpcap)')
    ap.add_argument("--ipv6", action="store_true", help="also process IPv6 (training data is mostly IPv4)")
    ap.add_argument("--flag-counts", action="store_true",
                    help="write real flag counts instead of 0/1 (training data is 0/1; leave off)")
    ap.add_argument("--max-packets", type=int, default=0, help="pcap mode: stop after N packets")
    ap.add_argument("--list-ifaces", action="store_true", help="show network interfaces and exit")
    args = ap.parse_args()

    if args.list_ifaces:
        return list_ifaces()
    if args.pcap:
        return run_pcap(args)
    return run_live(args)


if __name__ == "__main__":
    main()
