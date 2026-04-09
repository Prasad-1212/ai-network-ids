# ============================================================
# FILE: main.py
# PURPOSE: Entry point — connects all 4 modules into one
#          running real-time IDS pipeline
#
# HOW TO RUN:
#   python main.py
#   (Run VS Code as Administrator — Scapy needs it)
#
# PRESS Ctrl+C to stop
# ============================================================


# ── STANDARD LIBRARY IMPORTS ─────────────────────────────────
# These come with Python — no pip install needed

import threading
# threading: lets us run multiple things at the same time
# We create 2 threads:
#   Thread 1 = captures packets (runs sniff forever)
#   Thread 2 = processes packets (extract → predict → save)

import queue
# queue.Queue: a thread-safe pipe between Thread 1 and Thread 2
# Thread 1 puts()  packets into the queue
# Thread 2 gets()  packets from the queue
# Queue handles all locking automatically — we never get corruption

import time
# time: we use time.sleep() to avoid busy-waiting
# and time.time() to track statistics

import sys
# sys: used for sys.exit() to cleanly stop the program

import os
# os: used to build file paths that work on any OS

import signal
# signal: lets us catch Ctrl+C gracefully
# Without this, Ctrl+C can leave MySQL connections open


# ── PROJECT MODULE IMPORTS ────────────────────────────────────
# Add project root to Python path so all modules can be found
# This is needed because main.py imports from subfolders

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.append(BASE_DIR)

# Now import our own modules
from scapy.all          import sniff, IP, TCP, UDP, ICMP
from features.extractor import extract_features
from model.predict      import predict
from database.db        import (
    save_packet,
    save_features,
    save_alert,
    get_threat_stats
)


# ── GLOBAL QUEUE ─────────────────────────────────────────────
# maxsize=1000 means the queue holds maximum 1000 packets
# If Thread 2 is too slow and queue fills up,
# Thread 1 will pause instead of using infinite memory
# This is called "backpressure" — protecting against memory overflow

packet_queue = queue.Queue(maxsize=1000)


# ── GLOBAL STATISTICS ────────────────────────────────────────
# These counters are updated by Thread 2 and printed periodically
# We use a dictionary so we can pass it between functions easily

stats = {
    "total_packets"  : 0,   # all packets seen
    "threats_found"  : 0,   # packets classified as non-Normal
    "dos_count"      : 0,   # DoS attacks specifically
    "probe_count"    : 0,   # Port scan / probe attacks
    "other_count"    : 0,   # Other attack types
    "start_time"     : time.time(),  # when did we start?
}


# ── COLOUR CONSTANTS ─────────────────────────────────────────
# ANSI escape codes — special text sequences that terminals
# interpret as colour instructions
# \033[ starts an escape sequence
# 92m = bright green, 91m = bright red, 93m = yellow etc.
# \033[0m resets back to normal colour

GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
WHITE  = "\033[97m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

# Note: colours only work in real terminal (cmd/PowerShell)
# They may show as gibberish in some VS Code terminals
# To disable, set: GREEN = RED = YELLOW = CYAN = WHITE = RESET = BOLD = ""


# ============================================================
# FUNCTION 1: capture_packets()
# Runs in Thread 1 — captures packets and puts in queue
# ============================================================

def capture_packets():
    """
    This function runs forever in Thread 1.
    It calls Scapy's sniff() which fires packet_handler()
    for every single packet that arrives on the network card.
    """

    def packet_handler(packet):
        """
        Called by Scapy for EVERY packet.
        Just puts the packet into the queue — nothing else.
        We keep this function tiny so Scapy is never slowed down.
        If we did processing here, we would miss packets.
        """
        try:
            # put_nowait() puts packet in queue WITHOUT waiting
            # If queue is full it raises queue.Full exception
            # We catch that and just drop the packet
            # (better to drop a packet than freeze capture)
            packet_queue.put_nowait(packet)

        except queue.Full:
            # Queue is full — Thread 2 is too slow
            # We silently drop this packet and keep going
            # In production you'd log this, but here we skip
            pass

    print(f"{CYAN}[Capture Thread] Starting packet capture...{RESET}")
    print(f"{CYAN}[Capture Thread] Open a browser to generate traffic!{RESET}\n")

    try:
        # sniff() runs forever (count=0 means no limit)
        # prn=packet_handler → call this for every packet
        # store=False → don't keep packets in RAM (saves memory)
        # iface=None → auto-detect network interface
        sniff(
            prn=packet_handler,
            store=False,
            count=0,
            iface=None
        )
    except Exception as e:
        print(f"{RED}[Capture Thread] Error: {e}{RESET}")


# ============================================================
# FUNCTION 2: process_packets()
# Runs in Thread 2 — extracts features, runs AI, saves to DB
# ============================================================

def process_packets():
    """
    This function runs forever in Thread 2.
    It reads packets from the queue one by one,
    extracts 23 features, runs the AI model,
    and saves threats to the database.
    """

    print(f"{YELLOW}[Worker Thread] Ready to process packets...{RESET}\n")

    while True:
        # ── GET ONE PACKET FROM QUEUE ─────────────────────
        try:
            # block=True  → wait if queue is empty (don't waste CPU)
            # timeout=1.0 → wait max 1 second then loop again
            #               This lets us check if we should stop
            packet = packet_queue.get(block=True, timeout=1.0)

        except queue.Empty:
            # Queue was empty for 1 second — just loop and wait
            # This is normal during quiet network periods
            continue

        # ── STEP 1: EXTRACT FEATURES ─────────────────────
        # extract_features() returns dict of 23 features
        # or None if packet has no IP layer (e.g. ARP)
        features = extract_features(packet)

        if features is None:
            # Not an IP packet — skip it
            # Mark this task as done in the queue
            packet_queue.task_done()
            continue

        # Update total packet count
        stats["total_packets"] += 1

        # ── STEP 2: RUN AI MODEL ──────────────────────────
        try:
            # predict() returns (label, confidence)
            # label      = "Normal", "DoS", "Probe", "Other"
            # confidence = float 0.0 to 1.0 e.g. 0.94
            label, confidence = predict(features)

        except Exception as e:
            # If model fails on a weird packet, skip it
            # Don't let one bad packet crash the whole system
            print(f"{RED}[Model Error] {e}{RESET}")
            packet_queue.task_done()
            continue

        # ── STEP 3: PRINT TO TERMINAL ─────────────────────
        src = features["src_ip"]
        dst = features["dst_ip"]
        sp  = features["src_port"]
        dp  = features["dst_port"]

        if label == "Normal":
            # Print normal traffic in dim white — not alarming
            # Only print every 100th normal packet to avoid spam
            if stats["total_packets"] % 100 == 0:
                print(f"{WHITE}[{stats['total_packets']:>6}] "
                      f"NORMAL  {src}:{sp} → {dst}:{dp} "
                      f"({confidence:.0%}){RESET}")
        else:
            # Print threats in RED — always show every one
            stats["threats_found"] += 1

            # Choose colour based on severity
            if label == "DoS":
                colour = RED
                stats["dos_count"] += 1
            elif label == "Probe":
                colour = YELLOW
                stats["probe_count"] += 1
            else:
                colour = CYAN
                stats["other_count"] += 1

            print(f"{colour}{BOLD}"
                  f"[THREAT] {label:<8} | "
                  f"{src}:{sp} → {dst}:{dp} | "
                  f"Confidence: {confidence:.0%}"
                  f"{RESET}")

        # ── STEP 4: SAVE TO DATABASE ──────────────────────
        # Only save if it's a threat OR every 50th normal packet
        # (Saving every normal packet would fill the DB too fast)

        should_save = (label != "Normal") or \
                      (stats["total_packets"] % 50 == 0)

        if should_save:
            try:
                # save_packet() → returns new packet row ID
                packet_id = save_packet(features)

                if packet_id:
                    # save_features() → saves all 23 features
                    save_features(packet_id, features)

                    # save_alert() → saves threat classification
                    # MySQL TRIGGER auto-fires if confidence > 0.85
                    if label != "Normal":
                        save_alert(
                            packet_id,
                            label,
                            confidence,
                            features["src_ip"],
                            features["dst_ip"]
                        )

            except Exception as e:
                # Database error — print but don't crash
                # Packet capture continues even if DB is down
                print(f"{RED}[DB Error] {e}{RESET}")

        # Tell the queue this packet is done processing
        # This is needed for queue.join() to work correctly
        packet_queue.task_done()


# ============================================================
# FUNCTION 3: print_stats()
# Runs in Thread 3 — prints a summary every 30 seconds
# ============================================================

def print_stats():
    """
    Runs in its own thread.
    Prints a summary dashboard every 30 seconds.
    Shows how many packets processed, threats found etc.
    """

    while True:
        # Sleep 30 seconds before printing stats
        time.sleep(30)

        elapsed = time.time() - stats["start_time"]
        # time.time() returns seconds since 1970 (Unix timestamp)
        # Subtracting start_time gives seconds elapsed

        pps = stats["total_packets"] / elapsed if elapsed > 0 else 0
        # pps = packets per second processed

        print(f"\n{BOLD}{'─'*50}")
        print(f"  LIVE STATS  ({elapsed/60:.1f} mins running)")
        print(f"{'─'*50}{RESET}")
        print(f"  Total packets   : {stats['total_packets']:,}")
        print(f"  Threats found   : {stats['threats_found']:,}")
        print(f"  DoS attacks     : {stats['dos_count']:,}")
        print(f"  Probe/Scan      : {stats['probe_count']:,}")
        print(f"  Other           : {stats['other_count']:,}")
        print(f"  Packets/sec     : {pps:.1f}")
        print(f"  Queue size now  : {packet_queue.qsize()}")

        # Also fetch stats from database
        try:
            db_stats = get_threat_stats()
            if db_stats:
                print(f"\n  Database totals:")
                for threat, count in db_stats.items():
                    print(f"    {threat:<12}: {count:,}")
        except Exception:
            pass  # DB might be unavailable — skip gracefully

        print(f"{BOLD}{'─'*50}{RESET}\n")


# ============================================================
# FUNCTION 4: handle_shutdown()
# Called when user presses Ctrl+C
# ============================================================

def handle_shutdown(sig, frame):
    """
    Graceful shutdown when Ctrl+C is pressed.
    sig   = signal number (we don't use this)
    frame = current stack frame (we don't use this either)
    """

    print(f"\n\n{YELLOW}[Shutdown] Ctrl+C detected — stopping...{RESET}")
    print(f"\n{BOLD}── Final Statistics ──────────────────────{RESET}")
    print(f"  Total packets processed : {stats['total_packets']:,}")
    print(f"  Total threats detected  : {stats['threats_found']:,}")
    print(f"    DoS attacks   : {stats['dos_count']:,}")
    print(f"    Probe/Scans   : {stats['probe_count']:,}")
    print(f"    Other attacks : {stats['other_count']:,}")

    elapsed = time.time() - stats["start_time"]
    print(f"  Total time running : {elapsed/60:.1f} minutes")
    print(f"{BOLD}──────────────────────────────────────────{RESET}")
    print(f"\n{GREEN}[Shutdown] All done. Goodbye!{RESET}\n")

    sys.exit(0)
    # sys.exit(0) cleanly stops the program
    # 0 means "exited successfully" (non-zero = error)


# ============================================================
# MAIN — entry point
# Everything starts here when you run: python main.py
# ============================================================

if __name__ == "__main__":

    # ── PRINT BANNER ─────────────────────────────────────
    print(f"\n{BOLD}{GREEN}")
    print("  ╔══════════════════════════════════════════╗")
    print("  ║     AI Network Intrusion Detection       ║")
    print("  ║     System  —  v1.0                      ║")
    print("  ║     CN + SQL + Python + AI               ║")
    print("  ╚══════════════════════════════════════════╝")
    print(f"{RESET}")

    # ── REGISTER Ctrl+C HANDLER ──────────────────────────
    # signal.signal() tells Python: "when SIGINT arrives
    # (which is what Ctrl+C sends), call handle_shutdown()"
    # Without this, Ctrl+C causes an ugly traceback
    signal.signal(signal.SIGINT, handle_shutdown)

    # ── CREATE THREADS ────────────────────────────────────

    # Thread 1 — Packet Capture
    # target=capture_packets → which function to run
    # daemon=True → thread dies automatically when main program exits
    #               Without daemon=True, thread keeps running even
    #               after main program exits — program never closes!
    t1 = threading.Thread(
        target=capture_packets,
        name="CaptureThread",
        daemon=True
    )

    # Thread 2 — Packet Processing
    t2 = threading.Thread(
        target=process_packets,
        name="WorkerThread",
        daemon=True
    )

    # Thread 3 — Stats Printer
    t3 = threading.Thread(
        target=print_stats,
        name="StatsThread",
        daemon=True
    )

    # ── START THREADS ─────────────────────────────────────
    # .start() begins the thread — it runs independently
    # All 3 threads start almost simultaneously
    print(f"{GREEN}[Main] Starting all threads...{RESET}\n")

    t1.start()   # begin packet capture
    time.sleep(1)  # tiny pause — let capture thread initialise
    t2.start()   # begin packet processing
    t3.start()   # begin stats printing

    print(f"{GREEN}[Main] All systems running!{RESET}")
    print(f"{WHITE}[Main] Press Ctrl+C to stop\n{RESET}")

    # ── KEEP MAIN THREAD ALIVE ────────────────────────────
    # The main thread must stay alive — if it exits,
    # daemon threads die with it.
    # We loop forever, sleeping to avoid wasting CPU.
    # Ctrl+C interrupts this loop and calls handle_shutdown()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        handle_shutdown(None, None)