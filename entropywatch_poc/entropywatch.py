"""
EntropyWatch - proof-of-concept ransomware detector.

Watches a folder, measures the Shannon entropy of every file that changes,
and raises an alert when many files jump to near-random entropy within a
short time window (the signature of mass encryption).

Usage:
    python entropywatch.py <folder> [--window 10] [--threshold 5]
"""
import argparse
import math
import os
import time
from collections import Counter, deque

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

HIGH_ENTROPY = 7.5      # bits per byte; encrypted data is close to 8.0
MIN_JUMP = 1.0          # entropy must rise by at least this much vs. before
SAMPLE_SIZE = 4096      # bytes read from each of start / middle / end
# File types that are naturally high-entropy (compressed). Changes to these
# alone are not suspicious, which cuts false positives.
NATURALLY_HIGH = {".zip", ".gz", ".7z", ".rar", ".jpg", ".jpeg", ".png",
                  ".mp4", ".mp3", ".pdf", ".docx", ".xlsx"}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def file_entropy(path: str) -> float:
    """Entropy of samples from the start, middle and end of a file.
    Returns the MAX of the three, so partially (intermittently)
    encrypted files are still caught."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size <= SAMPLE_SIZE * 3:
                return shannon_entropy(f.read())
            samples = []
            for offset in (0, size // 2, size - SAMPLE_SIZE):
                f.seek(offset)
                samples.append(shannon_entropy(f.read(SAMPLE_SIZE)))
            return max(samples)
    except (OSError, PermissionError):
        return -1.0


class EntropyHandler(FileSystemEventHandler):
    def __init__(self, folder, window, threshold):
        self.window = window
        self.threshold = threshold
        self.baseline = {}            # path -> last known entropy
        self.suspicious = deque()     # timestamps of suspicious changes
        self.alerted = False
        self.flagged = set()          # files already counted as suspicious
        print(f"[*] Building baseline for {folder} ...")
        for root, _, files in os.walk(folder):
            for name in files:
                p = os.path.join(root, name)
                self.baseline[p] = file_entropy(p)
        print(f"[*] Baseline ready: {len(self.baseline)} files. Monitoring...\n")

    def _check(self, path):
        if os.path.isdir(path) or not os.path.exists(path):
            return
        new = file_entropy(path)
        if new < 0:
            return
        old = self.baseline.get(path)
        ext = os.path.splitext(path)[1].lower()
        self.baseline[path] = new
        if old is not None and old <= 0:
            old = None                # was an empty file: treat as new
        if ext in NATURALLY_HIGH:
            return                    # archives/media are random by nature
        if path in self.flagged:
            return                    # count each file only once

        # A new file with an unknown/odd extension and random content
        # (e.g. report.txt -> report.txt.locked) counts as suspicious too.
        jumped = old is not None and new - old >= MIN_JUMP
        new_random_file = old is None
        if new >= HIGH_ENTROPY and (jumped or new_random_file):
            now = time.time()
            self.flagged.add(path)
            self.suspicious.append(now)
            while self.suspicious and now - self.suspicious[0] > self.window:
                self.suspicious.popleft()
            old_s = f"{old:.2f}" if old is not None else "new"
            print(f"  [!] {os.path.basename(path):30s} entropy {old_s} -> {new:.2f}"
                  f"   ({len(self.suspicious)} suspicious in last {self.window}s)")
            if len(self.suspicious) >= self.threshold and not self.alerted:
                self.alerted = True
                print("\n" + "=" * 62)
                print("  RANSOMWARE ALERT: mass encryption behaviour detected!")
                print(f"  {len(self.suspicious)} files became near-random in "
                      f"under {self.window} seconds.")
                print("=" * 62 + "\n")

    def on_modified(self, event):
        self._check(event.src_path)

    def on_created(self, event):
        self._check(event.src_path)

    def on_moved(self, event):
        # A renamed file that was already counted (report.txt -> report.txt.locked)
        # is the same file, so do not count it twice.
        if event.src_path in self.flagged:
            self.flagged.add(event.dest_path)
            self.baseline[event.dest_path] = self.baseline.pop(event.src_path, 0)
            return
        self._check(event.dest_path)


def main():
    ap = argparse.ArgumentParser(description="EntropyWatch PoC")
    ap.add_argument("folder")
    ap.add_argument("--window", type=int, default=10, help="seconds")
    ap.add_argument("--threshold", type=int, default=5,
                    help="suspicious files within the window to raise an alert")
    args = ap.parse_args()

    handler = EntropyHandler(args.folder, args.window, args.threshold)
    obs = Observer()
    obs.schedule(handler, args.folder, recursive=True)
    obs.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        obs.stop()
    obs.join()


if __name__ == "__main__":
    main()
