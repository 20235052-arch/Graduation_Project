"""
Creates a safe test folder full of dummy files (text, CSV, code, and a few
naturally high-entropy files) for testing EntropyWatch.

Usage:
    python make_testdata.py [folder]      (default: ./test_folder)
"""
import os
import random
import sys
import zipfile

MARKER = ".entropywatch_testdata"   # the simulator only runs where this exists
WORDS = ("security forensics cloud data report student project network "
         "analysis evidence encryption system user file the and of to").split()


def main():
    folder = sys.argv[1] if len(sys.argv) > 1 else "test_folder"
    os.makedirs(folder, exist_ok=True)
    open(os.path.join(folder, MARKER), "w").write("safe test data\n")

    for i in range(30):
        text = " ".join(random.choices(WORDS, k=random.randint(300, 3000)))
        open(os.path.join(folder, f"document_{i:02d}.txt"), "w").write(text)
    for i in range(10):
        rows = "\n".join(f"{j},{random.randint(1, 999)},{random.random():.4f}"
                         for j in range(500))
        open(os.path.join(folder, f"data_{i:02d}.csv"), "w").write("id,value,score\n" + rows)
    for i in range(10):
        code = "\n".join(f"def func_{j}(x):\n    return x * {j}\n" for j in range(100))
        open(os.path.join(folder, f"script_{i:02d}.py"), "w").write(code)
    # Naturally high-entropy files (should NOT trigger alerts on their own)
    for i in range(3):
        with zipfile.ZipFile(os.path.join(folder, f"archive_{i}.zip"), "w",
                             zipfile.ZIP_DEFLATED) as z:
            z.writestr("random.bin", os.urandom(20000))

    print(f"[+] Created {len(os.listdir(folder)) - 1} test files in '{folder}'")


if __name__ == "__main__":
    main()
