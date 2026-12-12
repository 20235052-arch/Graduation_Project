"""
SAFE ransomware-behaviour simulator for testing EntropyWatch.

- Only runs inside a folder created by make_testdata.py (marker file check).
- Saves the key so everything can be decrypted again.
- No spreading, no persistence, no ransom note: it just encrypts test files.

Modes:
    python simulate.py test_folder full          # encrypt whole files
    python simulate.py test_folder intermittent  # encrypt only parts of files
    python simulate.py test_folder benign        # harmless activity (zipping, editing)
    python simulate.py test_folder decrypt       # undo the encryption
"""
import os
import sys
import time
import zipfile

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MARKER = ".entropywatch_testdata"
KEYFILE = ".sim_key"
EXT = ".locked"
CHUNK = 4096


def aes_ctr(key, nonce, data):
    c = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    return c.update(data) + c.finalize()


def targets(folder):
    return sorted(os.path.join(folder, f) for f in os.listdir(folder)
                  if f.endswith((".txt", ".csv", ".py")))


def encrypt(folder, intermittent, delay=0.15):
    key, nonce = os.urandom(32), os.urandom(16)
    open(os.path.join(folder, KEYFILE), "wb").write(key + nonce)
    for path in targets(folder):
        data = open(path, "rb").read()
        if intermittent:
            # encrypt every other 4 KB block, leave the rest as plaintext
            out = bytearray(data)
            for off in range(0, len(data), CHUNK * 2):
                block = data[off:off + CHUNK]
                out[off:off + len(block)] = aes_ctr(key, nonce, block)
            data = bytes(out)
        else:
            data = aes_ctr(key, nonce, data)
        open(path, "wb").write(data)
        os.rename(path, path + EXT)
        print(f"  encrypted {os.path.basename(path)}")
        time.sleep(delay)


def decrypt(folder):
    raw = open(os.path.join(folder, KEYFILE), "rb").read()
    key, nonce = raw[:32], raw[32:]
    mode = open(os.path.join(folder, ".sim_mode")).read().strip()
    for f in os.listdir(folder):
        if not f.endswith(EXT):
            continue
        path = os.path.join(folder, f)
        data = open(path, "rb").read()
        if mode == "intermittent":
            out = bytearray(data)
            for off in range(0, len(data), CHUNK * 2):
                block = data[off:off + CHUNK]
                out[off:off + len(block)] = aes_ctr(key, nonce, block)
            data = bytes(out)
        else:
            data = aes_ctr(key, nonce, data)
        open(path[:-len(EXT)], "wb").write(data)
        os.remove(path)
    print("[+] Files restored.")


def benign(folder, delay=0.15):
    # Legitimate activity: create zip backups and edit text files.
    for i, path in enumerate(targets(folder)[:15]):
        with zipfile.ZipFile(os.path.join(folder, f"backup_{i:02d}.zip"), "w",
                             zipfile.ZIP_DEFLATED) as z:
            z.write(path, os.path.basename(path))
        with open(path, "a") as f:
            f.write("\nedited by user")
        print(f"  backed up and edited {os.path.basename(path)}")
        time.sleep(delay)


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(1)
    folder, mode = sys.argv[1], sys.argv[2]
    if not os.path.exists(os.path.join(folder, MARKER)):
        sys.exit("Refusing to run: not a test folder created by make_testdata.py")
    if mode in ("full", "intermittent"):
        open(os.path.join(folder, ".sim_mode"), "w").write(mode)
        encrypt(folder, intermittent=(mode == "intermittent"))
    elif mode == "benign":
        benign(folder)
    elif mode == "decrypt":
        decrypt(folder)
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
