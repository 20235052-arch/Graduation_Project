# EntropyWatch: Proof of Concept

A first working prototype of our graduation project: real-time ransomware detection by monitoring file entropy.

## Files
| File | Purpose |
|---|---|
| `entropywatch.py` | The detector. Watches a folder and alerts on mass encryption. |
| `make_testdata.py` | Creates a safe test folder with 53 dummy files. |
| `simulate.py` | A safe attack simulator. It only runs inside the test folder and saves its key so files can be restored. |

## Setup
```
pip install watchdog cryptography
```

## Demo (two terminals)
```
# 1. Create the test folder
python make_testdata.py test_folder

# 2. Terminal A: start the detector
python entropywatch.py test_folder

# 3. Terminal B: run a simulated attack
python simulate.py test_folder full            # full encryption
python simulate.py test_folder intermittent    # partial encryption
python simulate.py test_folder benign          # harmless activity (should NOT alert)

# 4. Restore the files after an attack
python simulate.py test_folder decrypt
```
Run the test inside a virtual machine as good practice, even though the simulator is limited to the test folder.

## How detection works
1. **Baseline:** at startup, record the entropy of every file.
2. **Measure:** on every change, sample 4 KB from the start, middle and end of the file and take the highest entropy. Taking the highest sample means partially encrypted files are still caught.
3. **Flag:** a file is suspicious if its entropy is at least 7.5 bits/byte (close to random) and it rose by at least 1.0, or it is a new file with random content (e.g. `report.txt.locked`).
4. **Ignore:** archives and media (.zip, .jpg, .mp4, ...) are random by nature, so they are skipped.
5. **Alert:** at least 5 suspicious files within 10 seconds triggers a ransomware alert.

## First results (initial test, 50 target files)
| Scenario | Files flagged | Alert raised |
|---|---|---|
| Full encryption | 50 / 50 | Yes, after 5 files |
| Intermittent encryption | 32 / 50 | Yes, after 5 files |
| Benign (zipping and editing) | 0 | No |

## Limitations and next steps
- Intermittent encryption is only partly caught (32/50). Improve this with more samples per file or an ML model.
- The fixed thresholds should be replaced with a trained classifier (planned: Random Forest).
- The prototype alerts but does not stop the attacking process yet (planned: identify and suspend it with `psutil`).
- Measure how many files are lost before detection, and the CPU overhead.
