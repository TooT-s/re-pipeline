import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import sturb_pure as S

def main():
    blob = open(os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib",
                             "arm64-v8a", "libflutter.so"), "rb").read()
    t = 0
    for i in range(0, len(blob) - 8192, 8192):
        t += len(S.scan_words(blob[i:i+8192], i, 8))
    print("slots=%d" % t)

if __name__ == "__main__":
    main()
