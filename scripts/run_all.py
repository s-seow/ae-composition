import subprocess, sys

def run(cmd):
    print("\n==> ", " ".join(cmd))
    subprocess.run(cmd, check=True)

def main():
    run([sys.executable, "-m", "tests.test_primitives"])
    run([sys.executable, "scripts/demo_em_linkability.py", "--trials", "20000"])
    run([sys.executable, "scripts/demo_mte_padding_oracle.py", "--message", "Attack at dawn"])
    run([sys.executable, "scripts/demo_etm_secure.py", "--trials", "20000"])

if __name__ == "__main__":
    main()
