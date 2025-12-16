import sys, os

sys.path.append(os.path.dirname(os.path.dirname(__file__)))

from src.harness.cca_experiment import main
if __name__ == "__main__":
    main()
