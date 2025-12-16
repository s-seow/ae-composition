import sys, os

sys.path.append(os.path.dirname(os.path.dirname(__file__)))

from src.attacks.em_linkability import main
if __name__ == "__main__":
    main()
