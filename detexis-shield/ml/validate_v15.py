"""Evaluate v15 with the unchanged session release criteria."""
from standalone_v15 import features
from validate_v14 import main

if __name__ == "__main__":
    main("v15", features)
