"""Read the existing implementation without writing beside it."""
import importlib.util
import os
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


prioritizer = load_module("original_prioritizer", ROOT / "ml/prioritizer.py")


def load_training():
    # train.py creates FIG at import time; its unchanged copy must point into tmp.
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory)
        for name in ("train.py", "prioritizer.py"):
            shutil.copyfile(ROOT / "ml" / name, path / name)
        previous = sys.modules.get("prioritizer")
        old_cache = os.environ.get("MPLCONFIGDIR")
        os.environ["MPLCONFIGDIR"] = str(path / "matplotlib")
        try:
            sys.modules["prioritizer"] = load_module("prioritizer", path / "prioritizer.py")
            training = load_module("original_training", path / "train.py")
        finally:
            if previous is None:
                sys.modules.pop("prioritizer", None)
            else:
                sys.modules["prioritizer"] = previous
            if old_cache is None:
                os.environ.pop("MPLCONFIGDIR", None)
            else:
                os.environ["MPLCONFIGDIR"] = old_cache
    training.ROOT = str(ROOT)
    return training
