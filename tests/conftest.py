from pathlib import Path

def pytest_configure(config):
    # Keep temporary fixtures inside the new project; pytest creates its leaf directory.
    (Path(__file__).resolve().parents[1]/'work').mkdir(exist_ok=True)
