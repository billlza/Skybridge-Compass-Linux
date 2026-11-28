"""Private settings and identity state for deterministic desktop fixtures."""

from pathlib import Path


def capture_environment(parent: Path, inherited: dict[str, str]) -> dict[str, str]:
    env = inherited.copy()
    for name in ("DATA", "CONFIG", "CACHE"):
        directory = parent / name.lower()
        directory.mkdir(mode=0o700)
        env[f"XDG_{name}_HOME"] = str(directory)
    env.pop("SKYBRIDGE_SETTINGS_PATH", None)
    return env
