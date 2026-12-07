import json
import hashlib
from pathlib import Path
from functools import lru_cache
from typing import Any


FLAGS_PATH = Path(__file__).parent.parent / "config" / "feature_flags.json"


class FeatureFlags:
    def __init__(self, path: Path = FLAGS_PATH):
        self._path = path
        self._flags: dict[str, Any] = {}
        self.reload()

    def reload(self) -> None:
        with open(self._path) as f:
            data = json.load(f)
        self._flags = data.get("flags", {})

    def is_enabled(self, flag: str, user_id: int | None = None) -> bool:
        flag_config = self._flags.get(flag)
        if not flag_config:
            return False
        if not flag_config.get("enabled", False):
            return False

        rollout = flag_config.get("rollout_percentage", 100)
        if rollout >= 100:
            return True
        if rollout <= 0:
            return False

        if user_id is None:
            return False

        # Deterministic rollout via hash
        bucket = int(hashlib.md5(f"{flag}:{user_id}".encode()).hexdigest(), 16) % 100
        return bucket < rollout

    def get_all(self) -> dict[str, Any]:
        return self._flags

    def set_flag(self, flag: str, enabled: bool) -> None:
        if flag in self._flags:
            self._flags[flag]["enabled"] = enabled
            self._persist()

    def _persist(self) -> None:
        with open(self._path, "w") as f:
            json.dump({"flags": self._flags}, f, indent=2)


@lru_cache
def get_flags() -> FeatureFlags:
    return FeatureFlags()
