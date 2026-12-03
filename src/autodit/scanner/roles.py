"""Role simulation contexts and identity definitions."""

import json
from pathlib import Path

import yaml

from autodit.models import RoleContext

PRIVILEGE_RANK: dict[str, int] = {
    "anonymous": 0,
    "low": 1,
    "user": 2,
    "alt_user": 2,
    "high": 3,
    "admin": 4,
}


def load_roles_file(path: Path) -> list[RoleContext]:
    """Load RoleContext definitions from a JSON or YAML file."""
    raw_text = path.read_text(encoding="utf-8")
    data = json.loads(raw_text) if path.suffix.lower() == ".json" else yaml.safe_load(raw_text)

    if isinstance(data, dict) and "roles" in data:
        entries = data["roles"]
    elif isinstance(data, list):
        entries = data
    else:
        raise ValueError("Roles file must contain a list of role objects or a 'roles' key.")

    if not isinstance(entries, list):
        raise TypeError("'roles' entry must be a list of role objects.")

    roles: list[RoleContext] = []
    for item in entries:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("name"), str)
            or not item["name"].strip()
        ):
            raise ValueError("Each role entry must be an object with a non-empty 'name'.")
        privilege = str(item.get("privilege", "user")).lower()
        if privilege not in PRIVILEGE_RANK:
            raise ValueError(
                f"Invalid privilege '{privilege}' for role '{item['name']}'. "
                f"Expected one of: {', '.join(PRIVILEGE_RANK)}."
            )
        headers = item.get("headers") or {}
        if not isinstance(headers, dict):
            raise TypeError(f"Role '{item['name']}' headers must be a mapping.")
        roles.append(
            RoleContext(
                name=str(item["name"]),
                token=str(item["token"]) if item.get("token") is not None else None,
                headers={str(k): str(v) for k, v in headers.items()},
                privilege=privilege,
            )
        )
    return roles


__all__ = ["PRIVILEGE_RANK", "RoleContext", "load_roles_file"]
