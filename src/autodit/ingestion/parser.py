"""OpenAPI 3.x validation and parsing."""

from pathlib import Path
from typing import Any

import yaml

from autodit.models import Endpoint

try:
    from openapi_spec_validator import validate
except ImportError:  # pragma: no cover
    validate = None  # type: ignore[assignment]


def _resolve_refs(node: Any, root: dict[str, Any], seen: frozenset[str] = frozenset()) -> Any:
    """Resolve local OpenAPI JSON Pointer ($ref) references with cycle protection."""
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/") and ref not in seen:
            target: Any = root
            for part in ref[2:].split("/"):
                unescaped = part.replace("~1", "/").replace("~0", "~")
                if isinstance(target, dict) and unescaped in target:
                    target = target[unescaped]
                else:
                    target = None
                    break
            if target is not None:
                resolved = _resolve_refs(target, root, seen | {ref})
                if isinstance(resolved, dict):
                    siblings = {
                        k: _resolve_refs(v, root, seen | {ref})
                        for k, v in node.items()
                        if k != "$ref"
                    }
                    return {**resolved, **siblings}
                return resolved
        return {k: _resolve_refs(v, root, seen) for k, v in node.items()}
    if isinstance(node, list):
        return [_resolve_refs(item, root, seen) for item in node]
    return node


def parse_openapi_spec(spec_path: Path | str) -> list[Endpoint]:
    """Validate and parse an OpenAPI 3.x spec file into a list of Endpoint models."""
    path = Path(spec_path)
    with path.open("r", encoding="utf-8") as f:
        spec: dict[str, Any] = yaml.safe_load(f)

    if validate is not None:
        validate(spec)

    endpoints: list[Endpoint] = []
    paths: dict[str, Any] = spec.get("paths", {})
    http_methods = ["get", "post", "put", "patch", "delete", "options", "head"]

    for path_str, path_item in sorted(paths.items()):
        if not isinstance(path_item, dict):
            continue
        for method in http_methods:
            if method in path_item:
                op = path_item[method]
                if not isinstance(op, dict):
                    continue
                auth_required = "security" in op or "security" in spec
                raw_params = op.get("parameters", [])
                raw_responses = op.get("responses", {})
                endpoints.append(
                    Endpoint(
                        method=method.upper(),
                        path=path_str,
                        summary=op.get("summary", ""),
                        parameters=_resolve_refs(raw_params, spec),
                        auth_required=auth_required,
                        response_schemas=_resolve_refs(raw_responses, spec),
                    )
                )

    return sorted(endpoints, key=lambda e: (e.path, e.method))
