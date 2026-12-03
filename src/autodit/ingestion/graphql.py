"""Foundation-only GraphQL schema ingestion scaffolding (full checks out of scope)."""

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from autodit.models import Endpoint

GraphQLOperationType = Literal["query", "mutation", "subscription"]

_ROOT_BLOCK_PATTERN = re.compile(
    r"\btype\s+(Query|Mutation|Subscription)\s*\{([^}]*)\}",
    re.DOTALL,
)
_FIELD_PATTERN = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:\s*([^\s#]+)",
    re.MULTILINE,
)


@dataclass(frozen=True)
class GraphQLOperation:
    """Typed representation of a parsed GraphQL root operation."""

    operation_type: GraphQLOperationType
    name: str
    arguments: tuple[str, ...] = ()
    return_type: str = ""
    auth_required: bool = False


class GraphQLParser(ABC):
    """Abstract interface for future GraphQL schema/introspection ingestion."""

    @abstractmethod
    def parse_operations(self, sdl_text: str) -> list[GraphQLOperation]:
        """Extract sorted GraphQLOperation records from GraphQL SDL text."""

    @abstractmethod
    def parse(self, source: Path | str, endpoint_path: str = "/graphql") -> list[Endpoint]:
        """Parse a GraphQL schema source into sorted Endpoint scaffolding."""


class GraphQLSchemaStub(GraphQLParser):
    """Deterministic foundation stub for GraphQL SDL parsing without security probing."""

    def parse_operations(self, sdl_text: str) -> list[GraphQLOperation]:
        """Parse top-level Query, Mutation, and Subscription fields from GraphQL SDL."""
        operations: list[GraphQLOperation] = []
        type_map: dict[str, GraphQLOperationType] = {
            "Query": "query",
            "Mutation": "mutation",
            "Subscription": "subscription",
        }
        for root_name, body in _ROOT_BLOCK_PATTERN.findall(sdl_text):
            op_type = type_map[root_name]
            for field_name, raw_args, return_type in _FIELD_PATTERN.findall(body):
                args: tuple[str, ...] = ()
                if raw_args:
                    args = tuple(
                        part.split(":", 1)[0].strip()
                        for part in raw_args.split(",")
                        if part.strip()
                    )
                operations.append(
                    GraphQLOperation(
                        operation_type=op_type,
                        name=field_name,
                        arguments=args,
                        return_type=return_type,
                    )
                )
        return sorted(operations, key=lambda op: (op.operation_type, op.name))

    def parse(self, source: Path | str, endpoint_path: str = "/graphql") -> list[Endpoint]:
        """Map GraphQL SDL operations into deterministic Endpoint scaffolding."""
        path_obj = Path(source)
        sdl_text = path_obj.read_text(encoding="utf-8") if path_obj.exists() else str(source)
        operations = self.parse_operations(sdl_text)
        base = endpoint_path.rstrip("/") or "/graphql"
        endpoints = [
            Endpoint(
                method="POST",
                path=f"{base}#{op.operation_type}.{op.name}",
                summary=f"GraphQL {op.operation_type} {op.name}",
                parameters=[
                    {"name": arg, "in": "graphql_arg", "schema": {"type": "string"}}
                    for arg in op.arguments
                ],
                auth_required=op.auth_required,
            )
            for op in operations
        ]
        return sorted(endpoints, key=lambda ep: (ep.path, ep.method))

    def fetch_introspection(self, target_url: str) -> dict[str, object]:
        """Placeholder for future live GraphQL introspection (explicitly out of scope)."""
        raise NotImplementedError(
            f"Live GraphQL introspection for '{target_url}' is out of scope for MVP."
        )
