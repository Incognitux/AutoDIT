"""Unit tests for foundation-only GraphQL SDL ingestion scaffolding."""

from pathlib import Path

import pytest

from autodit.ingestion import GraphQLSchemaStub


def test_graphql_schema_stub_parses_sorted_operations_and_endpoints(tmp_path: Path) -> None:
    sdl = """
    type Query {
      user(id: ID!): User
      health: String
    }

    type Mutation {
      updateEmail(userId: ID!, email: String!): User
    }
    """
    schema_file = tmp_path / "schema.graphql"
    schema_file.write_text(sdl, encoding="utf-8")

    stub = GraphQLSchemaStub()
    operations = stub.parse_operations(sdl)
    assert [(op.operation_type, op.name, op.arguments) for op in operations] == [
        ("mutation", "updateEmail", ("userId", "email")),
        ("query", "health", ()),
        ("query", "user", ("id",)),
    ]

    endpoints = stub.parse(schema_file)
    assert [(ep.method, ep.path) for ep in endpoints] == [
        ("POST", "/graphql#mutation.updateEmail"),
        ("POST", "/graphql#query.health"),
        ("POST", "/graphql#query.user"),
    ]
    assert endpoints[0].parameters[0]["name"] == "userId"


def test_graphql_fetch_introspection_is_explicitly_out_of_scope() -> None:
    stub = GraphQLSchemaStub()
    with pytest.raises(NotImplementedError, match="out of scope"):
        stub.fetch_introspection("http://127.0.0.1:5050/graphql")
