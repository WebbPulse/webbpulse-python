"""Tests that a conditional write keeps its own placeholders while the client is shared.

boto3 numbers the placeholders of a condition object from one counter per client and resets
it at the start of every request. A write on another thread could reset it halfway through a
condition, giving two values the same placeholder. These tests make that interleaving happen
every time by sending another write from inside the rendering of the condition.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

import pytest
from boto3.dynamodb.conditions import Attr, ConditionBase, Equals

from webbpulse.dynamodb import ConditionFailed, Repository
from webbpulse.testing import create_table

if TYPE_CHECKING:
    from boto3.dynamodb.conditions import _ConditionBaseExpressionType

TABLE = "documents"
KEY = {"pk": "d1"}


class InterruptedEquals(Equals):
    """An equality condition that runs another write whenever it is rendered."""

    def __init__(self, name: str, value: str, interrupt: Callable[[], None]) -> None:
        """Compare the attribute `name` with `value`, calling `interrupt` on each rendering.

        Args:
            name: The attribute to compare.
            value: The value it must equal.
            interrupt: The write to send while the condition is being rendered.
        """
        super().__init__(Attr(name), value)
        self._interrupt = interrupt

    def get_expression(self) -> _ConditionBaseExpressionType:
        """Send the interrupting write, then describe the comparison as usual.

        Returns:
            The expression parts boto3 builds the condition from.
        """
        self._interrupt()
        return super().get_expression()


def put(repo: Repository, condition: ConditionBase) -> None:
    """Replace the item when `condition` holds."""
    repo.put({**KEY, "done": "yes"}, condition=condition)


def update(repo: Repository, condition: ConditionBase) -> None:
    """Mark the item done when `condition` holds."""
    repo.update(KEY, update_expression="SET done = :done", expression_values={":done": "yes"}, condition=condition)


def delete(repo: Repository, condition: ConditionBase) -> None:
    """Delete the item when `condition` holds."""
    repo.delete(KEY, condition=condition)


@pytest.mark.parametrize("write", [put, update, delete])
def test_a_write_during_rendering_does_not_let_a_false_condition_pass(
    dynamodb_resource: Any, write: Callable[[Repository, ConditionBase], None]
) -> None:
    """A condition whose first part is false is still refused when another write interrupts it.

    With shared placeholders the second comparison overwrites the first, so the write is
    checked against the second one alone and goes through.
    """
    create_table(dynamodb_resource, TABLE)
    repo = Repository(TABLE, prefix="")
    stored = {**KEY, "owner": "alice", "state": "open"}
    repo.put(stored)
    condition = Attr("owner").eq("bob") & InterruptedEquals("state", "open", lambda: repo.put({"pk": "other"}))

    with pytest.raises(ConditionFailed):
        write(repo, condition)

    assert repo.get(KEY) == stored
