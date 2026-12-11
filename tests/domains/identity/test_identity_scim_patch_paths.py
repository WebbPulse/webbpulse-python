"""Tests for SCIM PATCH bodies the parser refuses, and the less common paths `apply_patch` handles."""

from __future__ import annotations

from typing import Any

import pytest

from webbpulse.identity.scim import ENTERPRISE_USER_SCHEMA, USER_SCHEMA, ScimError, apply_patch, parse_patch_request
from webbpulse.identity.scim.schema import USER_RESOURCE_TYPE

WORK = "alice@work.example"
HOME = "alice@home.example"


def user() -> dict[str, Any]:
    """A rendered user with a name, two emails and no enterprise extension.

    Returns:
        The resource.
    """
    return {
        "schemas": [USER_SCHEMA],
        "id": "user-1",
        "userName": "alice",
        "name": {"givenName": "Alice", "familyName": "Liddell"},
        "emails": [{"value": WORK, "type": "work", "primary": True}, {"value": HOME, "type": "home"}],
    }


def patch(resource: dict[str, Any], *operations: dict[str, Any]) -> dict[str, Any]:
    """Parse a `PatchOp` body of `operations` and apply it to a user.

    Args:
        resource: The user to patch.
        operations: The raw operations.

    Returns:
        The patched user.
    """
    return apply_patch(resource, parse_patch_request({"Operations": list(operations)}), USER_RESOURCE_TYPE)


@pytest.mark.parametrize(
    ("body", "scim_type", "detail"),
    [
        ("not an object", "invalidSyntax", "must be an object"),
        ({"Operations": ["not an object"]}, "invalidSyntax", "Each PATCH operation must be an object"),
        ({"Operations": [{"op": "replace", "path": 5, "value": "x"}]}, "invalidPath", "must be a string"),
    ],
)
def test_a_malformed_body_is_refused(body: object, scim_type: str, detail: str) -> None:
    """Each malformed body is a 400 naming what was wrong.

    Args:
        body: The malformed body.
        scim_type: The expected SCIM error type.
        detail: A fragment of the expected error detail.
    """
    with pytest.raises(ScimError) as caught:
        parse_patch_request(body)
    assert caught.value.scim_type == scim_type
    assert detail in caught.value.detail


class TestPathless:
    """Operations with no path, applied key by key."""

    def test_a_non_object_value_is_refused(self) -> None:
        """Without a path the value is the set of attributes to change, so it must be an object."""
        with pytest.raises(ScimError, match="needs an object value"):
            patch(user(), {"op": "replace", "value": "alice"})

    def test_extension_attributes_are_written_into_a_new_extension_object(self) -> None:
        """An extension keyed by its URN is merged attribute by attribute, creating it if absent."""
        patched = patch(
            user(),
            {
                "op": "add",
                "value": {
                    "schemas": [USER_SCHEMA, ENTERPRISE_USER_SCHEMA],
                    "nickName": "al",
                    ENTERPRISE_USER_SCHEMA: {"employeeNumber": "42"},
                },
            },
        )
        assert patched["nickName"] == "al"
        assert patched[ENTERPRISE_USER_SCHEMA] == {"employeeNumber": "42"}
        assert patched["schemas"] == [USER_SCHEMA]

    def test_unparseable_and_read_only_keys_are_skipped(self) -> None:
        """A path-less body is lenient: what it cannot write it leaves alone."""
        patched = patch(user(), {"op": "replace", "value": {"bad key!": "x", "groups": [], "title": "Queen"}})
        assert patched["title"] == "Queen"
        assert "bad key!" not in patched
        assert "groups" not in patched


class TestWholeExtension:
    """A path that names an extension URN and nothing more."""

    def test_replace_merges_its_attributes(self) -> None:
        """Each attribute of the value is written under the extension."""
        patched = patch(user(), {"op": "replace", "path": ENTERPRISE_USER_SCHEMA, "value": {"department": "R&D"}})
        assert patched[ENTERPRISE_USER_SCHEMA] == {"department": "R&D"}

    def test_a_non_object_value_is_refused(self) -> None:
        """An extension is an object, so a scalar cannot replace it."""
        with pytest.raises(ScimError, match="must be an object"):
            patch(user(), {"op": "replace", "path": ENTERPRISE_USER_SCHEMA, "value": "R&D"})

    def test_remove_drops_it(self) -> None:
        """Removing the URN removes the whole extension object."""
        resource = {**user(), ENTERPRISE_USER_SCHEMA: {"department": "R&D"}}
        assert ENTERPRISE_USER_SCHEMA not in patch(resource, {"op": "remove", "path": ENTERPRISE_USER_SCHEMA})


class TestRemove:
    """`remove` against sub-attributes, filters and value lists."""

    def test_a_sub_attribute_of_filtered_elements(self) -> None:
        """Only the matched elements lose the sub-attribute."""
        patched = patch(user(), {"op": "remove", "path": 'emails[type eq "work"].type'})
        assert patched["emails"] == [{"value": WORK, "primary": True}, {"value": HOME, "type": "home"}]

    def test_a_sub_attribute_of_a_complex_attribute(self) -> None:
        """The sub-attribute goes and its siblings stay."""
        assert patch(user(), {"op": "remove", "path": "name.givenName"})["name"] == {"familyName": "Liddell"}

    def test_listed_values_of_a_multi_valued_attribute(self) -> None:
        """A value list removes just those elements."""
        patched = patch(user(), {"op": "remove", "path": "emails", "value": [{"value": WORK}]})
        assert patched["emails"] == [{"value": HOME, "type": "home"}]

    @pytest.mark.parametrize(
        "path",
        [f"{ENTERPRISE_USER_SCHEMA}:department", "nickName", 'name[givenName eq "Alice"]'],
    )
    def test_a_missing_target_is_a_no_op(self, path: str) -> None:
        """Removing what is not there, or filtering what is not a list, changes nothing.

        Args:
            path: The path to remove.
        """
        assert patch(user(), {"op": "remove", "path": path}) == user()


class TestSet:
    """`add` and `replace` against sub-attributes and filtered elements."""

    def test_a_sub_attribute_of_every_element(self) -> None:
        """A sub-attribute path on a multi-valued attribute writes every element."""
        patched = patch(user(), {"op": "replace", "path": "emails.type", "value": "other"})
        assert [email["type"] for email in patched["emails"]] == ["other", "other"]

    @pytest.mark.parametrize("path", ["name.nonesuch", 'emails[type eq "work"].nonesuch'])
    def test_an_unknown_sub_attribute_is_a_no_op(self, path: str) -> None:
        """A sub-attribute the schema does not define is ignored.

        Args:
            path: The path to replace.
        """
        assert patch(user(), {"op": "replace", "path": path, "value": "x"}) == user()

    def test_a_filtered_element_merges_an_object(self) -> None:
        """Replacing a filtered element merges the value into it."""
        patched = patch(user(), {"op": "replace", "path": 'emails[type eq "work"]', "value": {"display": "Work"}})
        assert patched["emails"][0] == {"value": WORK, "type": "work", "primary": True, "display": "Work"}

    def test_a_filtered_element_refuses_a_scalar(self) -> None:
        """Elements are objects, so a scalar cannot be merged into one."""
        with pytest.raises(ScimError, match="elements must be objects"):
            patch(user(), {"op": "replace", "path": 'emails[type eq "work"]', "value": "x"})

    def test_an_unmatched_conjunction_of_equalities_seeds_an_element(self) -> None:
        """When no element matches an `eq`-only filter, one carrying those values is added."""
        patched = patch(
            user(),
            {"op": "add", "path": 'phoneNumbers[type eq "work" and primary eq true].value', "value": "+15550100"},
        )
        assert patched["phoneNumbers"] == [{"type": "work", "primary": True, "value": "+15550100"}]
