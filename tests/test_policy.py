"""Tests for the policy engine: parsing, matching, evaluation, fail-closed."""

from __future__ import annotations

import pytest

from toolwarden.policy import (
    Policy,
    PolicyAction,
    PolicyError,
    PolicyRule,
    load_policy,
)


def make_policy(**kwargs) -> Policy:
    return load_policy(kwargs)


class TestLoadPolicy:
    def test_minimal_policy_defaults_to_deny(self):
        policy = load_policy({"version": 1})
        assert policy.default_action == PolicyAction.DENY
        assert policy.rules == []

    def test_version_defaults_to_1_when_omitted(self):
        policy = load_policy({"rules": []})
        assert policy.default_action == PolicyAction.DENY

    def test_flag_default_is_permitted(self):
        policy = load_policy({"version": 1, "default": "flag"})
        assert policy.default_action == PolicyAction.FLAG

    def test_allow_default_is_rejected(self):
        with pytest.raises(PolicyError, match="default-deny"):
            load_policy({"version": 1, "default": "allow"})

    def test_unknown_default_rejected(self):
        with pytest.raises(PolicyError, match="'default'"):
            load_policy({"version": 1, "default": "maybe"})

    def test_unsupported_version_rejected(self):
        with pytest.raises(PolicyError, match="version"):
            load_policy({"version": 2})

    def test_rules_must_be_a_list(self):
        with pytest.raises(PolicyError, match="must be a list"):
            load_policy({"version": 1, "rules": "nope"})

    def test_non_mapping_top_level_rejected(self, tmp_path):
        path = tmp_path / "list.yaml"
        path.write_text("- action: allow\n", encoding="utf-8")
        with pytest.raises(PolicyError, match="mapping"):
            load_policy(path)

    def test_unknown_top_level_key_rejected(self):
        with pytest.raises(PolicyError, match="unknown top-level"):
            load_policy({"version": 1, "surprise": True})

    def test_rules_dict_rejected(self):
        with pytest.raises(PolicyError, match="must be a list"):
            load_policy({"version": 1, "rules": {"id": "x"}})

    def test_rule_action_must_be_known(self):
        with pytest.raises(PolicyError, match="action"):
            load_policy({"version": 1,
                         "rules": [{"action": "nuke"}]})

    def test_rule_unknown_key_rejected(self):
        with pytest.raises(PolicyError, match="unknown keys"):
            load_policy({"version": 1,
                         "rules": [{"action": "allow", "extra": 1}]})

    def test_duplicate_rule_ids_rejected(self):
        with pytest.raises(PolicyError, match="duplicate rule id"):
            load_policy({"version": 1, "rules": [
                {"id": "a", "action": "allow"},
                {"id": "a", "action": "deny"},
            ]})

    def test_match_must_be_mapping(self):
        with pytest.raises(PolicyError, match="match"):
            load_policy({"version": 1,
                         "rules": [{"action": "allow", "match": "fs"}]})

    def test_tags_must_be_list_of_strings(self):
        with pytest.raises(PolicyError, match="tags"):
            load_policy({"version": 1, "rules": [
                {"action": "allow", "match": {"tags": "fs"}}]})

    def test_load_from_file(self, tmp_path):
        path = tmp_path / "policy.yaml"
        path.write_text(
            "version: 1\n"
            "rules:\n"
            "  - id: allow-reads\n"
            "    match: {server: fs, tool: 'read_*'}\n"
            "    action: allow\n",
            encoding="utf-8")
        policy = load_policy(path)
        assert len(policy.rules) == 1
        assert policy.rules[0].id == "allow-reads"

    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(PolicyError, match="Cannot read"):
            load_policy(tmp_path / "nope.yaml")

    def test_invalid_yaml_raises(self, tmp_path):
        path = tmp_path / "bad.yaml"
        path.write_text("version: [unclosed", encoding="utf-8")
        with pytest.raises(PolicyError, match="YAML"):
            load_policy(path)


class TestMatching:
    def test_empty_match_matches_everything(self):
        rule = PolicyRule(action="allow")
        assert rule.matches("any", "thing")

    def test_server_glob(self):
        rule = PolicyRule(action="allow", server_glob="file*")
        assert rule.matches("filesystem", "read_file")
        assert not rule.matches("github", "read_file")

    def test_tool_glob(self):
        rule = PolicyRule(action="deny", tool_glob="delete_*")
        assert rule.matches("fs", "delete_everything")
        assert not rule.matches("fs", "read_file")

    def test_globs_are_case_sensitive(self):
        rule = PolicyRule(action="allow", tool_glob="Read_*")
        assert not rule.matches("fs", "read_file")

    def test_conditions_are_anded(self):
        rule = PolicyRule(action="allow", server_glob="fs",
                          tool_glob="read_*")
        assert rule.matches("fs", "read_file")
        assert not rule.matches("fs", "write_file")
        assert not rule.matches("github", "read_file")

    def test_tags_match_any(self):
        rule = PolicyRule(action="allow", tags=("fs", "read"))
        assert rule.matches("s", "t", frozenset({"fs"}))
        assert rule.matches("s", "t", frozenset({"read", "other"}))
        assert not rule.matches("s", "t", frozenset({"network"}))
        assert not rule.matches("s", "t", frozenset())


class TestEvaluate:
    def test_first_match_wins(self):
        policy = make_policy(version=1, rules=[
            {"id": "deny-delete", "match": {"tool": "delete_*"},
             "action": "deny"},
            {"id": "allow-all", "action": "allow"},
        ])
        decision = policy.evaluate("fs", "delete_everything")
        assert decision.action == PolicyAction.DENY
        assert decision.rule_id == "deny-delete"
        assert decision.matched is True
        assert not decision.allowed

        decision = policy.evaluate("fs", "read_file")
        assert decision.action == PolicyAction.ALLOW
        assert decision.rule_id == "allow-all"
        assert decision.allowed

    def test_no_match_falls_back_to_default_deny(self):
        policy = make_policy(version=1, rules=[
            {"match": {"server": "fs"}, "action": "allow"},
        ])
        decision = policy.evaluate("github", "anything")
        assert decision.action == PolicyAction.DENY
        assert decision.matched is False
        assert not decision.allowed
        assert "default" in decision.reason

    def test_flag_is_allowed_but_flagged(self):
        policy = make_policy(version=1, rules=[
            {"action": "flag", "reason": "watch this"}])
        decision = policy.evaluate("s", "t")
        assert decision.allowed
        assert decision.action == PolicyAction.FLAG

    def test_require_approval_is_not_allowed_by_policy_alone(self):
        policy = make_policy(version=1, rules=[
            {"action": "require_approval"}])
        decision = policy.evaluate("s", "t")
        assert decision.action == PolicyAction.REQUIRE_APPROVAL
        assert not decision.allowed

    def test_empty_policy_denies_everything(self):
        policy = make_policy(version=1)
        assert not policy.evaluate("s", "t").allowed

