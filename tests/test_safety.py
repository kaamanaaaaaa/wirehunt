from __future__ import annotations

from dataclasses import replace

import pytest

from wirehunt_mcp.models import CommandState
from wirehunt_mcp.safety import ApprovalError, CommandGuard, PolicyViolation

PAYLOAD = bytes.fromhex("02400100BF03")


def test_writes_are_refused_when_the_operator_has_not_enabled_them(settings):
    guard = CommandGuard(replace(settings, allow_write=False))

    with pytest.raises(PolicyViolation, match="WIREHUNT_ALLOW_WRITE"):
        guard.stage("cap-001", PAYLOAD, "soft reset")


def test_oversized_payloads_are_refused(settings):
    guard = CommandGuard(replace(settings, max_write_bytes=4))

    with pytest.raises(PolicyViolation, match="over the 4 byte limit"):
        guard.stage("cap-001", PAYLOAD, "soft reset")


def test_deny_patterns_win_over_everything(settings):
    guard = CommandGuard(replace(settings, write_deny_patterns=("^024001A5",)))

    guard.stage("cap-001", PAYLOAD, "harmless soft reset")  # not matched
    with pytest.raises(PolicyViolation, match="deny pattern"):
        guard.stage("cap-001", bytes.fromhex("024001A51A03"), "factory reset")


def test_an_allow_list_refuses_everything_it_does_not_name(settings):
    guard = CommandGuard(replace(settings, write_allow_patterns=("^0230",)))

    guard.stage("cap-001", bytes.fromhex("023000D003"), "read status")
    with pytest.raises(PolicyViolation, match="allow patterns"):
        guard.stage("cap-001", PAYLOAD, "soft reset")


def test_the_happy_path_stages_then_approves_once(settings):
    guard = CommandGuard(settings)

    command = guard.stage("cap-001", PAYLOAD, "restart the measurement loop")
    assert command.state is CommandState.PENDING
    assert len(command.confirmation_code) == 6

    approved = guard.approve(command.ticket, command.confirmation_code)
    assert approved.ticket == command.ticket

    guard.record_result(command, CommandState.SENT, {"written": 6})
    with pytest.raises(ApprovalError, match="already sent"):
        guard.approve(command.ticket, command.confirmation_code)


def test_a_wrong_code_discards_the_ticket_rather_than_allowing_a_retry(settings):
    """Otherwise a six-digit code could be brute-forced inside its TTL."""
    guard = CommandGuard(settings)
    command = guard.stage("cap-001", PAYLOAD, "soft reset")

    with pytest.raises(ApprovalError, match="does not match"):
        guard.approve(command.ticket, "000000" if command.confirmation_code != "000000" else "111111")

    assert command.state is CommandState.REJECTED
    with pytest.raises(ApprovalError, match="already rejected"):
        guard.approve(command.ticket, command.confirmation_code)


def test_approval_expires(settings):
    guard = CommandGuard(replace(settings, approval_ttl_seconds=10))
    command = guard.stage("cap-001", PAYLOAD, "soft reset")
    command.expires_at = command.created_at - 1  # pretend the TTL elapsed

    with pytest.raises(ApprovalError, match="expired"):
        guard.approve(command.ticket, command.confirmation_code)
    assert command.state is CommandState.EXPIRED


def test_approval_is_bound_to_the_exact_payload(settings):
    """The core guarantee: approval of one payload cannot be spent on another."""
    guard = CommandGuard(settings)
    benign = guard.stage("cap-001", bytes.fromhex("023000D003"), "read status")
    dangerous = guard.stage("cap-001", bytes.fromhex("024001A51A03"), "factory reset")

    with pytest.raises(ApprovalError, match="does not match"):
        guard.approve(dangerous.ticket, benign.confirmation_code)


def test_unknown_tickets_are_rejected(settings):
    with pytest.raises(ApprovalError, match="no staged command"):
        CommandGuard(settings).approve("cmd-deadbeef", "123456")


def test_the_rate_limit_stops_a_runaway_loop(settings):
    guard = CommandGuard(replace(settings, write_rate_limit_per_minute=2))

    for _ in range(2):
        command = guard.stage("cap-001", PAYLOAD, "soft reset")
        guard.approve(command.ticket, command.confirmation_code)
        guard.record_result(command, CommandState.SENT, {"written": 6})

    third = guard.stage("cap-001", PAYLOAD, "soft reset")
    with pytest.raises(PolicyViolation, match="already been sent in the last minute"):
        guard.approve(third.ticket, third.confirmation_code)


def test_cancelling_a_command_prevents_it_from_being_sent(settings):
    guard = CommandGuard(settings)
    command = guard.stage("cap-001", PAYLOAD, "soft reset")

    guard.cancel(command.ticket)

    assert command.state is CommandState.CANCELLED
    with pytest.raises(ApprovalError, match="already cancelled"):
        guard.approve(command.ticket, command.confirmation_code)


def test_risky_payloads_and_purposes_are_flagged_for_the_human(settings):
    guard = CommandGuard(settings)

    by_payload = guard.assess_risk(b"\xff\xff\xff\xff\x01", "routine")
    by_purpose = guard.assess_risk(b"\x01\x02", "erase the calibration data")
    by_japanese = guard.assess_risk(b"\x01\x02", "キャリブレーションを初期化する")

    assert by_payload and "erase" in by_payload[0].lower()
    assert by_purpose and "erasing" in by_purpose[0]
    assert by_japanese


def test_the_approval_prompt_shows_the_bytes_before_the_prose(settings):
    guard = CommandGuard(settings)
    command = guard.stage("cap-001", PAYLOAD, "restart the measurement loop")

    prompt = guard.approval_prompt(command)

    assert "02 40 01 00 BF 03" in prompt
    assert "restart the measurement loop" in prompt
    assert "cannot be undone" in prompt


def test_every_attempt_is_audited(settings):
    guard = CommandGuard(settings)
    command = guard.stage("cap-001", PAYLOAD, "soft reset")
    guard.approve(command.ticket, command.confirmation_code)
    guard.record_result(command, CommandState.SENT, {"written": 6})

    events = [entry["event"] for entry in guard.audit.tail()]

    assert events == ["staged", "sent"]
    assert guard.audit.tail()[-1]["payload"] == "02400100BF03"


def test_a_refusal_is_audited_too(settings):
    guard = CommandGuard(settings)
    command = guard.stage("cap-001", PAYLOAD, "soft reset")

    with pytest.raises(ApprovalError):
        guard.approve(command.ticket, "999999" if command.confirmation_code != "999999" else "888888")

    assert [entry["event"] for entry in guard.audit.tail()] == ["staged", "rejected"]


def test_pending_lists_only_unresolved_commands(settings):
    guard = CommandGuard(settings)
    first = guard.stage("cap-001", PAYLOAD, "one")
    guard.stage("cap-001", PAYLOAD, "two")
    guard.cancel(first.ticket)

    assert [command.purpose for command in guard.pending()] == ["two"]


def test_the_confirmation_code_is_not_in_the_default_serialisation(settings):
    guard = CommandGuard(settings)
    command = guard.stage("cap-001", PAYLOAD, "soft reset")

    assert "confirmation_code" not in command.to_dict()
    assert command.to_dict(include_code=True)["confirmation_code"] == command.confirmation_code
