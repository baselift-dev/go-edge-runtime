#!/usr/bin/env python3
"""Deterministic terminal evidence for timing-dependent comparison probes."""

import time


def wait_for_terminal_observation(
    probe,
    is_terminal,
    record,
    *,
    deadline,
    timeout_message,
    now=time.time,
    sleep=time.sleep,
    interval=0.05,
):
    """Poll without recording, then retain exactly the response that proved terminal state."""
    while now() < deadline:
        value, evidence = probe()
        if is_terminal(value):
            record(evidence)
            return value
        sleep(interval)
    raise AssertionError(timeout_message)


def _aborted_upload_terminal(before, current, replay):
    return (
        current["failed"] >= before["failed"] + 1
        and replay["reservedBytes"] == 0
        and replay["activeReplayBodies"] == 0
    )


def wait_for_aborted_upload_terminal(
    before,
    retry_probe,
    replay_probe,
    *,
    deadline,
    now=time.time,
    sleep=time.sleep,
):
    """Wait with unrecorded polls, then record exactly one terminal proof pair."""
    terminal = False
    while now() < deadline:
        current = retry_probe(False)
        replay = replay_probe(False)
        if _aborted_upload_terminal(before, current, replay):
            terminal = True
            break
        sleep(0.05)
    if not terminal:
        raise AssertionError("aborted upload replay state did not reach terminal cleanup")

    current = retry_probe(True)
    replay = replay_probe(True)
    if not _aborted_upload_terminal(before, current, replay):
        raise AssertionError("aborted upload terminal cleanup evidence regressed")
    return current, replay
