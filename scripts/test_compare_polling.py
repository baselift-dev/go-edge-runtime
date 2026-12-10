#!/usr/bin/env python3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compare_polling import wait_for_aborted_upload_terminal, wait_for_terminal_observation


class DeterministicPollingTests(unittest.TestCase):
    def test_generic_poll_count_records_exactly_one_terminal_response(self):
        def run(intermediate_count):
            state={"poll":0};recorded=[]
            def probe():
                value=0 if state["poll"]<intermediate_count else 1
                state["poll"]+=1
                return value,{"value":value}
            result=wait_for_terminal_observation(
                probe,
                lambda value:value==1,
                recorded.append,
                deadline=1,
                timeout_message="timeout",
                now=lambda:0,
                sleep=lambda _:None,
            )
            return result,recorded
        self.assertEqual(run(1),(1,[{"value":1}]))
        self.assertEqual(run(4),(1,[{"value":1}]))

    def test_generic_timeout_records_nothing(self):
        ticks=iter((0,1,2));recorded=[]
        with self.assertRaisesRegex(AssertionError,"terminal missing"):
            wait_for_terminal_observation(
                lambda:(0,{"value":0}),
                lambda value:value==1,
                recorded.append,
                deadline=2,
                timeout_message="terminal missing",
                now=lambda:next(ticks),
                sleep=lambda _:None,
            )
        self.assertEqual(recorded,[])

    def run_transition(self, intermediate_count):
        before = {"attempted": 5, "recovered": 4, "failed": 1}
        intermediate_retry = {"attempted": 6, "recovered": 4, "failed": 1}
        terminal_retry = {"attempted": 6, "recovered": 4, "failed": 2}
        busy_replay = {"reservedBytes": 262144, "activeReplayBodies": 1}
        terminal_replay = {"reservedBytes": 0, "activeReplayBodies": 0}
        retry_flags = []
        replay_flags = []
        state = {"poll": 0}

        def retry(record):
            retry_flags.append(record)
            return intermediate_retry if state["poll"] < intermediate_count else terminal_retry

        def replay(record):
            replay_flags.append(record)
            value = busy_replay if state["poll"] < intermediate_count else terminal_replay
            state["poll"] += 1
            return value

        result = wait_for_aborted_upload_terminal(
            before,
            retry,
            replay,
            deadline=1,
            now=lambda: 0,
            sleep=lambda _: None,
        )
        return result, retry_flags, replay_flags

    def test_poll_count_does_not_change_recorded_terminal_evidence(self):
        fast = self.run_transition(1)
        slow = self.run_transition(3)
        self.assertEqual(fast[0], slow[0])
        self.assertEqual([flag for flag in fast[1] if flag], [True])
        self.assertEqual([flag for flag in fast[2] if flag], [True])
        self.assertEqual([flag for flag in slow[1] if flag], [True])
        self.assertEqual([flag for flag in slow[2] if flag], [True])

    def test_timeout_does_not_emit_terminal_evidence(self):
        calls = {"now": 0, "recorded": []}

        def now():
            calls["now"] += 1
            return calls["now"]

        def retry(record):
            calls["recorded"].append(record)
            return {"attempted": 6, "recovered": 4, "failed": 1}

        def replay(record):
            calls["recorded"].append(record)
            return {"reservedBytes": 1, "activeReplayBodies": 1}

        with self.assertRaisesRegex(AssertionError, "did not reach terminal"):
            wait_for_aborted_upload_terminal(
                {"attempted": 5, "recovered": 4, "failed": 1},
                retry,
                replay,
                deadline=3,
                now=now,
                sleep=lambda _: None,
            )
        self.assertNotIn(True, calls["recorded"])


if __name__ == "__main__":
    unittest.main()
