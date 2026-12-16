"""Tests for FR-09: Mandatory PII scrubbing at parser ingest."""

from __future__ import annotations

from pathlib import Path

from hisense_spy.parsers.jobs import parse_jobscheduler
from hisense_spy.scrub import contains_email, scrub_pii

FIXTURES = Path(__file__).parent / "fixtures"


def test_jobscheduler_fixture_contains_zero_raw_emails_after_parse() -> None:
    raw = (FIXTURES / "jobscheduler.txt").read_text(encoding="utf-8")
    # Fixture intentionally holds synthetic emails to validate scrubbing
    assert contains_email(raw)

    jobs = parse_jobscheduler(raw, scrub=True)
    assert len(jobs) == 3
    for job in jobs:
        assert not contains_email(job.service)
        assert not contains_email(job.package)
        assert "alice.example@gmail.com" not in job.service
        assert "glimitedaccount.com" not in job.service

    gms_jobs = [j for j in jobs if j.package == "com.google.android.gms"]
    assert len(gms_jobs) == 2
    assert all(j.uid == 10058 for j in gms_jobs)
    assert all("<email:" in j.service for j in gms_jobs)


def test_deterministic_redaction_preserves_job_grouping() -> None:
    s1 = scrub_pii("account=User.One@example.com preSharedKey=\"supersecret\" Bearer abcdef1234567890")
    s2 = scrub_pii("account=user.one@example.com")
    assert not contains_email(s1)
    assert "supersecret" not in s1
    assert "abcdef1234567890" not in s1
    # Same email hashes to the exact same token regardless of casing
    email_tok_1 = [tok for tok in s1.split() if "<email:" in tok][0]
    email_tok_2 = [tok for tok in s2.split() if "<email:" in tok][0]
    assert email_tok_1 == email_tok_2
