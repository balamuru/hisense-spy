"""Tests for NFR-03: Multi-arch Dockerfile, persistent ADB keys, and Docker Compose profiles."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_dockerfile_meets_pi_and_security_requirements() -> None:
    content = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.12-slim" in content
    assert "apt-get install" in content and "adb" in content
    assert "USER hisense" in content
    assert "ADB_KEYS_DIR=/data/adb-keys" in content
    assert "ANDROID_USER_HOME=/data/adb-keys" in content
    assert "HEALTHCHECK" in content
    assert 'CMD ["run"]' in content


def test_compose_validates_default_and_grafana_profiles() -> None:
    compose_text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "./data:/data" in compose_text
    assert 'profiles: ["grafana"]' in compose_text
    assert "hisense-spy:9108" in (ROOT / "deploy" / "grafana" / "prometheus.yml").read_text(
        encoding="utf-8"
    )

    if shutil.which("docker"):
        res_default = subprocess.run(
            ["docker", "compose", "config", "--services"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_default.returncode == 0, res_default.stderr
        assert res_default.stdout.strip().splitlines() == ["hisense-spy"]

        res_graf = subprocess.run(
            ["docker", "compose", "--profile", "grafana", "config", "--services"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_graf.returncode == 0, res_graf.stderr
        assert set(res_graf.stdout.strip().splitlines()) == {
            "hisense-spy",
            "prometheus",
            "grafana",
        }
