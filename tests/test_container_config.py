"""Tests for NFR-03: Multi-arch Dockerfile, Docker Hub compose, local-build override, and manage.sh."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_dockerfile_meets_pi_and_security_requirements() -> None:
    content = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.12-slim" in content
    assert "apt-get install" in content and "adb" in content
    assert "COPY pyproject.toml README.md LICENSE ./" in content
    assert "USER hisense" in content
    assert "ADB_KEYS_DIR=/data" in content
    assert "ANDROID_USER_HOME=/data" in content
    assert "HEALTHCHECK" in content
    assert 'CMD ["run"]' in content


def test_compose_validates_dockerhub_local_build_and_grafana_profiles() -> None:
    compose_text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "vinaybalamuru/hisense-spy" in compose_text
    assert "pull_policy: always" in compose_text
    assert 'user: "${DOCKER_USER:-1000:1000}"' in compose_text
    assert "./data:/data" in compose_text
    assert 'profiles: ["grafana"]' in compose_text

    local_override = (ROOT / "docker-compose.local-build.yml").read_text(encoding="utf-8")
    assert "pull_policy: build" in local_override
    assert "vinaybalamuru/hisense-spy:local-dev" in local_override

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

        res_local = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                "docker-compose.yml",
                "-f",
                "docker-compose.local-build.yml",
                "config",
                "--services",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res_local.returncode == 0, res_local.stderr
        assert res_local.stdout.strip().splitlines() == ["hisense-spy"]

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


def test_manage_and_publish_scripts_syntax_and_dry_run() -> None:
    for script in ("manage.sh", "scripts/publish-image.sh"):
        path = ROOT / script
        assert path.is_file()
        res = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True, check=False)
        assert res.returncode == 0, f"Syntax error in {script}: {res.stderr}"

    dry = subprocess.run(
        ["bash", str(ROOT / "scripts/publish-image.sh"), "--dry-run", "--tag", "v0.1.0"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry.returncode == 0, dry.stderr
    assert "vinaybalamuru/hisense-spy:latest" in dry.stdout
    assert "vinaybalamuru/hisense-spy:0.1.0" in dry.stdout
    assert "vinaybalamuru/hisense-spy:v0.1.0" in dry.stdout
    assert "linux/amd64,linux/arm64" in dry.stdout


def test_github_actions_docker_workflow_valid() -> None:
    wf_path = ROOT / ".github" / "workflows" / "docker-build-push.yml"
    assert wf_path.is_file()
    text = wf_path.read_text(encoding="utf-8")
    assert "branches:" in text and "- main" in text
    assert "uv run pytest -v" in text
    assert "docker/setup-qemu-action@v3" in text
    assert "docker/setup-buildx-action@v3" in text
    assert "docker/login-action@v3" in text
    assert "DOCKER_HUB_USERNAME" in text
    assert "DOCKER_HUB_TOKEN" in text
    assert "linux/amd64,linux/arm64" in text
    assert "hisense-spy" in text
