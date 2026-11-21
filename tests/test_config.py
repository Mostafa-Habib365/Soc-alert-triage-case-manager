"""Tests for configuration loading (Farah, Phase 1)."""

import copy
from pathlib import Path

import pytest
import yaml

from soc_triage.config import ConfigError, config_sha256, load_config, validate_config

REPO_CONFIG = Path(__file__).resolve().parents[1] / "config" / "config.yaml"


@pytest.fixture
def cfg():
    return yaml.safe_load(REPO_CONFIG.read_text(encoding="utf-8"))


def write(tmp_path, data):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


# normal
def test_repo_config_is_valid():
    cfg = load_config(REPO_CONFIG)
    assert cfg["project"]["seed"] == 42
    assert cfg["safety"]["network_access"] is False


def test_config_hash_is_stable():
    assert config_sha256(REPO_CONFIG) == config_sha256(REPO_CONFIG)
    assert len(config_sha256(REPO_CONFIG)) == 64


# malformed
def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.yaml")


def test_invalid_yaml(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("project: [unclosed", encoding="utf-8")
    with pytest.raises(ConfigError, match="not valid YAML"):
        load_config(path)


def test_missing_section(cfg, tmp_path):
    del cfg["detection"]
    with pytest.raises(ConfigError, match="detection"):
        load_config(write(tmp_path, cfg))


def test_missing_nested_key(cfg, tmp_path):
    del cfg["detection"]["brute_force"]["failed_logins"]
    with pytest.raises(ConfigError):
        load_config(write(tmp_path, cfg))


# suspicious / unsafe
def test_network_access_must_be_false(cfg):
    bad = copy.deepcopy(cfg)
    bad["safety"]["network_access"] = True
    with pytest.raises(ConfigError, match="network_access"):
        validate_config(bad)


# edge cases
@pytest.mark.parametrize("value", [0, -5, "5", True, None])
def test_threshold_must_be_positive_number(cfg, value):
    cfg["detection"]["brute_force"]["failed_logins"] = value
    with pytest.raises(ConfigError, match="failed_logins"):
        validate_config(cfg)


@pytest.mark.parametrize("value", ["24:00", "8:00", "noon"])
def test_off_hours_must_be_hhmm(cfg, value):
    cfg["detection"]["off_hours_admin"]["start"] = value
    with pytest.raises(ConfigError, match="HH:MM"):
        validate_config(cfg)


def test_seed_must_be_integer(cfg):
    cfg["project"]["seed"] = 4.2
    with pytest.raises(ConfigError, match="seed"):
        validate_config(cfg)
