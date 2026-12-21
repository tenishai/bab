import shutil
import subprocess
from pathlib import Path

import pytest

from bab import catalogue, model


def test_committed_model_is_generated_from_catalogue():
    """model/example.fga is an artifact of catalogues/example.yaml — never hand-edited."""
    assert Path("model/example.fga").read_text() == model.generate(catalogue.load("catalogues/example.yaml"))


def test_every_action_gets_the_five_relations_at_every_level(cat):
    text = model.generate(cat)
    for level in cat.resources:
        block = text.split(f"type {level}\n", 1)[1].split("\ntype ", 1)[0]
        for rel in ("pod_delete", "pod_delete_gated", "can_pod_delete", "ceiling_pod_delete", "ceiling_pod_delete_gated"):
            assert f"define {rel}:" in block, (level, rel)
    assert "define log_read: [agent, agent:*, agent with grant_window]" in text   # global
    assert "define pod_delete: [agent, agent with grant_window]\n" in text        # not global
    assert "define ceiling_pod_delete: [team]" in text          # ceilings never expire
    assert text.rstrip().endswith("condition grant_window(current_time: timestamp, expires_at: timestamp) {\n  current_time < expires_at\n}")
    assert "define approver: member from owner" in text        # root
    assert "define approver: approver from cluster" in text    # inherited


@pytest.mark.skipif(shutil.which("fga") is None and not Path("./fga").exists(), reason="fga CLI not present")
def test_suite_passes_under_fga_cli():
    fga = shutil.which("fga") or "./fga"
    out = subprocess.run([fga, "model", "test", "--tests", "model/example.fga.yaml"], capture_output=True, text=True, check=False)
    assert out.returncode == 0, out.stdout + out.stderr
    assert "FAILING" not in out.stdout


def test_a_level_is_an_action_like_any_other_in_the_model():
    """The model keeps a level's own name: it gets the five relations every action gets,
    and nothing in the model says what it covers. That is the catalogue's to say."""
    room = catalogue.load("catalogues/room.yaml")
    text = model.generate(room)
    block = text.split("type integration\n", 1)[1]
    for level in (a.name for a in room.actions if a.level):
        assert f"    define {level}: [agent, agent with grant_window] or {level} from room\n" in block, level
        assert f"    define ceiling_{level}: [team] or ceiling_{level} from room\n" in block, level
    assert "    define aws_ec2_read: [agent, agent with grant_window] or aws_ec2_read from room\n" in block
    assert "covers" not in text and "hidden" not in text
