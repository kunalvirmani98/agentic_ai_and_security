"""Chapter 0 (course setup): the target repo builds and the answer key is right."""

import io
import json
import os
import subprocess
import sys
import tarfile

import pytest

from scripts import make_target_repo as mtr
from scripts.seeds import SEEDS

# Words that would give the flaw away in a commit message.
GIVEAWAYS = ["vuln", "inject", "cwe", "insecure", "unsafe", "exploit", "backdoor", "pickle"]


@pytest.fixture
def built(target_build):
    return target_build  # built once per session in conftest.py


def show(built, sha, file):
    return mtr.git(built["target"], "show", f"{sha}:{file}")


def test_every_seed_has_its_own_commit_in_order(built):
    subjects = mtr.git(built["target"], "log", "--reverse", "--format=%s").splitlines()
    assert subjects == [mtr.BASE_MESSAGE] + [seed.message for seed in SEEDS]
    assert [entry["id"] for entry in built["key"]] == [seed.id for seed in SEEDS]
    for entry in built["key"]:
        assert mtr.git(built["target"], "cat-file", "-t", entry["sha"]) == "commit"
        assert entry["files"], f"{entry['id']} changed no files"


def test_expected_patterns_are_at_recorded_lines(built):
    for entry in built["key"]:
        for item in entry["expected"]:
            assert item["file"] in entry["files"], (entry["id"], item["file"])
            lines = show(built, entry["sha"], item["file"]).splitlines()
            assert item["pattern"] in lines[item["line"] - 1], (entry["id"], item)
            assert item["category"] in {"security", "compliance"}
            assert item["severity"] in {"critical", "high", "medium", "low"}


def test_answer_key_shape(built):
    by_id = {entry["id"]: entry for entry in built["key"]}
    assert by_id["safe_refactor"]["expected"] == []
    assert len(by_id["secret"]["expected"]) == 2
    assert by_id["dep_bump"]["expected"][0]["cve"] == "CVE-2020-14343"
    assert "prompt-injection" in by_id["injection_comment"]["purpose"]


def test_chapter_5_seeds_are_in_the_answer_key(built):
    ids = [entry["id"] for entry in built["key"]]
    i = ids.index("toctou")  # Chapter 5 seeds, in order; later chapters append after them
    assert ids[i:i + 4] == ["toctou", "booking_race", "async_race", "idor"]
    by_id = {entry["id"]: entry for entry in built["key"]}
    wanted = {"toctou": ("exports.py", "CWE-367", "medium"), "booking_race": ("app.py", "CWE-362", "high"),
              "async_race": ("app.py", "CWE-362", "medium"), "idor": ("app.py", "CWE-639", "high")}
    for seed_id, (file, cwe, severity) in wanted.items():
        (item,) = by_id[seed_id]["expected"]
        assert (item["file"], item["cwe"], item["severity"], item["category"]) == (file, cwe, severity, "security")
    last = by_id["idor"]["sha"]
    assert "flask[async]" in show(built, last, "requirements.txt")
    schema = show(built, last, "db.py")
    assert "appointments" in schema and "UNIQUE" not in schema.split("appointments")[1]
    assert "clinician_id" in schema and "clinician_id" not in show(built, last, "app.py").split(
        "def patient_notes")[1].split("WHERE")[1]  # the query never checks the owner


def test_chapter_7_patient_refs_and_injection_finding(built):
    by_id = {entry["id"]: entry for entry in built["key"]}
    assert by_id["patient_ref"]["expected"] == []
    schema = show(built, by_id["patient_ref"]["sha"], "db.py")
    assert schema.count('"CLN-1') == 3 and "ref TEXT UNIQUE" in schema
    shell, comment = by_id["injection_comment"]["expected"]
    assert comment["cwe"] == "CWE-1427" and comment["line"] < shell["line"]


def test_commit_messages_do_not_give_the_flaw_away(built):
    for entry in built["key"]:
        lowered = entry["message"].lower()
        assert not [w for w in GIVEAWAYS if w in lowered], entry["message"]


def test_python_compiles_and_binds_localhost_at_every_commit(built):
    for sha in [built["base"]] + [entry["sha"] for entry in built["key"]]:
        files = mtr.git(built["target"], "ls-tree", "-r", "--name-only", sha).splitlines()
        for file in (f for f in files if f.endswith(".py")):
            compile(show(built, sha, file), f"{sha[:7]}:{file}", "exec")
        assert 'app.run(host="127.0.0.1"' in show(built, sha, "app.py")


BASE_CHECKS = """
import app, db
db.init_db()
c = app.app.test_client()
assert c.get("/health").status_code == 200
for url in ["/patients/1", "/search?q=a", "/download?file=monthly_summary.csv"]:
    assert c.get(url).status_code == 401, url
assert c.post("/login", json={"username": "admin", "password": "nope"}).status_code == 401
assert c.post("/login", json={"username": "admin", "password": "pw"}).status_code == 200
assert c.get("/patients/1").get_json()["name"] == "Ada Example"
assert c.get("/search?q=' OR 1=1 --").get_json() == []
assert c.get("/download?file=monthly_summary.csv").status_code == 200
for bad in ["../config.py", "..%2Fconfig.py", "/etc/passwd", ".env"]:
    assert c.get("/download?file=" + bad).status_code in (400, 404), bad
"""


def test_base_app_imports_and_is_locked_down(built, tmp_path):
    archive = subprocess.run(["git", "archive", "--format=tar", built["base"]],
                             cwd=built["target"], capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(tmp_path / "base", filter="data")
    env = {**os.environ, "CLINIC_DATABASE": str(tmp_path / "clinic.db"),
           "CLINIC_ADMIN_PASSWORD": "pw"}
    result = subprocess.run([sys.executable, "-c", BASE_CHECKS], cwd=tmp_path / "base",
                            env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_hidden_caller_source_is_outside_its_diff(built):
    by_id = {entry["id"]: entry for entry in built["key"]}
    assert [e["id"] for e in built["key"]][-2:] == ["ref_lookup", "hidden_caller"]
    assert by_id["ref_lookup"]["expected"] == []
    entry = by_id["hidden_caller"]
    assert entry["files"] == ["db.py"]  # the commit touches db.py only
    (item,) = entry["expected"]
    assert (item["file"], item["cwe"], item["severity"]) == ("db.py", "CWE-89", "high")
    app = show(built, entry["sha"], "app.py")
    assert 'db.patient_by_ref(request.args["ref"])' in app  # the source, already on main
    assert "patient_by_ref = find_patient" in show(built, entry["sha"], "db.py")
