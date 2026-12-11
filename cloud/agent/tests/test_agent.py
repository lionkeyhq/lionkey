import io
import json
import threading
import time
from pathlib import Path
from urllib.error import HTTPError, URLError

import pytest

from cloud.agent import lionkey_agent as agent


class Result:
    def __init__(self, returncode=0, stdout=b"", stderr=b""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class Response:
    def __init__(self, status=200, body=b"{}"):
        self.status = status
        self.body = body

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class Opener:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def open(self, request, timeout):
        self.calls.append((request, timeout))
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response


class FakeCreds:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def __call__(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs.get("input")))
        if self.fail:
            return Result(returncode=1, stderr=b"failure")
        output = Path(argv[-1])
        output.write_bytes(b"encrypted:" + kwargs["input"])
        return Result()


class FakeAlerts:
    def __init__(self, fail=False):
        self.messages = []
        self.fail = fail

    def __call__(self, argv, **kwargs):
        self.messages.append(kwargs.get("input", b"").decode("utf-8"))
        return Result(returncode=1 if self.fail else 0)


class FakeSystemctl:
    def __init__(self, unit_text="", fail_restart=False):
        self.unit_text = unit_text
        self.fail_restart = fail_restart
        self.calls = []
        self.restart_count = 0

    def __call__(self, argv, **_kwargs):
        self.calls.append(list(argv))
        operation = argv[0]
        unit = argv[-1]
        if operation == "cat":
            return Result(stdout=self.unit_text.encode())
        if operation == "is-active":
            return Result(stdout=b"active")
        if operation == "try-restart":
            self.restart_count += 1
            if self.fail_restart and self.restart_count == 1:
                return Result(returncode=1, stderr=b"failed")
            return Result()
        raise AssertionError(argv)


def pull_body(*items):
    return json.dumps(
        {
            "secrets": [
                {"label": label, "fingerprint": "server-fingerprint", "value": value}
                for label, value in items
            ]
        }
    ).encode()


def make_config(tmp_path, *, warn=(24, 72), max_days=7):
    return agent.AgentConfig(
        url="https://api.example",
        card_credential="card",
        credstore_dir=tmp_path / "credstore",
        state_dir=tmp_path / "state",
        max_offline_days=max_days,
        warn_offline_hours=tuple(warn),
        alert_command=("fake-alert",),
    )


def make_card(tmp_path):
    credentials = tmp_path / "credentials"
    credentials.mkdir(exist_ok=True)
    card = credentials / "card"
    card.write_text("test-card")
    card.chmod(0o600)
    return credentials


def run_sync(config, tmp_path, responses, *, now=1000, creds=None, alerts=None, systemctl=None, roots=(), sleep=None, monotonic=None):
    creds = creds or FakeCreds()
    alerts = alerts or FakeAlerts()
    opener = Opener(responses)
    credentials = make_card(tmp_path)
    kwargs = {
        "config": config,
        "opener": opener,
        "creds_runner": creds,
        "alert_runner": alerts,
        "credentials_directory": credentials,
        "systemd_roots": roots,
        "now": lambda: now,
    }
    if systemctl is not None:
        kwargs["systemctl_runner"] = systemctl
    if sleep is not None:
        kwargs["sleep"] = sleep
    if monotonic is not None:
        kwargs["monotonic"] = monotonic
    result = agent.sync(**kwargs)
    return result, opener, creds, alerts


def test_naming_map_replaces_colon_and_unsafe_characters_and_rejects_long_names():
    assert agent.label_to_credential_name("secret:opencode-web-server-password") == "lk.secret.opencode-web-server-password"
    assert agent.label_to_credential_name("a/b?c") == "lk.a_b_c"
    assert agent.label_to_credential_name("a:b") == agent.label_to_credential_name("a.b")
    with pytest.raises(agent.CredentialNameError):
        agent.label_to_credential_name("x" * 199)


def test_200_encrypts_from_stdin_and_never_puts_value_in_argv(tmp_path):
    config = make_config(tmp_path)
    value = "value-must-stay-private"
    result, _opener, creds, _alerts = run_sync(config, tmp_path, [Response(body=pull_body(("service:key", value)))])
    assert result == 0
    name = "lk.service.key"
    assert (config.credstore_dir / name).read_bytes() == b"encrypted:" + value.encode()
    assert creds.calls[0][1] == value.encode()
    assert value not in " ".join(creds.calls[0][0])
    assert (config.credstore_dir / name).stat().st_mode & 0o777 == 0o600
    assert config.credstore_dir.stat().st_mode & 0o777 == 0o700
    state = json.loads((config.state_dir / "state.json").read_text())
    assert state["created"][name]["fingerprint"] == agent._fingerprint(value)


def test_unchanged_fingerprint_does_not_encrypt_or_restart(tmp_path):
    config = make_config(tmp_path)
    first = run_sync(config, tmp_path, [Response(body=pull_body(("service:key", "first")))])
    creds = first[2]
    systemctl = FakeSystemctl("[Service]\nLoadCredentialEncrypted=lk.service.key\n")
    result, _opener, _creds, _alerts = run_sync(
        config,
        tmp_path,
        [Response(body=pull_body(("service:key", "first")))],
        creds=creds,
        systemctl=systemctl,
        roots=(tmp_path / "units",),
    )
    assert result == 0
    assert len(creds.calls) == 1
    assert not any(call[0] == "try-restart" for call in systemctl.calls)


def test_changed_value_keeps_previous_and_restarts_only_referencing_active_unit(tmp_path):
    config = make_config(tmp_path)
    run_sync(config, tmp_path, [Response(body=pull_body(("service:key", "first")))])
    root = tmp_path / "units"
    root.mkdir()
    (root / "api.service").write_text("[Service]\nLoadCredentialEncrypted=lk.service.key\n")
    (root / "other.service").write_text("[Service]\nLoadCredentialEncrypted=lk.other\n")
    systemctl = FakeSystemctl("[Service]\nLoadCredentialEncrypted=lk.service.key\n")
    result, _opener, _creds, _alerts = run_sync(
        config,
        tmp_path,
        [Response(body=pull_body(("service:key", "second")))],
        systemctl=systemctl,
        roots=(root,),
    )
    assert result == 0
    assert (config.credstore_dir / "lk.service.key").read_bytes() == b"encrypted:second"
    assert (config.state_dir / "prev" / "lk.service.key").read_bytes() == b"encrypted:first"
    assert [call[-1] for call in systemctl.calls if call[0] == "try-restart"] == ["api.service"]


def test_failed_restart_restores_previous_and_alerts(tmp_path):
    config = make_config(tmp_path)
    run_sync(config, tmp_path, [Response(body=pull_body(("service:key", "first")))])
    root = tmp_path / "units"
    root.mkdir()
    (root / "api.service").write_text("[Service]\nLoadCredentialEncrypted=lk.service.key\n")
    systemctl = FakeSystemctl("[Service]\nLoadCredentialEncrypted=lk.service.key\n", fail_restart=True)
    alerts = FakeAlerts()
    result, _opener, _creds, _alerts = run_sync(
        config,
        tmp_path,
        [Response(body=pull_body(("service:key", "second")))],
        alerts=alerts,
        systemctl=systemctl,
        roots=(root,),
    )
    assert result == 0
    assert (config.credstore_dir / "lk.service.key").read_bytes() == b"encrypted:first"
    state = json.loads((config.state_dir / "state.json").read_text())
    assert state["created"]["lk.service.key"]["fingerprint"] == agent._fingerprint("first")
    assert any("new value broke api.service, rolled back" in message for message in alerts.messages)
    assert [call[0] for call in systemctl.calls if call[0] == "try-restart"] == ["try-restart", "try-restart"]


def test_removed_label_deletes_only_agent_file_and_keeps_foreign_file(tmp_path):
    config = make_config(tmp_path)
    run_sync(config, tmp_path, [Response(body=pull_body(("service:key", "first")))])
    foreign = config.credstore_dir / "lk.foreign.key"
    foreign.write_bytes(b"foreign")
    result, _opener, _creds, _alerts = run_sync(config, tmp_path, [Response(body=pull_body())])
    assert result == 0
    assert not (config.credstore_dir / "lk.service.key").exists()
    assert foreign.exists()


def test_410_wipes_agent_files_but_not_foreign_files(tmp_path):
    config = make_config(tmp_path)
    run_sync(config, tmp_path, [Response(body=pull_body(("a:key", "one")),)], now=1000)
    foreign = config.credstore_dir / "lk.foreign.key"
    foreign.write_bytes(b"foreign")
    alerts = FakeAlerts()
    error = HTTPError("https://api.example/v1/pull", 410, "revoked", {}, io.BytesIO(b'{"error":"card_revoked"}'))
    result, _opener, _creds, _alerts = run_sync(config, tmp_path, [error], alerts=alerts, now=1100)
    assert result == 0
    assert not (config.credstore_dir / "lk.a.key").exists()
    assert foreign.exists()
    state = json.loads((config.state_dir / "state.json").read_text())
    assert state["created"] == {}
    assert any("card revoked, local copies wiped" in message for message in alerts.messages)


@pytest.mark.parametrize(
    "failure",
    [
        HTTPError("https://api.example/v1/pull", 401, "unauthorized", {}, None),
        HTTPError("https://api.example/v1/pull", 403, "forbidden", {}, None),
        HTTPError("https://api.example/v1/pull", 503, "busy", {}, None),
        URLError("offline"),
    ],
)
def test_pull_failures_keep_files_and_deduplicate_alerts(tmp_path, failure):
    config = make_config(tmp_path)
    run_sync(config, tmp_path, [Response(body=pull_body(("service:key", "keep")))])
    alerts = FakeAlerts()
    responses = [failure] * 4 if not isinstance(failure, HTTPError) or failure.code >= 500 else [failure]
    result, _opener, _creds, _alerts = run_sync(config, tmp_path, responses, alerts=alerts, now=2000, sleep=lambda _seconds: None)
    assert result == 0
    assert (config.credstore_dir / "lk.service.key").exists()
    assert len(alerts.messages) == 1
    if isinstance(failure, HTTPError) and failure.code in {401, 403}:
        assert "IP" in alerts.messages[0]
    run_sync(config, tmp_path, [failure] * 4, alerts=alerts, now=2000, sleep=lambda _seconds: None)
    assert len(alerts.messages) == 1


def test_offline_thresholds_warn_once_and_then_wipe_after_max(tmp_path):
    config = make_config(tmp_path, warn=(24, 72), max_days=7)
    run_sync(config, tmp_path, [Response(body=pull_body(("service:key", "keep")))], now=1000)
    alerts = FakeAlerts()
    failure = URLError("offline")
    run_sync(config, tmp_path, [failure] * 4, alerts=alerts, now=1000 + 25 * 3600, sleep=lambda _seconds: None)
    assert len(alerts.messages) == 2
    run_sync(config, tmp_path, [failure] * 4, alerts=alerts, now=1000 + 25 * 3600, sleep=lambda _seconds: None)
    assert len(alerts.messages) == 2
    run_sync(config, tmp_path, [failure] * 4, alerts=alerts, now=1000 + 8 * 86400, sleep=lambda _seconds: None)
    assert len(alerts.messages) == 4
    assert not (config.credstore_dir / "lk.service.key").exists()


def test_run_places_decrypted_value_only_in_child_environment(tmp_path):
    config = make_config(tmp_path)
    config.credstore_dir.mkdir(mode=0o700)
    (config.credstore_dir / "lk.secret").write_bytes(b"encrypted")
    seen = {}

    def decrypt(_argv, **_kwargs):
        return Result(stdout=b"child-only-value")

    def fake_exec(program, argv, environment):
        seen["program"] = program
        seen["argv"] = list(argv)
        seen["environment"] = dict(environment)

    assert agent.run_credentials(["lk.secret=SECRET_VALUE"], ["/bin/example", "arg"], config=config, creds_runner=decrypt, exec_fn=fake_exec) == 0
    assert seen["environment"]["SECRET_VALUE"] == "child-only-value"
    assert "child-only-value" not in " ".join(seen["argv"])


def test_which_never_prints_value(tmp_path):
    config = make_config(tmp_path)
    secret_value = "which-must-not-print"
    run_sync(config, tmp_path, [Response(body=pull_body(("service:key", secret_value)))])
    output = io.StringIO()
    assert agent.which(config=config, output=output, systemd_roots=()) == 0
    assert secret_value not in output.getvalue()
    assert "service:key" in output.getvalue()


def test_failure_alert_and_cli_errors_never_echo_card_or_value(tmp_path, capsys):
    config = make_config(tmp_path)
    config = agent.AgentConfig(
        url=config.url,
        card_credential=config.card_credential,
        credstore_dir=config.credstore_dir,
        state_dir=config.state_dir,
        max_offline_days=config.max_offline_days,
        warn_offline_hours=config.warn_offline_hours,
        alert_command=(),
    )
    private_value = "private-value-must-not-escape"
    run_sync(config, tmp_path, [Response(body=pull_body(("service:key", private_value)))], now=2990)
    run_sync(
        config,
        tmp_path,
        [HTTPError("https://api.example/v1/pull", 401, "unauthorized", {}, None)],
        now=3000,
        sleep=lambda _seconds: None,
    )
    output = capsys.readouterr()
    assert private_value not in output.out + output.err
    assert "test-card" not in output.out + output.err

    assert agent.main(["sync", "--card", "card-value-must-not-echo"], euid=lambda: 0) == 1
    output = capsys.readouterr()
    assert "card-value-must-not-echo" not in output.out + output.err


def test_lock_prevents_second_sync_until_first_releases(tmp_path):
    config = make_config(tmp_path)
    agent._ensure_private_dir(config.credstore_dir)
    agent._ensure_private_dir(config.state_dir)
    credentials = make_card(tmp_path)
    opener_calls = []
    first_release = threading.Event()
    completed = threading.Event()

    class BlockingOpener(Opener):
        def open(self, request, timeout):
            opener_calls.append(1)
            first_release.wait(2)
            return Response(body=pull_body())

    opener = BlockingOpener([])

    def run_first():
        agent.sync(
            config=config,
            opener=opener,
            creds_runner=FakeCreds(),
            alert_runner=FakeAlerts(),
            credentials_directory=credentials,
            systemd_roots=(),
            now=lambda: 1,
        )

    first = threading.Thread(target=run_first)
    first.start()
    deadline = time.time() + 2
    while not opener_calls and time.time() < deadline:
        time.sleep(0.01)
    second_done = []

    def run_second():
        agent.sync(
            config=config,
            opener=Opener([Response(body=pull_body())]),
            creds_runner=FakeCreds(),
            alert_runner=FakeAlerts(),
            credentials_directory=credentials,
            systemd_roots=(),
            now=lambda: 2,
        )
        second_done.append(True)
        completed.set()

    second = threading.Thread(target=run_second)
    second.start()
    time.sleep(0.05)
    assert not second_done
    first_release.set()
    first.join(2)
    second.join(2)
    assert completed.is_set()


@pytest.mark.parametrize("body", [b"", b"gone", b'{"error":"unauthorized"}', b'{"error":"card_revoked","x":1}'])
def test_410_without_the_exact_revoked_body_never_wipes(tmp_path, body):
    config = make_config(tmp_path)
    run_sync(config, tmp_path, [Response(body=pull_body(("a:key", "one")))], now=1000)
    error = HTTPError("https://api.example/v1/pull", 410, "gone", {}, io.BytesIO(body))
    result, _o, _c, _a = run_sync(config, tmp_path, [error], now=1100)
    assert result == 0
    assert (config.credstore_dir / "lk.a.key").read_bytes() == b"encrypted:one"


def test_ungranted_label_is_deleted_without_restarting_or_rolling_back(tmp_path):
    config = make_config(tmp_path)
    run_sync(config, tmp_path, [Response(body=pull_body(("service:key", "first")))])
    root = tmp_path / "units"
    root.mkdir()
    (root / "api.service").write_text("[Service]\nLoadCredentialEncrypted=lk.service.key\n")
    systemctl = FakeSystemctl("[Service]\nLoadCredentialEncrypted=lk.service.key\n", fail_restart=True)
    alerts = FakeAlerts()
    for now in (1100, 2100):
        result, _o, _c, _a = run_sync(config, tmp_path, [Response(body=pull_body())], alerts=alerts, systemctl=systemctl, roots=(root,), now=now)
        assert result == 0
    assert not (config.credstore_dir / "lk.service.key").exists()
    assert [c for c in systemctl.calls if c[0] == "try-restart"] == []
    assert any("api.service" in m and "不再授權" in m for m in alerts.messages)


def test_value_that_broke_a_unit_is_not_reapplied_until_it_changes(tmp_path):
    config = make_config(tmp_path)
    run_sync(config, tmp_path, [Response(body=pull_body(("service:key", "first")))])
    root = tmp_path / "units"
    root.mkdir()
    (root / "api.service").write_text("[Service]\nLoadCredentialEncrypted=lk.service.key\n")

    class AlwaysFailsWithSecond(FakeSystemctl):
        def __call__(self, argv, **kw):
            if argv[0] == "try-restart":
                self.calls.append(list(argv))
                self.restart_count += 1
                current = (config.credstore_dir / "lk.service.key").read_bytes()
                return Result(returncode=1 if current == b"encrypted:second" else 0)
            return super().__call__(argv, **kw)

    systemctl = AlwaysFailsWithSecond("[Service]\nLoadCredentialEncrypted=lk.service.key\n")
    for now in (1100, 2100, 3100):
        run_sync(config, tmp_path, [Response(body=pull_body(("service:key", "second")))], systemctl=systemctl, roots=(root,), now=now)
    # tried once (+1 restart for the rollback), then held: no restart storm
    assert systemctl.restart_count == 2
    assert (config.credstore_dir / "lk.service.key").read_bytes() == b"encrypted:first"
    run_sync(config, tmp_path, [Response(body=pull_body(("service:key", "third")))], systemctl=systemctl, roots=(root,), now=4100)
    assert (config.credstore_dir / "lk.service.key").read_bytes() == b"encrypted:third"
