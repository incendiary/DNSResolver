"""The Lambda adapter never contacts real DNS or AWS services in tests."""

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

import lambda_handler
from imports.cloud_ip_ranges import ProviderCatalogue


def _event(version="v1", key="domains/demo+list.txt"):
    return {
        "Records": [
            {
                "eventSource": "aws:s3",
                "s3": {
                    "bucket": {"name": "demo-bucket"},
                    "object": {"key": key, "versionId": version},
                },
            }
        ]
    }


def _context(request_id, remaining_ms=900_000):
    return SimpleNamespace(
        aws_request_id=request_id,
        get_remaining_time_in_millis=lambda: remaining_ms,
    )


def _s3():
    client = MagicMock()

    def download(_bucket, _key, destination, ExtraArgs):
        assert ExtraArgs == {"VersionId": "v1"}
        Path(destination).write_text("owned.example.com\n")

    client.download_file.side_effect = download
    return client


def test_versioned_input_runs_pipeline_and_publishes_manifest_last(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(lambda_handler, "TMP_DIR", tmp_path)
    monkeypatch.chdir(tmp_path)
    s3 = _s3()
    seen = {}

    async def run(manager, time_limit):
        seen["args"] = manager.args
        seen["domains"] = Path(manager.domains_file).read_text()
        output = Path(manager.output_dir)
        (output / "allocator-targets-v1.json").write_text("[]\n")
        (output / "run-manifest-v1.json").write_text('{"status":"complete"}\n')

    with patch("lambda_handler.run", side_effect=run):
        result = lambda_handler._handle(_event(), _context("request-1"), s3)

    assert result == {"runs": [{"bucket": "demo-bucket", "prefix": "runs/request-1/0"}]}
    s3.download_file.assert_called_once()
    assert s3.download_file.call_args.args[:2] == (
        "demo-bucket",
        "domains/demo list.txt",
    )
    assert seen["domains"] == "owned.example.com\n"
    assert seen["args"].format == "json"
    assert seen["args"].evidence is False
    assert seen["args"].record_external_ip is False
    assert not (tmp_path / "dnsresolver.log").exists()
    keys = [call.args[2] for call in s3.upload_file.call_args_list]
    assert "runs/request-1/0/allocator-targets-v1.json" in keys
    assert keys[-1] == "runs/request-1/0/run-manifest-v1.json"


def test_incomplete_run_still_uploads_manifest_last(tmp_path, monkeypatch):
    monkeypatch.setattr(lambda_handler, "TMP_DIR", tmp_path)
    s3 = _s3()

    async def run(manager, time_limit):
        output = Path(manager.output_dir)
        (output / "dns-observations-v1.json").write_text("[]\n")
        (output / "run-manifest-v1.json").write_text('{"status":"incomplete"}\n')
        raise RuntimeError("catalogue unavailable")

    with (
        patch("lambda_handler.run", side_effect=run),
        pytest.raises(RuntimeError, match="catalogue unavailable"),
    ):
        lambda_handler._handle(_event(), _context("request-2"), s3)

    keys = [call.args[2] for call in s3.upload_file.call_args_list]
    assert "runs/request-2/0/dns-observations-v1.json" in keys
    assert keys[-1] == "runs/request-2/0/run-manifest-v1.json"


@pytest.mark.parametrize(
    "event,reason",
    [
        (_event(version=None), "versionId"),
        (_event(key="runs/output.json"), "domains/"),
        ({"Records": []}, "no records"),
    ],
)
def test_invalid_input_is_rejected_before_download(event, reason):
    s3 = _s3()
    with pytest.raises(ValueError, match=reason):
        lambda_handler._handle(event, _context("request-3"), s3)
    s3.download_file.assert_not_called()


def test_run_is_stopped_before_the_lambda_time_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(lambda_handler, "TMP_DIR", tmp_path)
    s3 = _s3()
    uploaded = {}
    s3.upload_file.side_effect = lambda path, _bucket, key: uploaded.update(
        {key: Path(path).read_text()}
    )

    async def slow(*args, **kwargs):
        await asyncio.sleep(3)
        return True, []

    def catalogue(provider):
        return ProviderCatalogue(
            provider, ["192.0.2.0/24"], [], {}, "complete", True, "x", None, None
        )

    context = _context("request-4", remaining_ms=60_200)
    with (
        patch("resolver.fetch_aws_ip_ranges", return_value=catalogue("aws")),
        patch("resolver.fetch_google_cloud_ip_ranges", return_value=catalogue("gcp")),
        patch("resolver.fetch_azure_ip_ranges", return_value=catalogue("azure")),
        patch("resolver.DNSHandler"),
        patch("resolver.process_domain_async", slow),
        pytest.raises(TimeoutError),
    ):
        lambda_handler._handle(_event(), context, s3)

    manifest = json.loads(uploaded["runs/request-4/0/run-manifest-v1.json"])
    assert manifest["status"] == "failed"
    assert manifest["outputs"]["actionable_targets"] is None
    assert "runs/request-4/0/dns-observations-v1.json" in uploaded


def test_only_this_account_may_invoke_through_s3():
    terraform = Path(__file__).resolve().parents[1] / "terraform" / "main.tf"
    permission = terraform.read_text().split('"aws_lambda_permission" "s3"')[1]
    assert "source_account" in permission.split("\n}")[0]
