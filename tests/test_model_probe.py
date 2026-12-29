"""Tests for probe_model_endpoint() and lookup_model_capabilities()."""

from __future__ import annotations

import json
import ssl
from typing import Any
from unittest.mock import MagicMock, patch

import httpx2
import pytest

from turnstone.core.model_registry import probe_model_endpoint
from turnstone.core.providers import list_known_models, lookup_model_capabilities

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _mock_model(
    model_id: str,
    *,
    owned_by: str = "test",
    meta: dict[str, Any] | None = None,
    **kwargs: Any,
) -> MagicMock:
    m = MagicMock()
    m.id = model_id
    dumped: dict[str, Any] = {"owned_by": owned_by}
    if meta is not None:
        dumped["meta"] = meta
    if kwargs.get("max_model_len") is not None:
        dumped["max_model_len"] = kwargs["max_model_len"]
    m.model_dump.return_value = dumped
    return m


def _mock_client(*models: MagicMock) -> MagicMock:
    fast = MagicMock()
    fast.models.list.return_value = MagicMock(data=list(models))
    client = MagicMock()
    client.with_options.return_value = fast
    return client


# ---------------------------------------------------------------------------
# probe_model_endpoint
# ---------------------------------------------------------------------------


class TestProbeModelEndpoint:
    @patch("turnstone.core.providers.create_client")
    def test_probe_success(self, mock_cc: MagicMock) -> None:
        m1 = _mock_model("model-a")
        m2 = _mock_model("model-b")
        mock_cc.return_value = _mock_client(m1, m2)

        result = probe_model_endpoint("openai", "http://localhost:8000/v1", "key")
        assert result["reachable"] is True
        assert result["available_models"] == ["model-a", "model-b"]
        assert result["error"] is None

    @patch("turnstone.core.providers.create_client")
    def test_target_found(self, mock_cc: MagicMock) -> None:
        m1 = _mock_model("gpt-5.4")
        mock_cc.return_value = _mock_client(m1)

        result = probe_model_endpoint(
            "openai", "http://localhost:8000/v1", "key", target_model="gpt-5.4"
        )
        assert result["model_found"] is True

    @patch("turnstone.core.providers.create_client")
    def test_target_not_found(self, mock_cc: MagicMock) -> None:
        m1 = _mock_model("model-a")
        mock_cc.return_value = _mock_client(m1)

        result = probe_model_endpoint(
            "openai", "http://localhost:8000/v1", "key", target_model="gpt-5.4"
        )
        assert result["model_found"] is False
        assert result["available_models"] == ["model-a"]

    @patch("turnstone.core.providers.create_client")
    def test_no_target_model_found_is_none(self, mock_cc: MagicMock) -> None:
        m1 = _mock_model("model-a")
        mock_cc.return_value = _mock_client(m1)

        result = probe_model_endpoint("openai", "http://localhost:8000/v1", "key")
        assert result["model_found"] is None

    @patch("turnstone.core.providers.create_client")
    def test_context_window_llama_cpp(self, mock_cc: MagicMock) -> None:
        m = _mock_model("qwen-32b", meta={"n_ctx_train": 131072})
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint("openai", "http://localhost:8000/v1", "key")
        assert result["context_window"] == 131072
        assert result["server_type"] == "llama.cpp"

    @patch("turnstone.core.providers.create_client")
    def test_server_type_openai(self, mock_cc: MagicMock) -> None:
        m = _mock_model("gpt-5.4")
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint("openai", "https://api.openai.com/v1", "sk-test")
        assert result["server_type"] == "openai"

    @patch("turnstone.core.providers.create_client")
    def test_server_type_sglang(self, mock_cc: MagicMock) -> None:
        m = _mock_model("meta-llama/Llama-3", owned_by="sglang")
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint("openai", "http://localhost:30000/v1", "key")
        assert result["server_type"] == "sglang"

    @patch("turnstone.core.providers.create_client")
    def test_vllm_max_model_len(self, mock_cc: MagicMock) -> None:
        m = _mock_model("/models/nemotron", max_model_len=262144, owned_by="vllm")
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint("openai", "http://localhost:8000/v1", "key")
        assert result["context_window"] == 262144
        assert result["server_type"] == "vllm"

    @patch("turnstone.core.providers.create_client")
    def test_vllm_max_model_len_preferred_over_meta(self, mock_cc: MagicMock) -> None:
        m = _mock_model(
            "/models/test",
            meta={"n_ctx_train": 8192},
            max_model_len=131072,
        )
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint("openai", "http://localhost:8000/v1", "key")
        assert result["context_window"] == 131072

    @patch("turnstone.core.providers.create_client")
    def test_server_type_vllm(self, mock_cc: MagicMock) -> None:
        m = _mock_model("org/model-name")
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint("openai", "http://localhost:8000/v1", "key")
        assert result["server_type"] == "vllm"

    @patch("turnstone.core.providers.create_client")
    def test_server_type_generic(self, mock_cc: MagicMock) -> None:
        m = _mock_model("my-model")
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint("openai", "http://localhost:8000/v1", "key")
        assert result["server_type"] == "openai-compatible"

    @patch("turnstone.core.providers.create_client")
    def test_anthropic_provider(self, mock_cc: MagicMock) -> None:
        m = _mock_model("claude-sonnet-4-6")
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint(
            "anthropic",
            "https://api.anthropic.com",
            "sk-ant-test",
            target_model="claude-sonnet-4-6",
        )
        assert result["reachable"] is True
        assert result["server_type"] == "anthropic"
        assert result["context_window"] == 1000000

    @patch("turnstone.core.providers.create_client")
    def test_anthropic_compatible_server_type(self, mock_cc: MagicMock) -> None:
        m = _mock_model("deepseek-ai/DeepSeek-V4-Flash")
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint("anthropic-compatible", "http://localhost:8000", "dummy")
        assert result["reachable"] is True
        assert result["server_type"] == "anthropic-compatible"
        assert result["context_window"] is None

    @patch("turnstone.core.providers.create_client")
    def test_anthropic_compatible_max_model_len(self, mock_cc: MagicMock) -> None:
        m = _mock_model("deepseek-ai/DeepSeek-V4-Flash", max_model_len=131072)
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint("anthropic-compatible", "http://localhost:8000", "dummy")
        assert result["context_window"] == 131072
        assert result["server_type"] == "anthropic-compatible"

    @patch("turnstone.core.providers.create_client")
    def test_connection_failure(self, mock_cc: MagicMock) -> None:
        mock_cc.side_effect = OSError("Connection refused")

        result = probe_model_endpoint("openai", "http://bad:1234/v1", "key")
        assert result["reachable"] is False
        assert "Connection refused" in (result["error"] or "")

    @pytest.mark.parametrize("provider", ["openai-compatible", "anthropic-compatible"])
    def test_certificate_failure_through_sdk(self, provider: str) -> None:
        # The SDK chains its connection error to the transport's. The certificate
        # error can be further down, in the transport's implicit context.
        cert = ssl.SSLCertVerificationError()
        cert.verify_message = "self-signed certificate in certificate chain"
        transport = httpx2.ConnectError("private transport details")
        transport.__context__ = cert
        with patch("httpx2.HTTPTransport.handle_request", side_effect=transport):
            result = probe_model_endpoint(provider, "https://model.example/v1", "key")

        assert result["reachable"] is False
        assert "TLS certificate verification failed" in result["error"]
        assert cert.verify_message in result["error"]
        assert "private transport details" not in result["error"]

    @patch("turnstone.core.providers.create_client")
    def test_certificate_failure_without_verify_message(self, mock_cc: MagicMock) -> None:
        mock_cc.side_effect = ssl.SSLCertVerificationError()
        result = probe_model_endpoint("openai-compatible", "https://model.example/v1", "key")
        assert result["reachable"] is False
        assert "TLS certificate verification failed" in result["error"]

    @patch("turnstone.core.providers.create_client")
    def test_empty_model_list(self, mock_cc: MagicMock) -> None:
        mock_cc.return_value = _mock_client()  # no models

        result = probe_model_endpoint("openai", "http://localhost:8000/v1", "key")
        assert result["reachable"] is True
        assert result["available_models"] == []
        assert "No models found" in (result["error"] or "")

    @patch("turnstone.core.providers.create_client")
    def test_context_window_openai_static_table(self, mock_cc: MagicMock) -> None:
        """When base_url is api.openai.com and model is known, use static table."""
        m = _mock_model("gpt-5.4")
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint(
            "openai", "https://api.openai.com/v1", "sk-test", target_model="gpt-5.4"
        )
        assert result["context_window"] == 1050000


class TestServedContextWindow:
    """llama.cpp reports both ``meta.n_ctx_train`` (the window the model was
    trained for) and ``meta.n_ctx`` (the context actually allocated per
    slot). The served window is the one a request can use, so it must win:
    a model trained at 128k but launched with ``-c 8192`` can only accept
    8192 tokens, and reporting 128k would size prompts the server rejects.
    """

    @patch("turnstone.core.providers.create_client")
    def test_llama_cpp_served_context_preferred_over_training_context(
        self, mock_cc: MagicMock
    ) -> None:
        m = _mock_model("qwen-32b", meta={"n_ctx": 8192, "n_ctx_train": 131072})
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint("openai", "http://localhost:8000/v1", "key")
        assert result["context_window"] == 8192
        assert result["server_type"] == "llama.cpp"

    @patch("turnstone.core.providers.create_client")
    def test_llama_cpp_training_context_used_when_no_served_value(self, mock_cc: MagicMock) -> None:
        m = _mock_model("qwen-32b", meta={"n_ctx_train": 131072})
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint("openai", "http://localhost:8000/v1", "key")
        assert result["context_window"] == 131072

    @patch("turnstone.core.providers.create_client")
    def test_vllm_max_model_len_still_preferred_over_llama_meta(self, mock_cc: MagicMock) -> None:
        m = _mock_model(
            "/models/test",
            meta={"n_ctx": 8192, "n_ctx_train": 4096},
            max_model_len=262144,
        )
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint("openai", "http://localhost:8000/v1", "key")
        assert result["context_window"] == 262144

    @patch("turnstone.core.providers.create_client")
    def test_gateway_context_length_still_preferred_over_llama_meta(
        self, mock_cc: MagicMock
    ) -> None:
        m = _mock_model("qwen-32b", meta={"n_ctx_train": 4096})
        m.model_dump.return_value["context_length"] = 32768
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint("openai", "http://localhost:8000/v1", "key")
        assert result["context_window"] == 32768


class TestModelOutputTokens:
    """``max_output_tokens`` is a separate limit from the context window; a
    card that carries only the output limit must not be read as a window."""

    @patch("turnstone.core.providers.create_client")
    def test_output_tokens_do_not_become_context_window(self, mock_cc: MagicMock) -> None:
        m = _mock_model("model-x")
        m.model_dump.return_value["max_output_tokens"] = 8192
        mock_cc.return_value = _mock_client(m)

        result = probe_model_endpoint(
            "openai", "http://localhost:8000/v1", "key", static_table=False
        )
        assert result["context_window"] is None


class TestEndpointMetadataProbe:
    """Optional gateway metadata (LiteLLM-style ``/model/info``) fills in
    per-model context windows the ``/v1/models`` cards do not carry.

    The probe is off by default and always fail-soft: a gateway that does
    not expose the endpoint (403/404/405), a transient error, or a malformed
    body must leave the probe result exactly as the cards describe it.
    """

    def _loaded_payload(self) -> dict[str, Any]:
        return {
            "data": [
                {
                    "model_name": "qwen3-32b",
                    "litellm_params": {"max_input_tokens": 32768},
                },
                {
                    "model_name": "deepseek-r1",
                    "model_info": {"max_input_tokens": 131072},
                },
            ]
        }

    def _patched_client(self, payload: dict[str, Any] | Exception) -> Any:
        """Patch the metadata client: 200 with *payload* (or *payload* raised)."""
        if isinstance(payload, Exception):
            return patch("httpx2.Client.get", side_effect=payload)
        response = MagicMock()
        response.status_code = 200
        response.content = json.dumps(payload).encode()
        response.json.return_value = payload
        return patch("httpx2.Client.get", return_value=response)

    @patch("turnstone.core.providers.create_client")
    def test_metadata_probe_off_by_default(self, mock_cc: MagicMock) -> None:
        m = _mock_model("qwen3-32b")
        mock_cc.return_value = _mock_client(m)

        with self._patched_client(self._loaded_payload()) as mock_get:
            result = probe_model_endpoint("openai", "http://gw:4000/v1", "key")

        assert mock_get.call_count == 0
        assert "context_windows" not in result

    @patch("turnstone.core.providers.create_client")
    def test_metadata_probe_fills_context_windows(self, mock_cc: MagicMock) -> None:
        m = _mock_model("qwen3-32b")
        mock_cc.return_value = _mock_client(m)

        with self._patched_client(self._loaded_payload()):
            result = probe_model_endpoint(
                "openai",
                "http://gw:4000/v1",
                "key",
                probe_metadata=True,
            )

        assert result["context_windows"] == {
            "qwen3-32b": 32768,
            "deepseek-r1": 131072,
        }
        # The per-model map carries the metadata; the single-model field
        # still describes only what the inspected model's own card reports,
        # so a gateway metadata row never silently becomes the window of a
        # model the operator did not choose.
        assert result["context_window"] is None

    @patch("turnstone.core.providers.create_client")
    def test_metadata_probe_404_is_not_an_error(self, mock_cc: MagicMock) -> None:
        m = _mock_model("qwen3-32b")
        mock_cc.return_value = _mock_client(m)

        with patch(
            "httpx2.Client.get",
            side_effect=httpx2.HTTPStatusError(
                "Not Found",
                request=httpx2.Request("GET", "http://gw:4000/model/info"),
                response=httpx2.Response(
                    404, request=httpx2.Request("GET", "http://gw:4000/model/info")
                ),
            ),
        ):
            result = probe_model_endpoint("openai", "http://gw:4000/v1", "key", probe_metadata=True)

        assert result["reachable"] is True
        assert result["error"] is None
        assert result["context_windows"] == {}

    @patch("turnstone.core.providers.create_client")
    def test_metadata_probe_transport_error_is_swallowed(self, mock_cc: MagicMock) -> None:
        m = _mock_model("qwen3-32b")
        mock_cc.return_value = _mock_client(m)

        with patch("httpx2.Client.get", side_effect=httpx2.ConnectError("no route")):
            result = probe_model_endpoint("openai", "http://gw:4000/v1", "key", probe_metadata=True)

        assert result["reachable"] is True
        assert result["error"] is None
        assert result["context_windows"] == {}

    @patch("turnstone.core.providers.create_client")
    def test_metadata_probe_malformed_body_is_swallowed(self, mock_cc: MagicMock) -> None:
        m = _mock_model("qwen3-32b")
        mock_cc.return_value = _mock_client(m)

        response = MagicMock()
        response.status_code = 200
        response.content = b"not json"
        response.json.side_effect = json.JSONDecodeError("bad", "not json", 0)
        with patch("httpx2.Client.get", return_value=response):
            result = probe_model_endpoint("openai", "http://gw:4000/v1", "key", probe_metadata=True)

        assert result["context_windows"] == {}

    @patch("turnstone.core.providers.create_client")
    def test_card_metadata_wins_over_gateway_metadata(self, mock_cc: MagicMock) -> None:
        m = _mock_model("qwen3-32b", max_model_len=65536)
        mock_cc.return_value = _mock_client(m)

        with self._patched_client(self._loaded_payload()):
            result = probe_model_endpoint("openai", "http://gw:4000/v1", "key", probe_metadata=True)

        assert result["context_windows"]["qwen3-32b"] == 65536
        assert result["context_windows"]["deepseek-r1"] == 131072


# ---------------------------------------------------------------------------
# lookup_model_capabilities
# ---------------------------------------------------------------------------


class TestLookupModelCapabilities:
    def test_known_openai_model(self) -> None:
        caps = lookup_model_capabilities("openai", "gpt-5.4")
        assert caps is not None
        assert caps["context_window"] == 1050000
        # 5.4 accepts temperature (applied only when effort="none")
        assert caps["supports_temperature"] is True

    def test_known_anthropic_model(self) -> None:
        caps = lookup_model_capabilities("anthropic", "claude-opus-4-6")
        assert caps is not None
        assert caps["context_window"] == 1000000
        assert caps["thinking_mode"] == "adaptive"

    def test_unknown_model_returns_none(self) -> None:
        caps = lookup_model_capabilities("openai", "totally-unknown-model")
        assert caps is None

    def test_tuples_converted_to_lists(self) -> None:
        caps = lookup_model_capabilities("openai", "gpt-5.4")
        assert caps is not None
        for val in caps.values():
            assert not isinstance(val, tuple), f"Found tuple: {val}"

    def test_reasoning_effort_values_are_list(self) -> None:
        caps = lookup_model_capabilities("openai", "gpt-5.4")
        assert caps is not None
        assert isinstance(caps["reasoning_effort_values"], list)
        assert "medium" in caps["reasoning_effort_values"]

    def test_openai_compatible_returns_none(self) -> None:
        caps = lookup_model_capabilities("openai-compatible", "my-local-model")
        assert caps is None

    def test_invalid_provider_raises(self) -> None:
        with pytest.raises(ValueError, match="Unknown provider"):
            lookup_model_capabilities("bad-provider", "gpt-5.4")


# ---------------------------------------------------------------------------
# list_known_models
# ---------------------------------------------------------------------------


class TestListKnownModels:
    def test_openai_models(self) -> None:
        models = list_known_models("openai")
        assert "gpt-5.4" in models
        assert isinstance(models, list)
        assert models == sorted(models)

    def test_anthropic_models(self) -> None:
        models = list_known_models("anthropic")
        assert "claude-opus-4-6" in models

    def test_openai_compatible_returns_empty(self) -> None:
        assert list_known_models("openai-compatible") == []

    def test_unknown_provider_returns_empty(self) -> None:
        assert list_known_models("bad-provider") == []
