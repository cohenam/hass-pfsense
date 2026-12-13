from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from homeassistant.const import (
    CONF_PASSWORD,
    CONF_URL,
    CONF_USERNAME,
    CONF_VERIFY_SSL,
)
from homeassistant.data_entry_flow import AbortFlow
import pytest

from custom_components.pfsense.config_flow import (
    ConfigFlowHandler,
    cleanse_sensitive_data,
)


def test_cleanse_sensitive_data_redacts_raw_and_encoded_secrets():
    message = "admin p%40ss"

    assert cleanse_sensitive_data(message, ["admin", "p@ss"]) == (
        "[redacted] [redacted]"
    )


@pytest.mark.asyncio
async def test_duplicate_entry_abort_is_not_converted_to_connection_error():
    flow = ConfigFlowHandler()
    flow.hass = SimpleNamespace(
        async_add_executor_job=AsyncMock(
            return_value={
                "hostname": "router",
                "domain": "example",
                "netgate_device_id": "device-id",
            }
        )
    )

    with (
        patch.object(flow, "async_set_unique_id", AsyncMock()),
        patch.object(
            flow,
            "_abort_if_unique_id_configured",
            Mock(side_effect=AbortFlow("already_configured")),
        ),
        pytest.raises(AbortFlow, match="already_configured"),
    ):
        await flow.async_step_user(
            {
                CONF_URL: "https://router.example",
                CONF_USERNAME: "admin",
                CONF_PASSWORD: "secret",
            }
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "ftp://router.example",
        "https://[broken",
        "https://user:password@router.example",
    ],
)
async def test_invalid_or_credential_bearing_url_is_rejected(url):
    flow = ConfigFlowHandler()

    result = await flow.async_step_user(
        {
            CONF_URL: url,
            CONF_USERNAME: "admin",
            CONF_PASSWORD: "secret",
        }
    )

    assert result["errors"] == {"base": "invalid_url_format"}


@pytest.fixture
def reconfigure_flow():
    entry = SimpleNamespace(
        entry_id="entry",
        unique_id="device_id",
        data={
            CONF_URL: "https://router.example",
            CONF_USERNAME: "user",
            CONF_PASSWORD: "stored",
            CONF_VERIFY_SSL: False,
        },
    )
    flow = ConfigFlowHandler()
    flow.context = {"source": "reconfigure", "entry_id": entry.entry_id}
    flow.hass = SimpleNamespace(
        async_add_executor_job=AsyncMock(
            return_value={"netgate_device_id": "device-id"}
        ),
        config_entries=SimpleNamespace(
            async_get_known_entry=Mock(return_value=entry),
            async_entry_for_domain_unique_id=Mock(return_value=entry),
        ),
    )
    flow._async_in_progress = Mock(return_value=[])
    flow.async_update_reload_and_abort = Mock(return_value={"type": "abort"})
    return flow, entry


@pytest.mark.asyncio
async def test_verified_reconfigure_preserves_identity_and_password(reconfigure_flow):
    flow, entry = reconfigure_flow
    form = await flow.async_step_reconfigure()
    defaults = form["data_schema"]({})
    assert CONF_PASSWORD not in defaults
    assert defaults[CONF_VERIFY_SSL] is False
    defaults[CONF_VERIFY_SSL] = True
    await flow.async_step_reconfigure(defaults)
    assert flow.hass.async_add_executor_job.await_args.args[1:] == (
        "https://router.example",
        "user",
        "stored",
        True,
    )
    flow.async_update_reload_and_abort.assert_called_once_with(
        entry, data_updates={**entry.data, CONF_VERIFY_SSL: True}
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        {CONF_URL: "https://other.example"},
        {CONF_USERNAME: "someone"},
        {CONF_VERIFY_SSL: False},
    ],
)
async def test_reconfigure_requires_fresh_credentials_before_connecting(
    reconfigure_flow, change
):
    flow, entry = reconfigure_flow
    entry.data[CONF_VERIFY_SSL] = True
    result = await flow.async_step_reconfigure(
        {**entry.data, CONF_PASSWORD: "", **change}
    )
    assert result["errors"] == {CONF_PASSWORD: "password_required"}
    flow.hass.async_add_executor_job.assert_not_awaited()
    flow.async_update_reload_and_abort.assert_not_called()


@pytest.mark.asyncio
async def test_reconfigure_reports_connection_refusal(reconfigure_flow):
    flow, entry = reconfigure_flow
    flow.hass.async_add_executor_job.side_effect = ConnectionRefusedError()
    result = await flow.async_step_reconfigure(entry.data)
    assert result["errors"] == {"base": "cannot_connect"}
    flow.async_update_reload_and_abort.assert_not_called()


@pytest.mark.asyncio
async def test_reconfigure_rejects_a_different_firewall(reconfigure_flow):
    flow, entry = reconfigure_flow
    flow.hass.async_add_executor_job.return_value = {"netgate_device_id": "unrelated"}
    with pytest.raises(AbortFlow, match="unique_id_mismatch"):
        await flow.async_step_reconfigure({**entry.data, CONF_PASSWORD: "replacement"})
    flow.async_update_reload_and_abort.assert_not_called()


@pytest.mark.asyncio
async def test_reconfigure_does_not_save_or_echo_password_after_tls_error(
    reconfigure_flow,
):
    flow, entry = reconfigure_flow
    flow.hass.async_add_executor_job.side_effect = OSError(
        "SSL: certificate verify failed"
    )
    result = await flow.async_step_reconfigure(
        {**entry.data, CONF_VERIFY_SSL: True, CONF_PASSWORD: "replacement"}
    )
    assert result["errors"] == {"base": "cannot_connect_ssl"}
    assert CONF_PASSWORD not in result["data_schema"]({})
    flow.async_update_reload_and_abort.assert_not_called()
