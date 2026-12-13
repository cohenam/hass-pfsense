"""Config flow for pfSense integration."""

import logging
from typing import Any
from urllib.parse import quote_plus, urlparse
import xmlrpc.client

from homeassistant import config_entries
from homeassistant.const import (
    CONF_NAME,
    CONF_PASSWORD,
    CONF_SCAN_INTERVAL,
    CONF_URL,
    CONF_USERNAME,
    CONF_VERIFY_SSL,
)
from homeassistant.core import callback
from homeassistant.data_entry_flow import AbortFlow
import homeassistant.helpers.config_validation as cv
from homeassistant.util import slugify
import voluptuous as vol

from .const import (
    CONF_ALLOW_UNSAFE_SERVICES,
    CONF_DEVICE_TRACKER_CONSIDER_HOME,
    CONF_DEVICE_TRACKER_ENABLED,
    CONF_DEVICE_TRACKER_SCAN_INTERVAL,
    CONF_DEVICES,
    DEFAULT_ALLOW_UNSAFE_SERVICES,
    DEFAULT_DEVICE_TRACKER_CONSIDER_HOME,
    DEFAULT_DEVICE_TRACKER_ENABLED,
    DEFAULT_DEVICE_TRACKER_SCAN_INTERVAL,
    DEFAULT_SCAN_INTERVAL,
    DEFAULT_USERNAME,
    DEFAULT_VERIFY_SSL,
    DOMAIN,
)

_LOGGER = logging.getLogger(__name__)


def cleanse_sensitive_data(message: str, secrets: list[str] | None = None) -> str:
    for secret in secrets or []:
        if secret:
            message = message.replace(secret, "[redacted]")
            message = message.replace(quote_plus(secret), "[redacted]")
    return message


def _create_client(url: str, username: str, password: str, verify_ssl: bool):
    # These helpers run in the executor so importing the client cannot block HA.
    from .pypfsense import Client

    return Client(url, username, password, {"verify_ssl": verify_ssl})


def _get_system_info(
    url: str, username: str, password: str, verify_ssl: bool
) -> dict[str, Any]:
    return _create_client(url, username, password, verify_ssl).get_system_info()


def _get_arp_table(
    url: str, username: str, password: str, verify_ssl: bool
) -> list[dict[str, Any]]:
    return _create_client(url, username, password, verify_ssl).get_arp_table(True)


class ConfigFlowHandler(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for pfSense."""

    # bumping this is what triggers async_migrate_entry for the component
    VERSION = 2

    async def async_step_user(self, user_input=None):
        """Handle the initial step."""
        return await self._async_connection_step(user_input)

    async def async_step_reconfigure(self, user_input=None):
        return await self._async_connection_step(
            user_input, self._get_reconfigure_entry()
        )

    async def _async_connection_step(self, user_input, entry=None):
        errors = {}
        if user_input is not None:
            username = user_input.get(CONF_USERNAME, DEFAULT_USERNAME)
            password = user_input.get(CONF_PASSWORD, "")
            try:
                name = user_input.get(CONF_NAME, False) or None

                url = user_input[CONF_URL].strip()
                try:
                    url_parts = urlparse(url)
                    hostname = url_parts.hostname
                    port = url_parts.port
                except ValueError as err:
                    raise InvalidURL() from err
                if (
                    url_parts.scheme not in {"http", "https"}
                    or not hostname
                    or port == 0
                    or url_parts.username is not None
                    or url_parts.password is not None
                ):
                    raise InvalidURL()

                # remove any path etc details
                url = f"{url_parts.scheme}://{url_parts.netloc}"
                verify_ssl = user_input.get(CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL)
                if verify_ssl and url_parts.scheme != "https":
                    raise InvalidURL()
                if entry is not None and not password:
                    # Never forward a stored password to a new endpoint or
                    # reuse it after disabling certificate validation.
                    if (
                        url != entry.data[CONF_URL]
                        or username != entry.data.get(CONF_USERNAME, DEFAULT_USERNAME)
                        or (
                            entry.data.get(CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL)
                            and not verify_ssl
                        )
                    ):
                        raise PasswordRequired()
                    password = entry.data[CONF_PASSWORD]

                system_info = await self.hass.async_add_executor_job(
                    _get_system_info, url, username, password, verify_ssl
                )

                data = {
                    CONF_URL: url,
                    CONF_PASSWORD: password,
                    CONF_USERNAME: username,
                    CONF_VERIFY_SSL: verify_ssl,
                }
                await self.async_set_unique_id(
                    slugify(system_info["netgate_device_id"])
                )
                if entry is not None:
                    self._abort_if_unique_id_mismatch()
                    return self.async_update_reload_and_abort(entry, data_updates=data)
                self._abort_if_unique_id_configured()
                if name is None:
                    name = "{}.{}".format(
                        system_info["hostname"], system_info["domain"]
                    )

                return self.async_create_entry(title=name, data=data)
            except PasswordRequired:
                errors[CONF_PASSWORD] = "password_required"
            except InvalidURL:
                errors["base"] = "invalid_url_format"
            except xmlrpc.client.Fault as err:
                if "Invalid username or password" in str(err):
                    errors["base"] = "invalid_auth"
                elif "Authentication failed: not enough privileges" in str(err):
                    errors["base"] = "privilege_missing"
                else:
                    message = cleanse_sensitive_data(
                        f"Unexpected {err=}, {type(err)=}", [username, password]
                    )
                    _LOGGER.error(message)
                    errors["base"] = "cannot_connect"
            except xmlrpc.client.ProtocolError as err:
                if "307 Temporary Redirect" in str(err):
                    errors["base"] = "url_redirect"
                elif "301 Moved Permanently" in str(err):
                    errors["base"] = "url_redirect"
                else:
                    message = cleanse_sensitive_data(
                        f"Unexpected {err=}, {type(err)=}", [username, password]
                    )
                    _LOGGER.error(message)
                    errors["base"] = "cannot_connect"
            except ConnectionRefusedError:
                errors["base"] = "cannot_connect"
            except OSError as err:
                # bad response from pfSense when creds are valid but authorization is
                # not sufficient non-admin users must have 'System - HA node sync'
                # privilege
                if "unsupported XML-RPC protocol" in str(err):
                    errors["base"] = "privilege_missing"
                elif "timed out" in str(err):
                    errors["base"] = "connect_timeout"
                elif "SSL:" in str(err):
                    """OSError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate (_ssl.c:1129)"""
                    errors["base"] = "cannot_connect_ssl"
                else:
                    message = cleanse_sensitive_data(
                        f"Unexpected {err=}, {type(err)=}", [username, password]
                    )
                    _LOGGER.error(message)
                    errors["base"] = "unknown"
            except AbortFlow:
                raise
            except Exception as err:
                message = cleanse_sensitive_data(
                    f"Unexpected {err=}, {type(err)=}", [username, password]
                )
                _LOGGER.error(message)
                errors["base"] = "unknown"

        defaults = user_input or (entry.data if entry is not None else {})
        schema = {
            vol.Required(CONF_URL, default=defaults.get(CONF_URL, "")): str,
            vol.Optional(
                CONF_VERIFY_SSL,
                default=defaults.get(CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL),
            ): bool,
            vol.Optional(
                CONF_USERNAME, default=defaults.get(CONF_USERNAME, DEFAULT_USERNAME)
            ): str,
        }
        if entry is None:
            schema[vol.Required(CONF_PASSWORD)] = str
            schema[vol.Optional(CONF_NAME, default=defaults.get(CONF_NAME, ""))] = str
        else:
            schema[vol.Optional(CONF_PASSWORD)] = str

        return self.async_show_form(
            step_id="reconfigure" if entry is not None else "user",
            data_schema=vol.Schema(schema),
            errors=errors,
        )

    async def async_step_import(self, user_input):
        """Handle import."""
        return await self.async_step_user(user_input)

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        """Get the options flow for this handler."""
        return OptionsFlowHandler()


class OptionsFlowHandler(config_entries.OptionsFlowWithReload):
    """Handle option flow for pfSense."""

    def __init__(self) -> None:
        """Initialize options flow."""
        self.new_options: dict[str, Any] = {}

    async def async_step_init(self, user_input=None):
        """Handle options flow."""
        if user_input is not None:
            if user_input.get(CONF_DEVICE_TRACKER_ENABLED):
                self.new_options = dict(user_input)
                return await self.async_step_device_tracker()
            return self.async_create_entry(
                title="", data={**self.config_entry.options, **user_input}
            )

        scan_interval = self.config_entry.options.get(
            CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL
        )
        device_tracker_enabled = self.config_entry.options.get(
            CONF_DEVICE_TRACKER_ENABLED, DEFAULT_DEVICE_TRACKER_ENABLED
        )
        device_tracker_scan_interval = self.config_entry.options.get(
            CONF_DEVICE_TRACKER_SCAN_INTERVAL, DEFAULT_DEVICE_TRACKER_SCAN_INTERVAL
        )

        device_tracker_consider_home = self.config_entry.options.get(
            CONF_DEVICE_TRACKER_CONSIDER_HOME, DEFAULT_DEVICE_TRACKER_CONSIDER_HOME
        )
        allow_unsafe_services = self.config_entry.options.get(
            CONF_ALLOW_UNSAFE_SERVICES, DEFAULT_ALLOW_UNSAFE_SERVICES
        )

        base_schema = {
            vol.Optional(CONF_SCAN_INTERVAL, default=scan_interval): vol.All(
                vol.Coerce(int), vol.Clamp(min=10, max=300)
            ),
            vol.Optional(
                CONF_DEVICE_TRACKER_ENABLED, default=device_tracker_enabled
            ): bool,
            vol.Optional(
                CONF_DEVICE_TRACKER_SCAN_INTERVAL, default=device_tracker_scan_interval
            ): vol.All(vol.Coerce(int), vol.Clamp(min=30, max=300)),
            vol.Optional(
                CONF_DEVICE_TRACKER_CONSIDER_HOME, default=device_tracker_consider_home
            ): vol.All(vol.Coerce(int), vol.Clamp(min=0, max=600)),
            vol.Optional(
                CONF_ALLOW_UNSAFE_SERVICES, default=allow_unsafe_services
            ): bool,
        }

        return self.async_show_form(step_id="init", data_schema=vol.Schema(base_schema))

    async def async_step_device_tracker(self, user_input=None):
        """Handle device tracker list step."""
        if user_input is not None:
            self.new_options[CONF_DEVICES] = user_input[CONF_DEVICES]
            return self.async_create_entry(title="", data=self.new_options)

        url = self.config_entry.data[CONF_URL].strip()
        username = self.config_entry.data.get(CONF_USERNAME, DEFAULT_USERNAME)
        password = self.config_entry.data[CONF_PASSWORD]
        verify_ssl = self.config_entry.data.get(CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL)
        errors = {}
        try:
            arp_table = await self.hass.async_add_executor_job(
                _get_arp_table, url, username, password, verify_ssl
            )
        except Exception as err:
            message = cleanse_sensitive_data(
                f"Unable to load ARP table: {err=}, {type(err)=}",
                [username, password],
            )
            _LOGGER.error(message)
            errors["base"] = "cannot_connect"
            arp_table = []

        selected_devices = self.config_entry.options.get(CONF_DEVICES, [])

        # Preserve previously selected devices when they are temporarily absent.
        entries = {device: device for device in selected_devices}
        for entry in arp_table:
            mac = entry.get("mac-address", "").lower()
            if not mac:
                continue

            hostname = (entry.get("hostname") or "").strip("? ")
            ip = (entry.get("ip-address") or "").strip()
            entries[mac] = f"{mac} - {hostname or 'unknown'} ({ip})"

        return self.async_show_form(
            step_id="device_tracker",
            data_schema=vol.Schema(
                {
                    vol.Optional(
                        CONF_DEVICES, default=selected_devices
                    ): cv.multi_select(entries),
                }
            ),
            errors=errors,
        )


class InvalidURL(Exception):
    """Invalid URL."""


class PasswordRequired(Exception):
    pass
