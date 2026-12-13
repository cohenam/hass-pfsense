"""pfSense integration."""

from homeassistant.components.switch import (
    SwitchDeviceClass,
    SwitchEntity,
    SwitchEntityDescription,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_platform
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator
from homeassistant.util import slugify

from . import CoordinatorEntityManager, PfSenseEntity, dict_get, service_key
from .const import COORDINATOR, DOMAIN, PFSENSE_DATA


def _rules(state, kind):
    path = {
        "filter": "config.filter.rule",
        "nat_port_forward": "config.nat.rule",
        "nat_outbound": "config.nat.outbound.rule",
    }[kind]
    rules = dict_get(state, path)
    if not isinstance(rules, list):
        return
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        description = str(rule.get("descr") or "")
        if kind == "filter":
            if "associated-rule-id" in rule or description == "Anti-Lockout Rule":
                continue
            tracker = rule.get("tracker")
        else:
            if kind == "nat_outbound" and "Auto created rule" in description:
                continue
            tracker = dict_get(rule, "created.time")
        if isinstance(tracker, (str, int)) and str(tracker):
            yield str(tracker), rule


async def async_setup_entry(
    hass: HomeAssistant,
    config_entry: ConfigEntry,
    async_add_entities: entity_platform.AddEntitiesCallback,
):
    """Set up the pfSense switches."""

    @callback
    def process_entities_callback(hass, config_entry):
        data = hass.data[DOMAIN][config_entry.entry_id]
        coordinator = data[COORDINATOR]
        state = coordinator.data

        entities = []

        for kind, label in (
            ("filter", "Filter"),
            ("nat_port_forward", "NAT Port Forward"),
            ("nat_outbound", "NAT Outbound"),
        ):
            for tracker, rule in _rules(state, kind):
                entities.append(
                    PfSenseRuleSwitch(
                        config_entry,
                        coordinator,
                        SwitchEntityDescription(
                            key=f"{kind}.{tracker}",
                            name=f"{label} Rule {tracker} ({rule.get('descr') or ''})",
                            icon=(
                                "mdi:security-network"
                                if kind == "filter"
                                else "mdi:network"
                            ),
                            device_class=SwitchDeviceClass.SWITCH,
                            entity_registry_enabled_default=False,
                        ),
                    )
                )

        for service in state.get("services") or []:
            key = service_key(service)
            if not key:
                continue
            name = service["name"]
            if name == "openvpn":
                name = f"{name} {service.get('description') or service['vpnid']}"
            entities.append(
                PfSenseServiceSwitch(
                    config_entry,
                    coordinator,
                    SwitchEntityDescription(
                        key=f"service.{key}.status",
                        name=f"Service {name} status",
                        icon="mdi:application-cog-outline",
                        device_class=SwitchDeviceClass.SWITCH,
                        entity_registry_enabled_default=False,
                    ),
                )
            )
        return entities

    cem = CoordinatorEntityManager(
        hass,
        hass.data[DOMAIN][config_entry.entry_id][COORDINATOR],
        config_entry,
        process_entities_callback,
        async_add_entities,
    )
    cem.process_entities()


class PfSenseSwitch(PfSenseEntity, SwitchEntity):
    def __init__(
        self,
        config_entry,
        coordinator: DataUpdateCoordinator,
        entity_description: SwitchEntityDescription,
    ) -> None:
        """Initialize the entity."""
        self.config_entry = config_entry
        self.entity_description = entity_description
        self.coordinator = coordinator
        self._attr_name = f"{self.pfsense_device_name} {entity_description.name}"
        self._attr_unique_id = slugify(
            f"{self.pfsense_device_unique_id}_{entity_description.key}"
        )

    @property
    def is_on(self):
        return False

    @property
    def extra_state_attributes(self):
        return None

    async def _async_mutate(self, method, *args):
        try:
            await self.hass.async_add_executor_job(method, *args)
        except Exception:
            self.hass.data[DOMAIN][self.config_entry.entry_id][
                PFSENSE_DATA
            ].invalidate_slow_state()
            raise
        await self._async_refresh_after_mutation()

    async def _async_refresh_after_mutation(self):
        self.hass.data[DOMAIN][self.config_entry.entry_id][
            PFSENSE_DATA
        ].invalidate_slow_state()
        await self.coordinator.async_refresh()


class PfSenseRuleSwitch(PfSenseSwitch):
    def _pfsense_get_rule_type(self):
        return self.entity_description.key.split(".", 1)[0]

    def _pfsense_get_tracker(self):
        return self.entity_description.key.split(".", 1)[1]

    def _pfsense_get_rule(self):
        kind = self._pfsense_get_rule_type()
        tracker = self._pfsense_get_tracker()
        return next(
            (
                rule
                for key, rule in _rules(self.coordinator.data, kind)
                if key == tracker
            ),
            None,
        )

    @property
    def available(self) -> bool:
        return super().available and self._pfsense_get_rule() is not None

    @property
    def is_on(self):
        rule = self._pfsense_get_rule()
        return None if rule is None else "disabled" not in rule

    async def _async_set_enabled(self, enabled):
        if self._pfsense_get_rule() is None:
            raise HomeAssistantError("The pfSense rule is no longer available")
        client = self._get_pfsense_client()
        rule_type = self._pfsense_get_rule_type()
        if rule_type == "filter":
            method = (
                client.enable_filter_rule_by_tracker
                if enabled
                else client.disable_filter_rule_by_tracker
            )
        elif rule_type == "nat_port_forward":
            method = (
                client.enable_nat_port_forward_rule_by_created_time
                if enabled
                else client.disable_nat_port_forward_rule_by_created_time
            )
        elif rule_type == "nat_outbound":
            method = (
                client.enable_nat_outbound_rule_by_created_time
                if enabled
                else client.disable_nat_outbound_rule_by_created_time
            )
        else:
            raise HomeAssistantError("Unknown pfSense rule type")
        await self._async_mutate(method, self._pfsense_get_tracker())

    async def async_turn_on(self, **kwargs):
        await self._async_set_enabled(True)

    async def async_turn_off(self, **kwargs):
        await self._async_set_enabled(False)


class PfSenseServiceSwitch(PfSenseSwitch):
    def _pfsense_get_service(self):
        key = self.entity_description.key.removeprefix("service.").removesuffix(
            ".status"
        )
        return next(
            (
                service
                for service in self.coordinator.data.get("services") or []
                if service_key(service) == key
            ),
            None,
        )

    @property
    def available(self) -> bool:
        return super().available and self.is_on is not None

    @property
    def is_on(self):
        service = self._pfsense_get_service()
        return service.get("status") if service else None

    async def _async_set_running(self, running):
        service = self._pfsense_get_service()
        if service is None:
            raise HomeAssistantError("The pfSense service is no longer available")
        client = self._get_pfsense_client()
        method = client.start_service if running else client.stop_service
        await self._async_mutate(method, service["name"], service)

    async def async_turn_on(self, **kwargs):
        await self._async_set_running(True)

    async def async_turn_off(self, **kwargs):
        await self._async_set_running(False)
