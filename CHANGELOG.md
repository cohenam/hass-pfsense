# v0.7.1

Unreleased

- Distinguish refused connections from dropped replies. Preserve individual
  request timeouts and keep writes off the poller's retrying connection.
- Report failed rule and gateway saves before requesting a filter reload.
  The firewall processes filter reloads asynchronously.
- Allow up to 60 seconds for a default gateway change, matching firewall rule
  changes. Routine polling keeps its 10-second timeout.

# v0.7.0

- Reconfigure an existing firewall's address, credentials and TLS verification
  with a connection and device identity check.
- Reuse one connection per poll, limit configuration reads to rule metadata
  and move firmware checks out of Home Assistant startup.
- Avoid replaying writes when replies are lost, protect the metadata cache
  during changes and report failed gateway and wake-on-LAN requests.
- Keep the tracker selection across option changes. Skip stale ARP cleanup
  and last-seen updates after polling fails.
- Handle disabled entities, missing rules and newer Home Assistant device
  registries. Report CPU frequency in Hz and memory buffers as counts.
- require Home Assistant 2025.12 or newer
- update Home Assistant APIs, metadata, translations, and dependencies
- require administrators for services and dispatch once per firewall
- keep arbitrary command and PHP services disabled unless explicitly enabled
- remove credentials from XML-RPC URLs and safely encode PHP inputs
- serialize rule mutations, polling, and firmware checks
- fix traffic counter resets, tracker side effects, and lifecycle cleanup
- support current and legacy pfSense memory-buffer APIs
- improve config and options flow error handling

# v0.6.7

Released 2025-12-17

- support for hass 2025.12+

# v0.6.6

Released 2025-05-26

- fix services (see #209 and #210)

# v0.6.5

Released 2024-02-17

- fix services (see #188)

# v0.6.4

Released 2024-02-16

- additional attrs to gateway entites
- more defensive handling of rules

# v0.6.3

Released 2024-02-16

- remove deprectated constants
- code formatting

# v0.6.2

Released 2024-02-16

- minor fixes

# v0.6.1

Released 2023-04-30

- minor fixes
- support for hass 2023.5

# v0.6.0

Released 2023-02-05

- more robust handling of pfsense services
  - proper `openvpn` service handling (entity per configuration)
  - better service switch logic
- minor improvements throughout

# v0.5.16

Released 2023-01-30

- update deprecated syntax

# v0.5.15

Released 2023-01-29

- better unavailable logic

# v0.5.14

Released 2023-01-29

- ensure proper data type

# v0.5.13

Released 2023-01-29

- ensure proper data type

# v0.5.12

Released 2023-01-29

- update deprecated syntax

# v0.5.11

Released 2023-01-23

- log api errors in hass friendly way

# v0.5.10

Released 2023-01-22

- added resiliancy around php code

# v0.5.9

Released 2023-01-20

- more robust rule checking for nat enable/disable

# v0.5.8

Released 2022-08-16

- properly name the load average entities and remove unit of measure (see #96)
- explicitly turn host reverse hostname lookups while collecting dhcpd stats (see #98)

# v0.5.7

Released 2022-08-07

- new services `pfsense.reset_state_table` and `pfsense.kill_states`

# v0.5.6

Released 2022-07-11

- ensure `state` data is reset each interval

# v0.5.5

Released 2022-07-09

- fixes to help concurrency with the xmlrpc api
- more robust handling of devcie tracker entities
- more robust handling of update entities

# v0.5.4

Released 2022-07-07

- fixes to help concurrency with the xmlrpc api

# v0.5.3

Released 2022-07-06

- attempt to work with hass < `2022.07`

# v0.5.2

Released 2022-07-06

- fix the background refresh process
- attempt to work with hass < `2022.07`

# v0.5.1

Released 2022-07-06

- background the firmware refresh process

# v0.5.0

Released 2022-07-05

- support hass `2022.07+` (require `2022.4+`)
- proper `update` entity with support for triggering a firmware update
- new `set_default_gateway`, `exec_php` and `exec_command` services

# v0.4.0

Released 2021-12-25

- OpenVPN server sensors (connected client count, bytes sent/received)
- firmware upgrades available binary_sensor
- better logic for unavailable devices (vs value of unknown)
