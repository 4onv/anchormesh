# Management · independent SSH access / независимый вход

An optional Linux operator tool and service generator, not a second VPN.
It needs Python 3 and OpenSSH on the operator machine. Receivers and device
SSH servers are provisioned separately. No automatic grant on cluster join.
The tool does not manage routing, firewall, accounts or the VPN agent.

```sh
anchormesh management check operator.json
anchormesh management guard operator.json
anchormesh management check operator.json --exclude gateway-a
anchormesh management connect operator.json
```

`check` opens fresh SSH sessions to a Linux/OpenWrt device and reads its
kernel boot ID. Login by key only, no agent, shared session, password,
user SSH configuration or automatic trust. Pin each host key by its
`alias` in the given known_hosts file beforehand. Use protected local
profiles and keys, never a file supplied by a peer or placed in cluster
state. No device commands are read from a profile.

```json
{
  "target": {"alias":"branch-router","user":"operator","identity":"/keys/operator"},
  "known_hosts":"/keys/known_hosts",
  "channels":[
    {"name":"normal","host":"router.example.org","port":22,"domains":["wan1","vpn"]},
    {"name":"rescue","host":"127.0.0.1","port":22001,"domains":["wan2","gateway-a"],
     "jump":{"host":"gateway.example.org","port":22,"user":"jump","alias":"gateway-a","identity":"/keys/jump"}}
  ]
}
```

Channels are ordered. The first pair without known common dependencies
is preferred, otherwise the first usable channel. `connect` starts a new
interactive session; it never replays an interrupted command. `check` exits
0 if usable; `guard` requires two usable paths with disjoint declared
dependencies. `--exclude NAME` omits paths via that dependency before
probing. `--boot-id UUID` rejects an unexpected reboot. Different boot IDs
on different paths block selection. `guard` cannot discover the actual ISP,
shared switch, operator host or power supply. Declare dependencies honestly;
two names pointing to one gateway do not provide independent access.
The check never disarms a rollback. Confirm the expected change ID from a
new login only after verifying the actual network change.

For an operator-initiated **manual** site change, record the boot ID from
`guard` before applying it. Keep the local rollback armed while checking
traffic and policy. Then explicitly request:

```sh
anchormesh management confirm-site operator.json --boot-id "$BOOT" --id "$CHANGE"
```

This requires two fresh logins with disjoint dependencies to the same
expected boot. A third login over the reserve rechecks the boot ID and
runs `anchormesh site confirm --id` for that change only. The remote
account must already have that permission and use the default site state.
No retry on a lost acknowledgement: inspect `anchormesh site show`.
If no confirmation reaches the device, its existing timer owns rollback.
Do not use `--auto-confirm` for this workflow.

## Standalone use

`sh agent/install-management.sh` copies just the operator program to
`/usr/local/bin/anchormesh-management` (or stage into `--root DIR`).
It runs without the product tree, VPN, cluster or central monitoring.
Use the same arguments without the `management` subcommand.

For an optional reverse connection, one separate device profile per
receiver (not the operator key):

```json
{
  "receiver":{"host":"gateway.example.org","port":22,"user":"revtun","alias":"gateway-a","identity":"/keys/leg-a"},
  "known_hosts":"/keys/known_hosts",
  "listen":22001,
  "local_port":22
}
```

`anchormesh management render leg.json --platform systemd` prints a unit;
`--platform openwrt` prints a procd script. Install separately under a
unique name. The default requires `/usr/bin/ssh` (OpenSSH), access to
the configured files and an existing device SSH server on loopback.
Use a restricted receiver account with remote forwarding only, loopback
listeners, no shell and one permitted listener per key (see `revtun`
receiver in the core). The distinct jump account must be allowed to
reach the assigned loopback listener. No keys are embedded in the unit.
Do not remove the final independent channel when removing the VPN. Revoke
administrative access separately when retiring a device.

On OpenWrt with Dropbear, set `"client":"dbclient"` explicitly in the
device profile. Use a Dropbear key, `alias` identical to `host`, and
`"known_hosts":"/root/.ssh/known_hosts"`. Pin the receiver key before
starting the service (host, key type, base64 key, no trailing comment).
The operator tool still uses OpenSSH. A restricted key that can only
print a hostname does not qualify as a management login.

### Testing a shared WAN outage

`tests/management-wan-test.py` requires a disposable Linux container with
no network, SSH, `ip netns` mount support, WireGuard, nftables, Babel and
Python. Run only in a fresh container; the fixture owns its network namespaces
until the container exits. It uses separate operator keys, host key files and
reverse tunnels. Removing the first console's interface tests loss of its
network, not a physically separate backup console. An unconfirmed MTU change
must roll back locally before the branch WAN comes back. Both receivers still
share that WAN, so `guard` must refuse even after both SSH logins work again.

## По-русски

`check` проверяет новый вход, `guard` требует два пути без общих указанных
зависимостей, `connect` открывает сеанс по выбранному пути. Перечисляйте
в `domains` реальных общих посредников и провайдеров. `--exclude` исключает
их из выбора, не имитирует физическую аварию. `--boot-id` сверяет загрузку.
Доверие задаётся локально, по ключам SSH, отдельно от членства в сети.
`render` только печатает службу обратного SSH для systemd или OpenWrt.
Её запускает сама ОС, даже без VPN. Для Dropbear на OpenWrt укажите
`"client":"dbclient"`, `alias` равный `host`, ключ формата Dropbear и
`/root/.ssh/known_hosts` с проверенным ключом приёмника без комментария.
Для отдельной установки на пульте — `sh agent/install-management.sh`.
Ни одна команда модуля не подтверждает сетевые изменения автоматически.

## Anchor without the pulse board / Опора без доски пульса

The pulse board (witness-board) is optional. An anchor without it: `board` absent
or `null` in the node row, or the flag `--no-board` of `provision-anchor`,
`anchormesh up` and `install-anchor` (the board code is not needed on the admin
machine then). Such an anchor renders, applies and verifies the same way: the
filter keeps the board port closed, the eye and Gatus carry no board checks, the
eye writes no beat, `apply.sh` installs nothing of the board, and a later
`remove.sh` leaves the units and code of any other board installer alone. All
other planes — carrier, Babel, join service, door, filter, Gatus, eye, isolation —
are unchanged; `provision-anchor verify` / `anchormesh verify` stay green.
A row with `board` renders byte for byte as before; `board.managed_by` keeps its
meaning (the board is installed and maintained by its own installer).

По-русски: доска пульса необязательна. Без неё — `board` отсутствует или `null`
в строке узла, либо флаг `--no-board` у `provision-anchor`, `anchormesh up` и
`install-anchor` (код доски на админской машине не нужен). Рендер, apply и
verify проходят как обычно: порт доски в фильтре закрыт, проверок доски в глазе
и Gatus нет, удара на доску нет, `apply.sh` ничего не ставит, `remove.sh` чужую
доску не трогает. Остальные плоскости не меняются; verify остаётся зелёным.
Строка с `board` рендерится побайтно как раньше; `board.managed_by` — прежний
смысл (доску ставит и ведёт её собственный установщик).
