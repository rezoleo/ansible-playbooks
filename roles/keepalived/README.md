# keepalived

Keepalived allows the DNS to remain reachable even if the server fails. It enables high availability between two or more DNS servers that share an IP address.


## How it works

A DNS server (referred to as the "master") holds a virtual IP address (VIP), which it shares with other DNS servers (they communicate directly with one another via unicast). If the master fails, the virtual IP address is transferred to another DNS server (a script monitors called health check whether the service is responding).

## What you must set

```yaml
keepalived_peer_group: dns_resolvers   # inventory group with all the servers
keepalived_vips:
  - vip: 10.12.0.53/24                 # the shared address
    master: Joe                       # must match the inventory hostname
    router_id: 53                      # unique per VIP on the network
```

Each host also needs `ansible_host` in the inventory.

## VRRP password

DNS servers identify themselves through the VRRP password. This password is stored in Vault if it's already defined, otherwise, it's automatically generated (if it can't be found in Vault) and then stored in Vault. You just need to have access to Vault :

```sh
just vault
# Or if you use SSO :
just vault-sso
```

## What you can change

| Variable | Default | What it does |
|---|---|---|
| `keepalived_interface` | `eth0` | Interface that carries the VIP |
| `keepalived_priority_master` | `150` | Priority of the master |
| `keepalived_priority_backup` | `100` | Priority of the backups |
| `keepalived_advert_int` | `1` | Seconds between "I'm alive" messages |
| `keepalived_check_script` | empty | Script content. Leave empty for no health check |
| `keepalived_check_interval` | `2` | Seconds between checks |
| `keepalived_check_fall` | `2` | Failed checks before giving up the VIP |
| `keepalived_check_rise` | `2` | Good checks before taking it back |

## Health check example

```yaml
keepalived_check_script: |
  #!/bin/sh
  dig +time=1 +tries=1 @127.0.0.1 . NS > /dev/null
```
