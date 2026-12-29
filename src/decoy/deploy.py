"""Turns a world into network configuration for the gateway machine."""
import ipaddress

from world.seed import stream


def addresses(world, secret: bytes, subnet: str, taken: set[str]) -> dict[str, str]:
    """ip -> host id, scattered over the whole subnet so position says nothing."""
    net = ipaddress.ip_network(subnet)
    out = {}
    for host in world.hosts:
        rng = stream(secret, "address", int(host.id[1:]))
        while True:
            ip = str(net[rng.randrange(2, net.num_addresses - 1)])
            if ip not in out and ip not in taken:
                break
        out[ip] = host.id
    return out


def _mac(secret, host_id):
    rng = stream(secret, "mac", int(host_id[1:]))
    # The vendor prefix Proxmox gives real VMs, so decoys match their neighbours.
    return "bc:24:11:" + ":".join(f"{rng.randrange(256):02x}" for _ in range(3))


def interfaces(addresses: dict[str, str], secret: bytes, parent: str, prefix: int) -> str:
    """One macvlan per decoy: a shared hardware address would give every decoy away at once."""
    lines = ["set -e",
             "sysctl -qw net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2",
             "ip -batch - <<END"]  # one process for all of them: thousands come up in seconds
    for i, (ip, host_id) in enumerate(addresses.items()):
        lines += [f"link add d{i} link {parent} address {_mac(secret, host_id)} "
                  f"type macvlan mode bridge",
                  f"addr add {ip}/{prefix} dev d{i} noprefixroute",
                  f"link set d{i} up"]
    return "\n".join([*lines, "END"]) + "\n"


def firewall(world, addresses: dict[str, str]) -> str:
    """Refuse every (address, port) the world does not offer."""
    ip_of = {host_id: ip for ip, host_id in addresses.items()}
    open_ports = sorted(f"{ip_of[s.host_id]} . {s.port}" for s in world.services)
    every = ", ".join(sorted(addresses))
    return f"""table inet filter {{
  set open {{ type ipv4_addr . inet_service; elements = {{ {", ".join(open_ports)} }} }}
  chain input {{
    type filter hook input priority 0; policy accept;
    ip daddr . tcp dport @open accept
    ip daddr {{ {every} }} meta l4proto tcp reject with tcp reset
  }}
}}
"""
