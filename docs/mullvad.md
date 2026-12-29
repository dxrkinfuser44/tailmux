# With the Mullvad VPN app (Linux)

Turn the official [Mullvad app](https://mullvad.net/download) on and tailmux
sends its Tailscale traffic through Mullvad's tunnel. Turn it off and the
traffic goes direct. Nothing to log in to: the app keeps your account,
relays, obfuscation methods, DAITA, multihop and kill switch, and tailmux
uses no extra Mullvad device.

This is not the same as Tailscale's [Mullvad exit nodes](exit-nodes.md),
which are bought through Tailscale.

## With the official Tailscale client

Both can run at once, inside Mullvad or not. While the tailmux service is
running it:

- routes the official client's tailnet through its own interface, ahead of
  Mullvad's catch-all, and lets it past Mullvad's firewall. Without this the
  official client can't even log in while Mullvad is connected.
- adds one `iptables` rule to the official client's `ts-input` chain, which
  otherwise drops replies from tailmux's tailnets.

Stop the service and Mullvad blocks the official client again. If two
tailnets give a device the same `100.x` address, reach tailmux's by name.
Tailscale and Mullvad both manage DNS; if names stop resolving, try
`sudo tailscale set --accept-dns=false`.

## Try it on Fedora

No release includes this yet, so it builds the `mullvad-wrap` branch from
source. One script installs the build tools, builds the app, offers to install
Mullvad and starts the service:

```sh
git clone -b mullvad-wrap https://github.com/dxrkinfuser44/tailmux
cd tailmux
./scripts/install-fedora.sh
```

It then opens the app: press **Log in…** for each tailnet. To update, run
`git pull && ./scripts/install-fedora.sh`; your config and logins are kept.
Add tailnets in the app, not with `tailmux setup`, which edits a file the
service doesn't read.

It has only been tested against a replica of Mullvad's rules, so check:

1. With Mullvad connected, `tailmux status` says Mullvad is on.
2. You can SSH to another tailnet device, with and without an exit node.
3. After disconnecting and reconnecting Mullvad, both still work.

If a check fails, collect this output for the bug report. It can include
device names and IP addresses, so look it over before posting it publicly.

```sh
tailmux status
ip rule
sudo nft list tables
```

## What happens

| Mullvad | Tailscale traffic |
|---|---|
| Off | Direct, as without this feature |
| Connecting or blocking | Rejected by Mullvad's firewall |
| Connected | Through the Mullvad tunnel |

In TUN mode (root) tailmux also lets apps reach the TUN despite the kill
switch, so MagicDNS, tailnet addresses, subnet routes and exit nodes keep
working. With an exit node selected, traffic goes through Mullvad to the
exit node, and leaves from there.

tailmux checks every second. It adds `ip rule` entries tagged
`protocol 199` and an nftables table, `inet tailmux_mullvad`, and removes
both when Mullvad turns off or tailmux stops. `tailmux status` shows the
state. To switch the feature off, set `"mullvad_wrap": false`.

## Things to expect

- **More relaying.** Mullvad does not forward incoming connections, and
  peers on your LAN are reached through the tunnel too, so more connections
  may go through DERP relays and be slower.
- **Local network sharing.** If you allow it in the Mullvad app, its firewall
  permits LAN traffic outside the tunnel, including during a reconnect. A
  subnet router for your LAN needs it on.
- **Lockdown mode** blocks Tailscale while Mullvad is disconnected.
- **The official `tailscaled`**, if it runs as well, marks its packets the
  same way, so these rules apply to it too.
- **Without root** (proxy mode) there are no rules to add: tailmux just lets
  its sockets follow the system's routing.
- **Split tunneling** the tailmux process in the Mullvad app takes it out of
  the tunnel.

## SSH server, subnet router, exit node

Set them per tailnet in the config:

```json
{
  "tailnets": [
    {
      "name": "home",
      "ssh": true,
      "advertise_routes": ["192.168.1.0/24"],
      "advertise_exit_node": true
    }
  ]
}
```

As with Tailscale itself, an admin approves routes and exit nodes in the
admin console, and the tailnet's SSH policy decides who can log in. The SSH
server needs tailmux to run as root to log in as other users. Traffic this
machine forwards for others also goes out through Mullvad while it is on.
None of these can be combined with `shields_up`.

SSH and routes can only be turned on in the config file. The local API,
which any user on this machine can call, refuses them, so
`tailmux cli set --ssh` does too. Restart tailmux after editing the file.

## Testing

The routing and firewall rules are tested against a replica of the app's, in
a throwaway network namespace:

```sh
go test -c -o /tmp/m.test ./internal/mullvad &&
sudo unshare -n env TAILMUX_NETNS_TEST=1 /tmp/m.test -test.v
```
