#!/usr/bin/env bash
# Builds and sets up everything on Fedora in one go: build tools, the CLI
# and desktop app, optionally the Mullvad app, and the tailmux service.
# Run it as yourself from a checkout; it asks for sudo when it needs it.
# Running it again updates an existing install.
set -euo pipefail

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -ne 0 ] || die "run this as yourself, not with sudo"
command -v dnf >/dev/null || die "this script is for Fedora (dnf not found)"
cd "$(dirname "$(readlink -f "$0")")/.."

user_config="${XDG_CONFIG_HOME:-$HOME/.config}/tailmux/config.json"
system_config=/etc/tailmux/config.json

say "Installing build tools and libraries"
sudo dnf install -y git make gcc golang cargo rust nodejs npm \
	webkit2gtk4.1-devel libappindicator-gtk3-devel librsvg2-devel \
	libxdo-devel openssl-devel polkit iproute nftables iptables-nft
command -v pnpm >/dev/null || sudo npm install -g pnpm@10

say "Building (the first build takes several minutes)"
make desktop
sudo make install-desktop

if ! command -v mullvad >/dev/null; then
	read -rp "Install the Mullvad VPN app too? [y/N] " answer || answer=
	if [[ $answer == [yY]* ]]; then
		sudo dnf config-manager addrepo --overwrite \
			--from-repofile=https://repository.mullvad.net/rpm/stable/mullvad.repo
		sudo dnf install -y mullvad-vpn
	fi
fi

# The service needs at least one tailnet. An existing config is kept.
if [ ! -e "$system_config" ] && [ ! -e "$user_config" ]; then
	say "Name your tailnets"
	echo "Short names, separated by spaces, for example: personal work"
	read -rp "Tailnets [personal]: " -a names || names=()
	[ "${#names[@]}" -gt 0 ] || names=(personal)
	list=
	for name in "${names[@]}"; do
		[[ $name =~ ^[a-z0-9-]+$ ]] || die "'$name': use lower-case letters, digits and dashes"
		list+="${list:+, }{\"name\": \"$name\"}"
	done
	mkdir -p "$(dirname "$user_config")"
	printf '{\n  "direct": true,\n  "tailnets": [%s],\n  "tun": {"enabled": true}\n}\n' "$list" >"$user_config"
fi

say "Starting the service"
sudo tailmux service install
for _ in $(seq 30); do
	curl -fsS --noproxy '127.0.0.1' http://127.0.0.1:1056/status >/dev/null 2>&1 && break
	sleep 1
done
curl -fsS --noproxy '127.0.0.1' http://127.0.0.1:1056/status >/dev/null 2>&1 ||
	die "the service isn't answering; see: journalctl -u tailmux -n 50"

if [[ ${XDG_CURRENT_DESKTOP:-} == *GNOME* ]]; then
	say "Adding tray icon support to GNOME"
	sudo dnf install -y gnome-shell-extension-appindicator
	gnome-extensions enable appindicatorsupport@rgcjonas.gmail.com 2>/dev/null ||
		echo "Log out and back in, then run: gnome-extensions enable appindicatorsupport@rgcjonas.gmail.com"
fi

say "Done"
echo "In the tailmux window, press 'Log in…' for each tailnet that needs it."
if command -v mullvad >/dev/null; then
	echo "Log in to the Mullvad app as usual and connect; tailmux follows it."
fi
if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
	setsid -f tailmux-desktop >/dev/null 2>&1
fi
