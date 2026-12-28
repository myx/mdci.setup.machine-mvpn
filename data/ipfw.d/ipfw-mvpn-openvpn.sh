#!/bin/sh
# sourced by the host firewall script, which sets fwcmd. Rules stand only where the install wrote the protocol settings.
if [ -s /usr/local/etc/mvpn/openvpn.conf ] ; then
	. /usr/local/etc/mvpn/openvpn.conf
	${fwcmd} add 313 allow ip6 from any to "$mvpnOpenvpnUdpPoolIpv6"
	${fwcmd} add 314 allow ip6 from any to "$mvpnOpenvpnTcpPoolIpv6"
	${fwcmd} add 509 allow udp from any to me "$mvpnOpenvpnUdpPort" keep-state
	${fwcmd} add 510 allow tcp from any to me "$mvpnOpenvpnTcpPort" keep-state
fi
