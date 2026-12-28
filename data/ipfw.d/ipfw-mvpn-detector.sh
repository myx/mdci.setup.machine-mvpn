#!/bin/sh
# sourced by the firewall script of the machine, which sets fwcmd and mvpnWanInterface. Rules stand only where the install marked the detector installed.
# Each installed protocol has its pool copied to the divert socket suricata reads, and the copy suricata sends back dropped.
if [ -s /usr/local/etc/mvpn/detector.conf ] ; then
	if [ -s /usr/local/etc/mvpn/ike.conf ] ; then
		. /usr/local/etc/mvpn/ike.conf
		${fwcmd} add 91 tee 4700 ip from "$mvpnIkePoolIpv4" to any in recv enc0
		${fwcmd} add 94 tee 4700 ip from "$mvpnIkePoolIpv4" to any in recv "$mvpnWanInterface"
		${fwcmd} add 95 deny ip from "$mvpnIkePoolIpv4" to any diverted-loopback
	fi
	if [ -s /usr/local/etc/mvpn/wireguard.conf ] ; then
		. /usr/local/etc/mvpn/wireguard.conf
		${fwcmd} add 92 tee 4700 ip from "$mvpnWireguardPoolIpv4" to any in recv wg0
		${fwcmd} add 96 deny ip from "$mvpnWireguardPoolIpv4" to any diverted-loopback
	fi
	if [ -s /usr/local/etc/mvpn/amneziawg.conf ] ; then
		. /usr/local/etc/mvpn/amneziawg.conf
		${fwcmd} add 93 tee 4700 ip from "$mvpnAmneziawgPoolIpv4" to any in recv awg0
		${fwcmd} add 97 deny ip from "$mvpnAmneziawgPoolIpv4" to any diverted-loopback
	fi
	if [ -s /usr/local/etc/mvpn/openvpn.conf ] ; then
		. /usr/local/etc/mvpn/openvpn.conf
		${fwcmd} add 98 tee 4700 ip from "$mvpnOpenvpnUdpPoolIpv4" to any in recv "tun*"
		${fwcmd} add 98 tee 4700 ip from "$mvpnOpenvpnTcpPoolIpv4" to any in recv "tun*"
		${fwcmd} add 98 deny ip from "$mvpnOpenvpnUdpPoolIpv4" to any diverted-loopback
		${fwcmd} add 98 deny ip from "$mvpnOpenvpnTcpPoolIpv4" to any diverted-loopback
	fi
	${fwcmd} add 99 count ip from any to any via enc0
fi
