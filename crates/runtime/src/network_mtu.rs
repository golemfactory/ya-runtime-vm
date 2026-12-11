//! Interface MTUs chosen by the host.
//!
//! The runtime API's `CreateNetwork` carries no MTU, so the runtime picks one
//! per interface here. A future runtime-API field should override
//! [`guest_mtu`] at this point, limited by [`device_mtu`], which is fixed when
//! the VM starts.

use ya_runtime_sdk::runtime_api::server::NetworkInterface;

/// Guest-to-guest traffic over the yagna VPN. The largest IP packet that
/// yagna's VPN tunnel carries in one QUIC datagram once path MTU discovery
/// reached 1452 bytes. On a smaller path, yagna answers a larger packet with
/// an ICMP "fragmentation needed" or "packet too big" error and clamps the
/// TCP MSS, so the guest learns a path MTU per destination. At least IPv6's
/// minimum of 1280, so the VPN carries IPv6 too.
pub const VPN_MTU: u16 = 1397;

/// Ethernet frame limit of the exe-unit's INET stack: `DEFAULT_MAX_PACKET_SIZE`
/// (0xff00) in yagna's `exe-unit/src/network/inet.rs`, passed to smoltcp as
/// `max_transmission_unit`. For Ethernet, smoltcp includes the 14-byte header.
const INET_MAX_FRAME: u16 = 0xff00;
const ETHERNET_HEADER: u16 = 14;

/// Host-to-guest traffic that the exe-unit forwards to the internet. Use the
/// largest IP MTU whose frames its INET stack accepts: 65266. The C init's
/// 65521 would exceed it.
pub const INET_MTU: u16 = INET_MAX_FRAME - ETHERNET_HEADER;

/// Linux sizes virtio-net receive buffers for 1500 bytes unless the device
/// advertises more.
const ETHERNET_MTU: u16 = 1500;

/// MTU that the guest agent applies to the interface.
pub fn guest_mtu(iface: NetworkInterface) -> u16 {
    match iface {
        NetworkInterface::Vpn => VPN_MTU,
        NetworkInterface::Inet => INET_MTU,
    }
}

/// MTU advertised by the virtio-net device, which is also the interface's
/// maximum. Smaller guest MTUs keep the default device and receive buffers.
pub fn device_mtu(iface: NetworkInterface) -> u16 {
    guest_mtu(iface).max(ETHERNET_MTU)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_allow_the_guest_mtu() {
        assert_eq!(guest_mtu(NetworkInterface::Vpn), 1397);
        assert_eq!(device_mtu(NetworkInterface::Vpn), 1500);
        // Linux disables IPv6 on a link below 1280 bytes.
        assert!(u32::from(VPN_MTU) >= 1280);
        assert_eq!(guest_mtu(NetworkInterface::Inet), 65266);
        assert_eq!(device_mtu(NetworkInterface::Inet), 65266);
        // An INET frame must fit one UDP datagram of the exe-unit endpoint.
        assert!(usize::from(INET_MTU + ETHERNET_HEADER) <= 65507);
    }
}
