'''Module containing helper functions and utilities used by framebuilder'''

import socket
import re
import struct
import time
import shutil
import subprocess
import warnings
import framebuilder.errors as err
from pyroute2 import IPRoute
# CHANGED: 'pr2modules' only exists in pyroute2 0.6.x; newer releases ship the
# module as 'pyroute2.netlink.rtnl'. Try the current location first.
try:
    from pyroute2.netlink.rtnl import ndmsg
except ImportError:  # pragma: no cover - old pyroute2 versions
    from pr2modules.netlink.rtnl import ndmsg
try:
    from pyroute2 import NetlinkError
except ImportError:  # pragma: no cover
    from pyroute2.netlink.exceptions import NetlinkError

# CHANGED: constants for PACKET_AUXDATA (see create_socket / eth.receive)
SOL_PACKET = 263
PACKET_AUXDATA = 8
TP_STATUS_CSUMNOTREADY = 1 << 3
TP_STATUS_VLAN_VALID = 1 << 4
TP_STATUS_VLAN_TPID_VALID = 1 << 6

def to_bytes(value, num_bytes):
    '''
    Convert numeric values into n bytes with leading zeros

    :param value: Numeric Value
    :param num_bytes: Number of bytes
    '''
    # CHANGED: int.to_bytes() instead of the detour via a hex string (much
    # faster). Values that do not fit into num_bytes used to silently produce
    # longer byte strings (corrupting headers); now an exception is raised.
    try:
        return int(value).to_bytes(num_bytes, 'big')
    except (OverflowError, TypeError, ValueError) as ex:
        raise err.InvalidHeaderValueException(
                '{!r} does not fit into {} byte(s)'.format(value, num_bytes)
                ) from ex


def get_value_at(b_obj, length=1, offset=0):
    '''
    Return a numeric value represented by length bytes at offset position in
    bytes object or bytearray

    :param b_obj: Byte object
    :param length: Number of bytes to read (Default value = 1)
    :param offset: Start posistion (Default value = 0)
    '''
    # CHANGED: int.from_bytes() instead of a Python loop. As before, an
    # IndexError is raised if b_obj is too short.
    chunk = b_obj[offset:offset+length]
    if len(chunk) < length:
        raise IndexError('need {} bytes at offset {}, got {}'.format(
            length, offset, len(chunk)))
    return int.from_bytes(chunk, 'big')


def set_bytes_at(b_obj, b_data, offset=0):
    '''
    Overwrites bytes object or bytearray b_data with bytes object or bytearray
    b_obj at offset (starting from 0) and returns b_obj as bytes

    :param b_obj: Target object
    :param b_data: Data
    :param offset: Position (Default value = 0)
    '''
    # CHANGED: plain slice assignment instead of struct.pack_into (same
    # result, one copy less). Writing beyond the end still raises an error.
    if offset < 0 or offset + len(b_data) > len(b_obj):
        raise IndexError('data does not fit into target object')
    b_obj = bytearray(b_obj)
    b_obj[offset:offset+len(b_data)] = b_data
    return bytes(b_obj)


def get_bytes_at(b_obj, length=1, offset=0):
    '''
    Return length bytes read from bytes object or bytearray

    :param b_obj: Bytes object
    :param length: Number of bytes to read (Default value = 1)
    :param offset: Start position (Default value = 0)
    '''
    return b_obj[offset:offset+length]


def print_pkg_data_ascii(pkgdata, bytes_per_row=32):
    '''
    Print binary data as table of printable characters
    '''
    _print_pkg_data(pkgdata, 'ascii', bytes_per_row=bytes_per_row)


def print_pkg_data_hex(pkgdata, bytes_per_row=32):
    '''
    Print binary data as table of hex values
    '''
    _print_pkg_data(pkgdata, 'hex', bytes_per_row=bytes_per_row)


def _print_pkg_data(pkgdata, mode, bytes_per_row):
    '''
    Print binary data as table
    '''
    bytes_cnt = 0
    data = struct.unpack('!%dc' % len(pkgdata), pkgdata)
    line_str = '+--' if mode == 'hex' else '+-'

    if len(pkgdata) < bytes_per_row:
        print('+--------' + line_str * len(pkgdata) + '+')
    else:
        print('+--------' + line_str * bytes_per_row + '+')

    for byte in data:
        chars = ' '
        if mode == 'hex':
            chars = byte.hex()
        elif mode == 'ascii':
            if byte.decode('latin_1').isprintable():
                chars = byte.decode('latin_1')
        if bytes_cnt == 0:
            print('| 0x0000 |', end = '')
        bytes_cnt += 1
        if bytes_cnt % bytes_per_row != 0:
            print(chars, end = '|')
        else:
            print(chars, end = '|\n')
            if bytes_cnt != len(data):
                print('|        ' + line_str * bytes_per_row + '+')
                print('| 0x%s |' % format((bytes_cnt // bytes_per_row) * \
                        bytes_per_row, '04x'), end = '')
            else:
                print('+--------' + line_str * bytes_per_row + '+')

    if bytes_cnt % bytes_per_row != 0:
        print('\n+--------', end = '')
        print(line_str * (bytes_cnt % bytes_per_row) + '+')


def create_socket(interface, proto_id=3, blocking=1, timeout_sec=3.0):
    '''
    Create and return a packet socket

    For reasonable values of proto_id see linux/if_ether.h, e.g.

    #define ETH_P_802_3     0x0001          /* Dummy type for 802.3 frames  */
    #define ETH_P_AX25      0x0002          /* Dummy protocol id for AX.25  */
    #define ETH_P_ALL       0x0003          /* Every packet (be careful!!!) */
    #define ETH_P_802_2     0x0004          /* 802.2 frames                 */
    #define ETH_P_SNAP      0x0005          /* Internal only                */

    :param interface: <string> Network interface to bind to
    :param proto_id: <int> Protocol id (Default value = 3)
    :param blocking: <int> Determines if the socket is blocking
                     0 = non-blocking
                     1 = blocking (default)
                     2 = timeout
                     other values lead to system default behavior
    :param timeout_sec: <float> Default timeout for blocking == 2
    '''
    # CHANGED: clear error message on systems without AF_PACKET (non-Linux)
    if not hasattr(socket, 'AF_PACKET'):
        raise err.SocketCreationException(
                'AF_PACKET sockets are not supported on this platform')
    try:
        packet_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        if blocking == 1:
            packet_socket.settimeout(None)
        if blocking == 0:
            packet_socket.settimeout(0.0)
        if blocking == 2:
            packet_socket.settimeout(timeout_sec)
    except OSError as create_ex:
        # CHANGED: ex.args[1] does not exist for every OSError (IndexError)
        raise err.SocketCreationException(
                create_ex.strerror or str(create_ex)) from create_ex
    try:
        packet_socket.bind((interface, proto_id))
    except OSError as bind_ex:
        packet_socket.close()
        raise err.SocketBindException(
                bind_ex.strerror or str(bind_ex)) from bind_ex
    # CHANGED: request PACKET_AUXDATA. The kernel then tells us for every
    # received frame whether its checksum has not been calculated yet
    # (checksum offloading, e.g. on veth or virtio devices) and whether a
    # VLAN tag has been stripped by the NIC. Not fatal if unsupported.
    try:
        packet_socket.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
    except OSError:
        pass
    return packet_socket


def calc_chksum(data):
    '''
    Checksum algorithm used by IPv4, ICMP, UDP, TCP

    The checksum is the 16-bit ones's complement of the one's complement sum of
    the message. For computing the checksum , the checksum field should be zero.

    Example with 4 bytes of data

     -- Sender --                  -- Receiver --
     data:                         data:
           0011 0110 1101 0010 --->      0011 0110 1101 0010
           1010 0101 1111 0101 --->      1010 0101 1111 0101
     checksum:                     checksum:
           1100 1001 0010 1101  +->      0010 0011 0011 1000
         + 0101 1010 0000 1010  |  sum of 1s complements has to be 0xffff:
     = 1 + 0010 0011 0011 0111  |        1100 1001 0010 1101
     =     0010 0011 0011 1000 -+      + 0101 1010 0000 1010
           ===================         + 1101 1100 1100 0111
                                   = 1 + 1111 1111 1111 1110
                                   =     1111 1111 1111 1111 -> correct
                                         ===================

    :param data:
    :returns: Numeric value of the calculated checksum
    '''
    # CHANGED: The former implementation looped over every 16 bit word in
    # Python (~750 iterations per full sized segment), which was one of the
    # main CPU bottlenecks. The one's complement sum of 16 bit words is
    # congruent to the big integer value of the data modulo 0xffff (because
    # 2**16 = 1 mod 0xffff), so the sum can be computed in C by int.from_bytes()
    # and a single modulo operation. The result is bit-identical to the old
    # loop (sum of the one's complements of all words with end around carry):
    #   - 0      if all words are 0xffff (or there is no data)
    #   - 0xffff if the sum is "negative zero"
    # Odd length data is now padded with a zero byte as required by RFC 1071
    # (the old code silently ignored the last byte).
    if len(data) % 2:
        data = bytes(data) + b'\x00'
    if len(data) == 0 or data.count(0xff) == len(data):
        return 0
    chksum = (-int.from_bytes(data, 'big')) % 0xffff
    return chksum if chksum != 0 else 0xffff


def is_valid_mac_address(mac):
    '''
    Check if string mac contains a valid MAC address, either with or without
    colons
    :param mac: String containing a MAC address
    '''
    if mac is None:
        return False
    is_valid = bool(re.fullmatch('([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}', mac))
    if not is_valid:
        is_valid = bool(re.fullmatch('([0-9A-Fa-f]{2}){6}', mac))
    return is_valid


def format_mac_addr(mac):
    '''
    Check if mac has colons and make sure that bytes are divided by colons
    '''
    mac = mac.replace(':', '')
    return ':'.join(mac[0+x*2:2+x*2] for x in range(6))


def is_valid_ipv4_address(ip_addr):
    '''
    Check if string ip is a valid IP v 4 address
    :param ip: IP address in dotted decimal notation
    '''
    if not isinstance(ip_addr, str):
        return False
    # CHANGED: int() raised an uncaught ValueError for non-numeric parts
    # (e.g. 'a.b.c.d'); non-ASCII digits are rejected as well now.
    parts = ip_addr.split('.')
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isascii() or not part.isdigit():
            return False
        if str(int(part)) != part or int(part) > 255:
            return False
    return True


def ipv4_addr_encode(ip_addr):
    '''
    Return IPv4 address as a hex string

    :param ip: IPv4 address string in dotted decimal notation
    '''
    return format(struct.unpack('!I', socket.inet_aton(ip_addr))[0], '08x')


def _iptables(action, in_iface, ip_addr, port, proto, direction):
    '''
    CHANGED: common helper for the four (un)hide functions below.

    The former implementation built a shell command via str.format() and ran
    it with os.system(). That allowed shell injection through the interface
    name or addresses, ignored the exit status (e.g. missing root privileges)
    and produced invalid rules if port was None. Now subprocess.run() is
    called with an argument list and failures are reported as warnings.

    :param action: '-A' (append) or '-D' (delete)
    :param direction: 's' for source (remote) or 'd' for destination (local)
    :returns: True if the iptables call succeeded, otherwise False
    '''
    if proto not in ['tcp', 'udp', 'icmp']:
        proto = 'all'
    if in_iface is None or ip_addr is None:
        return False
    iptables = shutil.which('iptables')
    if iptables is None:
        warnings.warn('iptables not found - the kernel may interfere with '
                      'this connection (e.g. by sending RST segments)')
        return False
    cmd = [iptables, action, 'INPUT', '-i', str(in_iface), '-p', proto,
           '-' + direction, str(ip_addr)]
    if proto in ['tcp', 'udp']:
        if port is None:
            return False
        cmd += ['--{}port'.format(direction), str(int(port))]
    cmd += ['-j', 'DROP']
    try:
        result = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, check=False,
                                timeout=10)
    except (OSError, subprocess.SubprocessError) as ex:
        warnings.warn('iptables failed: {}'.format(ex))
        return False
    if result.returncode != 0:
        # deleting a non-existing rule is not worth a warning
        if action != '-D':
            warnings.warn('iptables failed: {}'.format(
                result.stderr.decode(errors='replace').strip()))
        return False
    return True


def hide_from_kernel(in_iface, remote_ip, remote_port, proto='tcp'):
    '''
    Block all incoming packets for this connection on interface in order to
    prevent the kernel from interfering with this connection.

    Attention: Make sure to unhide the port again and be aware that this can
               interfer with other services!
    :param in_iface: <str> inbound interface
    :param remote_ip: <str> IP adress of the remote host
    :param remote_port: <int> remote port
    :param proto: <str> protocol (tcp, udp, icmp or all)
    :returns: <bool> True if the rule was added
    '''
    return _iptables('-A', in_iface, remote_ip, remote_port, proto, 's')


def unhide_from_kernel(in_iface, remote_ip, remote_port, proto='tcp', delay=0):
    '''
    Removes the iptable rule that was created by hide_from_kernel. As there
    still might be incoming packets (e.g. ACKs), it is reasonable to wait some
    time before removing the rule.
    :param in_iface: <str> inbound interface
    :param remote_ip: <str> IP adress of the remote host
    :param remote_port: <int> remote port
    :param proto: <str> protocol (tcp, udp, icmp or all)
    :param delay: <float> delay before removing the rule in seconds
    :returns: <bool> True if the rule was removed
    '''
    if delay > 0:
        time.sleep(delay)
    return _iptables('-D', in_iface, remote_ip, remote_port, proto, 's')


def hide_from_krnl_in(in_iface, local_ip, local_port, proto='tcp'):
    '''
    Block all incoming packets for this connection on interface in order to
    prevent the kernel from interfering with this connection.

    Attention: Make sure to unhide the port again and be aware that this can
               interfer with other services!
    :param in_iface: <str> inbound interface
    :param local_ip: <str> local IP adress
    :param local_port: <int> local port
    :param proto: <str> protocol (tcp, udp, icmp or all)
    :returns: <bool> True if the rule was added
    '''
    return _iptables('-A', in_iface, local_ip, local_port, proto, 'd')


def unhide_from_krnl_in(in_iface, local_ip, local_port, proto='tcp', delay=0):
    '''
    Removes the iptable rule that was created by hide_from_kernel. As there
    still might be incoming packets (e.g. ACKs), it is reasonable to wait some
    time before removing the rule.
    :param in_iface: <str> inbound interface
    :param local_ip: <str> local IP adress
    :param local_port: <int> local port
    :param proto: <str> protocol (tcp, udp, icmp or all)
    :param delay: <float> delay before removing the rule in seconds
    :returns: <bool> True if the rule was removed
    '''
    if delay > 0:
        time.sleep(delay)
    return _iptables('-D', in_iface, local_ip, local_port, proto, 'd')


def get_route(dst_ip_addr):
    '''
    Return information on selected route for dst_ip_addr
    '''
    # CHANGED: only catch netlink/lookup errors instead of every exception
    try:
        with IPRoute() as ip:
            return ip.route('get', dst=dst_ip_addr)[0]
    except (NetlinkError, IndexError, OSError, ValueError):
        return None


def get_route_if_name(dst_ip):
    '''
    Return outgoing interface name for destination address dst_ip
    '''
    route = get_route(dst_ip)
    if route is not None:
        # CHANGED: handle failing link lookups
        try:
            with IPRoute() as ip:
                link = ip.link('get', index=route.get_attr('RTA_OIF'))[0]
                return link.get_attr('IFLA_IFNAME')
        except (NetlinkError, IndexError, OSError):
            pass
    raise err.DestinationUnreachableException(dst_ip)


def get_route_gateway(dst_ip):
    '''
    Return gateway IP address for destination address dst_ip
    '''
    route = get_route(dst_ip)
    if route is not None:
        return route.get_attr('RTA_GATEWAY')
    raise err.DestinationUnreachableException(dst_ip)


def get_ifattr(ifname, attr):
    '''
    Return attribute attr (e.g. 'address', 'mtu') of an interface or None

    CHANGED: NDB() starts a background thread and an SQLite database on every
    call, which took several hundred milliseconds. A single RTM_GETLINK
    request via IPRoute returns the same information much faster. The
    attribute names are mapped to netlink names ('mtu' -> 'IFLA_MTU').
    '''
    try:
        with IPRoute() as ip:
            idx = ip.link_lookup(ifname=ifname)
            if not idx:
                return None
            link = ip.link('get', index=idx[0])[0]
            return link.get_attr('IFLA_' + attr.upper())
    except (NetlinkError, IndexError, OSError):
        return None


def get_mac_addr(ifname):
    '''
    Return hardware address of an interface
    '''
    return get_ifattr(ifname, 'address')


def get_mtu(ifname):
    '''
    Return MTU of an interface
    '''
    return get_ifattr(ifname, 'mtu')


def get_interface_by_address(ip_address):
    '''
    Look up local IP addresses and return interface name if given IP
    address is found
    '''
    try:
        with IPRoute() as ip:
            addr_info = ip.get_addr(address=ip_address)[0]
            if_index = addr_info['index']
            return ip.get_links(if_index)[0].get_attr('IFLA_IFNAME')
    # CHANGED: netlink errors are handled as well
    except (IndexError, NetlinkError, OSError):
        return None


def get_local_IP_addresses(family=None):
    '''
    Return all local IP addresses as dictionary
    {
        'if_1': [addr1, addr2, ..., addr n],
        'if_2': [addr1, addr2, ..., addr n],
        ...
        'if_n': [addr1, addr2, ..., addr n],
    }
    :param family: address family (optional, 4=IPv4, 6=IPv6)
    '''
    result = {}
    with IPRoute() as ip:
        if family == 6:
            if_addr = ip.get_addr(family=10)
        elif family == 4:
            if_addr = ip.get_addr(family=2)
        else:
            if_addr = ip.get_addr()
        # CHANGED: resolve all interface names with one netlink request
        # instead of one request per address
        if_names = {link['index']: link.get_attr('IFLA_IFNAME')
                    for link in ip.get_links()}
        for if_data in if_addr:
            if_name = if_names.get(if_data['index'])
            if if_name is None:
                continue
            result.setdefault(if_name, []).append(
                    if_data.get_attr('IFA_ADDRESS'))
    return result


def get_if_ipv4_addr(ifname):
    '''
    Return the first IPv4 address of an interface

    :param ifname: interface name
    '''
    if_data = get_local_IP_addresses(family=4)
    result = if_data.get(ifname, None)
    if result is None:
        return None
    if len(result) == 0:
        return None
    return result[0]


def get_mac_for_dst_ip(ip_addr):
    '''
    Query neighbor cache for destination MAC address
    '''
    local_if = get_interface_by_address(ip_addr)
    if local_if is not None:
        return get_mac_addr(local_if)
    rt_info = get_route(ip_addr)
    if rt_info is None:
        raise err.FailedMACQueryException(ip_addr)
    gateway = rt_info.get_attr('RTA_GATEWAY')
    # check if there is a gateway and query neighbor cache for MAC address
    # if not query neighbor cache for destination IP address directly
    lookup_ip = gateway if gateway is not None else ip_addr
    # CHANGED: skip entries without link layer address (e.g. state FAILED or
    # INCOMPLETE) instead of returning None
    with IPRoute() as ip:
        for n_entry in ip.get_neighbours():
            if n_entry.get_attr('NDA_DST') == lookup_ip:
                lladdr = n_entry.get_attr('NDA_LLADDR')
                if lladdr is not None:
                    return lladdr
    raise err.FailedMACQueryException(ip_addr)


def set_neigh(if_name, ip_addr, mac_addr='00:00:00:00:00:00', state='failed'):
    '''
    Set or add a neighbour cache entry

    :param if_name: interface name
    :param ip_addr: target IP address
    :param mac_addr: MAC address
    '''
    if state not in ndmsg.states:
        raise ValueError('invalid neighbour state: {}'.format(state))
    with IPRoute() as ip:
        # CHANGED: clear error instead of an IndexError for unknown devices
        idx = ip.link_lookup(ifname=if_name)
        if not idx:
            raise err.InvalidInterfaceException(if_name)
        idx = idx[0]
        ip.neigh('set',
                 dst=ip_addr,
                 lladdr=mac_addr,
                 ifindex=idx,
                 state=ndmsg.states[state])


def print_rgb(string, rgb=(255, 255, 255), bold=False, end=None):
    '''
    Print a string in given color
    :param string: <str> string to print out
    :param rgb: (<int>, <int>, <int>) tuple of rgb values
    :param bold: <bool> bold font (default is False)
    :param end: <str> end line with this string instead of line break
    '''
    if bold:
        f_str = '\033[1;38;2;{};{};{}m{}\033[0m'
    else:
        f_str = '\033[38;2;{};{};{}m{}\033[0m'

    if end is None:
        print(f_str.format(rgb[0], rgb[1], rgb[2], string))
    else:
        print(f_str.format(rgb[0], rgb[1], rgb[2], string), end=end)


def get_rfc793_isn():
    '''
    Return a new 32 bit initial TCP segment number based on the insecure
    (but simple) RFC793 timer method
    '''
    # CHANGED: integer division; '// 1e3' produced a float and lost precision
    return ((time.time_ns() // 1000) >> 2) & 0xffffffff


def tcp_sn_lt(val1, val2):
    '''
    Is TCP sequence number val1 lower than val2 according to RFC 1982?
    :param val1: first sequence number
    :param val2: second sequence number
    '''
    # CHANGED: equivalent single modulo comparison; also correct for values
    # that have not been wrapped to 32 bits by the caller (e.g. RCV.NXT +
    # RCV.WND), which the old implementation compared incorrectly.
    return 0 < ((val2 - val1) & 0xffffffff) < 0x80000000


def tcp_sn_gt(val1, val2):
    '''
    Is TCP sequence number val1 greater than val2 according to RFC 1982?
    :param val1: first sequence number
    :param val2: second sequence number
    '''
    # CHANGED: see tcp_sn_lt()
    return 0 < ((val1 - val2) & 0xffffffff) < 0x80000000


def get_local_tcp_port():
    '''
    Return an available TCP client port
    '''
    # CHANGED: bind() to port 0 lets the OS choose a free ephemeral port; the
    # former connect() to port 0 always failed and swallowed the exception.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('', 0))
        return sock.getsockname()[1]


def mod32(value: int):
    '''
    Wrap around if value is greater that 2 ** 32 - 1
    '''
    return value % 2 ** 32
