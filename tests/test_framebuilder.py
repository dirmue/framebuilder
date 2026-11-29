'''
Unit tests for framebuilder (no root privileges or network access required)

Run with:  python3 -m unittest discover -s tests
'''

import os
import struct
import unittest
from unittest import mock

from framebuilder import tools, tcp, ipv4, udp, icmpv4, eth, errors as err


def ref_chksum(data):
    '''Straightforward reference implementation of the former checksum loop'''
    count = len(data) // 2
    chksum = 0
    for word in struct.unpack('!%dH' % count, data[:count * 2]):
        chksum += 0xffff - word
        if chksum > 0xffff:
            chksum = (chksum & 0xffff) + (chksum >> 16)
    return chksum


class ToolsTest(unittest.TestCase):

    def test_checksum_matches_reference(self):
        cases = [b'', b'\x00\x00', b'\xff\xff' * 7, b'\x00' * 10]
        cases += [os.urandom(2 * n) for n in range(0, 800, 7)]
        for data in cases:
            self.assertEqual(tools.calc_chksum(data), ref_chksum(data))

    def test_checksum_pads_odd_length(self):
        self.assertEqual(tools.calc_chksum(b'\x12\x34\x56'),
                         tools.calc_chksum(b'\x12\x34\x56\x00'))

    def test_to_bytes_and_get_value_at(self):
        self.assertEqual(tools.to_bytes(0x1234, 2), b'\x12\x34')
        self.assertEqual(tools.to_bytes(5, 4), b'\x00\x00\x00\x05')
        self.assertEqual(tools.get_value_at(b'\x00\x12\x34', 2, 1), 0x1234)
        with self.assertRaises(err.InvalidHeaderValueException):
            tools.to_bytes(0x10000, 2)
        with self.assertRaises(IndexError):
            tools.get_value_at(b'\x00', 2)

    def test_set_bytes_at(self):
        self.assertEqual(tools.set_bytes_at(b'abcd', b'XY', 1), b'aXYd')
        with self.assertRaises(IndexError):
            tools.set_bytes_at(b'abcd', b'XYZ', 2)

    def test_is_valid_ipv4_address(self):
        self.assertTrue(tools.is_valid_ipv4_address('192.168.0.1'))
        for addr in ['a.b.c.d', '1.2.3', '256.1.1.1', '01.2.3.4', '',
                     None, '1.2.3.4.5', '١.2.3.4']:
            self.assertFalse(tools.is_valid_ipv4_address(addr), addr)

    def test_sequence_number_comparison(self):
        self.assertTrue(tools.tcp_sn_lt(1, 2))
        self.assertTrue(tools.tcp_sn_lt(0xffffffff, 1))      # wrap around
        self.assertTrue(tools.tcp_sn_gt(1, 0xffffffff))
        self.assertFalse(tools.tcp_sn_lt(5, 5))
        self.assertFalse(tools.tcp_sn_gt(5, 5))
        # values that have not been wrapped by the caller
        self.assertTrue(tools.tcp_sn_gt(0xffffff00 + 0x200, 0xffffff00))


def make_packet(segment, src='10.0.0.1', dst='10.0.0.2'):
    '''Encapsulate a layer 4 object into an IPv4 packet and parse it again'''
    packet = ipv4.IPv4Packet({'protocol': 6, 'src_addr': src,
                              'dst_addr': dst})
    segment.encapsulate(packet)
    return packet


class TCPSegmentTest(unittest.TestCase):

    def build(self, payload=b'hello world'):
        seg = tcp.TCPSegment()
        seg.src_port, seg.dst_port = 1234, 80
        seg.seq_nr, seg.ack_nr = 1000, 2000
        seg.ack = 1
        seg.window = 4096
        seg.payload = payload
        seg.add_tcp_mss_option(1460)
        return seg

    def test_roundtrip_and_checksum(self):
        packet = make_packet(self.build())
        raw = packet.get_bytes()
        parsed_pk = ipv4.IPv4Packet.from_bytes(raw)
        self.assertTrue(parsed_pk.verify_checksum())
        seg = tcp.TCPSegment.from_packet(parsed_pk)
        self.assertEqual(seg.payload, b'hello world')
        self.assertEqual(seg.get_mss(), 1460)
        self.assertTrue(seg.verify_checksum())

    def test_corrupted_segment_is_detected(self):
        raw = bytearray(make_packet(self.build()).get_bytes())
        raw[-1] ^= 0xff     # flip payload bits
        parsed_pk = ipv4.IPv4Packet.from_bytes(bytes(raw))
        seg = tcp.TCPSegment.from_packet(parsed_pk)
        # was always "valid" before because the received checksum was lost
        self.assertFalse(seg.verify_checksum())

    def test_malformed_options_raise(self):
        hdr = struct.pack('!HHIIBBHHH', 1, 2, 3, 4, 6 << 4, 2, 0, 0, 0)
        for opts in [b'\x02\x00\x00\x00', b'\x01\x01\x01\x02']:
            with self.assertRaises(err.InvalidHeaderValueException):
                tcp.TCPSegment.from_bytes(hdr + opts)
        with self.assertRaises(err.InvalidHeaderValueException):
            tcp.TCPSegment.from_bytes(b'\x00' * 10)

    def test_sack_option_keeps_integer_data_offset(self):
        seg = tcp.TCPSegment()
        seg.add_tcp_sack_option([(1, 2)])
        self.assertIsInstance(seg.data_offset, int)
        self.assertEqual(len(seg.get_bytes()), seg.data_offset * 4)


class IPv4Test(unittest.TestCase):

    def test_option_padding_matches_ihl(self):
        packet = ipv4.IPv4Packet({'protocol': 17, 'src_addr': '1.2.3.4',
                                  'dst_addr': '5.6.7.8'})
        packet.options = [ipv4.IPv4Option({'option_type': 7,
                                           'option_length': 3,
                                           'option_data': b'\x04'})]
        packet.payload = b'x' * 5
        raw = packet.get_bytes()
        self.assertEqual(len(raw), packet.total_length)
        self.assertEqual(packet.ihl * 4 + 5, len(raw))
        self.assertTrue(ipv4.IPv4Packet.from_bytes(raw).verify_checksum())

    def test_ethernet_padding_is_stripped(self):
        packet = ipv4.IPv4Packet({'protocol': 17, 'src_addr': '1.2.3.4',
                                  'dst_addr': '5.6.7.8', 'payload': b'abc'})
        raw = packet.get_bytes() + b'\x00' * 20
        self.assertEqual(ipv4.IPv4Packet.from_bytes(raw).payload, b'abc')

    def test_malformed_headers_raise(self):
        with self.assertRaises(err.IncompleteIPv4HeaderException):
            ipv4.IPv4Packet.from_bytes(b'\x45' * 10)
        bad_ihl = b'\x43' + b'\x00' * 19
        with self.assertRaises(err.InvalidHeaderValueException):
            ipv4.IPv4Packet.from_bytes(bad_ihl)
        bad_opt = b'\x46' + b'\x00' * 19 + b'\x07\x00\x00\x00'
        with self.assertRaises(err.InvalidHeaderValueException):
            ipv4.IPv4Packet.from_bytes(bad_opt)


class UDPAndICMPTest(unittest.TestCase):

    def test_udp_roundtrip_and_zero_checksum(self):
        dgram = udp.UDPDatagram({'src_port': 53, 'dst_port': 5353})
        dgram.payload = b'query'
        packet = ipv4.IPv4Packet({'protocol': 17, 'src_addr': '1.2.3.4',
                                  'dst_addr': '5.6.7.8'})
        dgram.encapsulate(packet)
        parsed = udp.UDPDatagram.from_packet(
                ipv4.IPv4Packet.from_bytes(packet.get_bytes()))
        self.assertEqual(parsed.payload, b'query')
        self.assertTrue(parsed.verify_checksum())
        parsed._checksum = 0     # "no checksum" is valid for UDP over IPv4
        self.assertTrue(parsed.verify_checksum())

    def test_icmp_redirect_and_garbage(self):
        msg = b'\x05\x01\x00\x00' + bytes([192, 168, 1, 1]) + b'data'
        parsed = icmpv4.ICMPv4Message.from_bytes(msg)
        self.assertIsInstance(parsed, icmpv4.ICMPRedirect)
        with self.assertRaises(err.InvalidHeaderValueException):
            icmpv4.ICMPv4Message.from_bytes(b'\x08')


class FrameTest(unittest.TestCase):

    def test_truncated_frame_raises(self):
        with self.assertRaises(err.IncompleteFrameHeaderException):
            eth.Frame.from_bytes(b'\x00' * 10)


class FakeTCPHandler(tcp.TCPHandler):
    '''
    TCPHandler without network: all lower layer functions are replaced and
    sent segments are recorded in self.sent
    '''
    # pylint: disable=super-init-not-called
    def __init__(self):
        with mock.patch.object(eth, 'create_socket'), \
             mock.patch.object(tools, 'get_local_IP_addresses',
                               return_value={'fake0': ['10.0.0.1']}), \
             mock.patch.object(tools, 'get_mac_addr',
                               return_value='02:00:00:00:00:01'), \
             mock.patch.object(eth, 'get_mac_addr',
                               return_value='02:00:00:00:00:01'), \
             mock.patch.object(eth, 'get_mtu', return_value=1500):
            super().__init__('fake0', local_port=1000, remote_ip='10.0.0.2')
        self.mtu = 1500
        self._mss = 1000
        self.remote_port = 2000
        self.sent = []

    def __del__(self):
        pass


class TCPHandlerTest(unittest.TestCase):

    def setUp(self):
        self.sent = []
        patcher = mock.patch.object(ipv4.IPv4Handler, 'send',
                                    autospec=True,
                                    side_effect=self._record)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.h = FakeTCPHandler()
        h = self.h
        # established connection with 10 segments of 1000 bytes in flight
        h.state = h.ESTABLISHED
        h._iss = 0
        h._snd_una = h._snd_nxt = h._rtx_una = h._recover = 1
        h._irs = 5000
        h._rcv_nxt = 5001
        h._rem_rwnd = h._max_rem_rwnd = 65535
        h._snd_wnd = 10000
        h._ssthresh = 65535 << 8
        for _ in range(10):
            seg = tcp.TCPSegment()
            seg.ack = 1
            seg.src_port, seg.dst_port = 1000, 2000
            seg.seq_nr = h._snd_nxt
            seg.payload = b'x' * 1000
            h.send_segment(seg)
        self.sent.clear()

    def _record(self, _handler, segment, dont_frag=False):
        self.sent.append((segment.seq_nr, segment.length))
        return 20 + segment.data_offset * 4 + segment.length

    def ack(self, ack_nr):
        seg = tcp.TCPSegment()
        seg.ack = 1
        seg.seq_nr = self.h._rcv_nxt
        seg.ack_nr = ack_nr
        seg.window = 65535
        return self.h._TCPHandler__process_segment(seg)

    def test_slow_start_only_grows_on_new_data(self):
        cwnd = self.h._snd_wnd
        self.ack(1001)
        self.assertEqual(self.h._snd_wnd, cwnd + 1000)
        # an old ACK must not increase cwnd
        self.ack(1001)
        self.assertEqual(self.h._snd_wnd, cwnd + 1000)

    def test_fast_retransmit_once_per_loss_event(self):
        self.ack(1001)          # segment 1001 lost
        for _ in range(9):
            self.ack(1001)
        retransmits = [s for s in self.sent if s[0] == 1001]
        self.assertEqual(len(retransmits), 1)
        self.assertEqual(self.h._recovery, self.h.REC_FAST)
        # ssthresh = FlightSize / 2 = 9000 / 2
        self.assertEqual(self.h._ssthresh, 4500)
        # inflated by 3 + 6 further duplicate ACKs
        self.assertEqual(self.h._snd_wnd, 4500 + 9 * 1000)

    def test_newreno_partial_and_full_ack(self):
        self.ack(1001)
        for _ in range(3):
            self.ack(1001)
        self.sent.clear()
        self.ack(3001)          # partial ACK: 3001 lost as well
        self.assertEqual(self.sent, [(3001, 1000)])
        self.assertEqual(self.h._recovery, self.h.REC_FAST)
        self.ack(10001)         # full ACK
        self.assertEqual(self.h._recovery, self.h.REC_NONE)
        self.assertLessEqual(self.h._snd_wnd, self.h._ssthresh)
        self.assertEqual(len(self.h._rtx_queue), 0)

    def test_partial_ack_truncates_queue_correctly(self):
        self.ack(1501)
        head = self.h._rtx_queue[0]['segment']
        self.assertEqual(head.seq_nr, 1501)
        self.assertEqual(head.length, 500)

    def test_fin_stays_queued_until_acked(self):
        self.ack(10001)
        fin = tcp.TCPSegment()
        fin.fin = fin.ack = 1
        fin.seq_nr = self.h._snd_nxt
        self.h.send_segment(fin)
        self.ack(10001)         # does not acknowledge the FIN
        self.assertEqual(len(self.h._rtx_queue), 1)
        self.ack(10002)
        self.assertEqual(len(self.h._rtx_queue), 0)

    def test_receive_returns_requested_amount_without_loss(self):
        self.h._recv_buffer.extend(b'0123456789')
        with mock.patch.object(tcp.TCPHandler, 'receive_segment'):
            self.assertEqual(self.h.receive(4), b'0123')
            self.assertEqual(self.h.receive(4), b'4567')
            self.assertEqual(self.h.receive(0), b'89')


if __name__ == '__main__':
    unittest.main()
