'''Module for UDP functions used by framebuilder'''

import struct
from framebuilder import tools, layer4, errors as err


class UDPDatagram(layer4.Base):
    '''
    Creata a UDP datagram according to RFC 768

     0      7 8     15 16    23 24    31
    +--------+--------+--------+--------+
    |     Source      |   Destination   |
    |      Port       |      Port       |
    +--------+--------+--------+--------+
    |                 |                 |
    |     Length      |    Checksum     |
    +--------+--------+--------+--------+
    |
    |          data octets ...
    +---------------- ...
    '''

    def __init__(self, udp_data=None):
        '''
        Initialize UDP datagram
        :param udp_data: Dictionary containing UDP data as follows
        {
            layer3_proto: <int> Layer 3 protocol ID
            pseudo_header: <bytes> Pseudo header of network layer protocol
            src_port: <int> Source port (2 Bytes)
            dst_port: <int> Destination port (2 Bytes)
            length: <int> Length (2 Bytes)
            checksum: <int> UDP Checksum (2 Bytes)
            payload: <bytes> payload data
        }
        '''
        if udp_data is None:
            udp_data = {}

        self._length = udp_data.get('length', 0)

        proto = udp_data.get('layer3_proto', 0x0800)
        # CHANGED: the old code accessed self._layer3_proto before it existed
        # (AttributeError) and left pseudo_header undefined for unknown
        # protocols (UnboundLocalError)
        pseudo_header = udp_data.get('pseudo_header', None)
        super().__init__(
            udp_data.get('src_port', 0),
            udp_data.get('dst_port', 0),
            proto,
            pseudo_header,
            udp_data.get('payload', b''),
            udp_data.get('checksum', None)
            )


    @classmethod
    def from_bytes(cls, udp_bytes):
        '''
        Create UDPDatagram object from bytes
        '''
        # CHANGED: reject truncated datagrams with a clear exception
        if len(udp_bytes) < 8:
            raise err.InvalidHeaderValueException(
                    'UDP header too short ({} bytes)'.format(len(udp_bytes)))
        udp_data = {}
        udp_data['src_port'] = tools.get_value_at(udp_bytes, 2, 0)
        udp_data['dst_port'] = tools.get_value_at(udp_bytes, 2, 2)
        udp_data['length'] = tools.get_value_at(udp_bytes, 2, 4)
        udp_data['checksum'] = tools.get_value_at(udp_bytes, 2, 6)
        # CHANGED: honour the length field (strips trailing padding)
        if 8 <= udp_data['length'] <= len(udp_bytes):
            udp_data['payload'] = udp_bytes[8:udp_data['length']]
        else:
            udp_data['payload'] = udp_bytes[8:]
        return cls(udp_data)


    @classmethod
    def from_packet(cls, packet):
        '''
        Create UDP datagram object from layer 3 packet payload
        '''
        dgram = cls.from_bytes(packet.payload)
        # CHANGED: keep the received checksum for verification
        dgram.create_pseudo_header(packet, keep_checksum=True)
        return dgram


    def verify_checksum(self):
        '''
        Verify UDP checksum
        CHANGED: a checksum of 0 means "no checksum" for UDP over IPv4
        (RFC 768) and must not be treated as invalid
        '''
        if self._layer3_proto == 0x0800 and self._checksum == 0:
            return True
        return super().verify_checksum()


    def info(self):
        '''
        Print datagram information
        :param calc_cs: <bool> Calculate checksum?
        '''
        print('UDP source port     : ' + str(self.src_port))
        print('UDP destination port: ' + str(self.dst_port))
        print('UDP length          : ' + str(self.length))
        if self.pseudo_header is not None:
            valid_str = '(incorrect)'
            if self.verify_checksum():
                valid_str = '(correct)'
            print('UDP checksum        : 0x' + format(self.checksum, '04x'),
                  valid_str)


    def get_dict(self):
        '''
        Returns UDP data as dictionary
        '''
        udp_data = {}
        udp_data['layer3_proto'] = self._layer3_proto
        udp_data['pseudo_header'] = self.pseudo_header
        udp_data['src_port'] = self.src_port
        udp_data['dst_port'] = self.dst_port
        udp_data['length'] = self.length
        udp_data['checksum'] = self.checksum
        udp_data['payload'] = self.payload
        return udp_data


    def get_bytes(self):
        '''
        Return UDP datagram as bytes
        '''
        # CHANGED: one struct.pack call instead of four to_bytes calls
        # CHANGED: use 0 if no checksum can be calculated (no pseudo header)
        checksum = self.checksum
        if checksum is None:
            checksum = 0
        try:
            header = struct.pack('!HHHH', self.src_port, self.dst_port,
                                 self.length, checksum)
        except struct.error as ex:
            raise err.InvalidHeaderValueException(str(ex)) from ex
        return header + self.payload


    def __get_length(self):
        '''
        Getter length
        '''
        return self._length


    def __set_length(self, length):
        '''
        Setter length
        '''
        self._checksum = None
        self._length = length

    length = property(__get_length, __set_length)


    def __get_payload(self):
        '''
        Getter for payload
        '''
        return self._payload


    def __set_payload(self, payload):
        '''
        Setter for payload
        '''
        self._payload = payload
        self.length = len(payload) + 8
        self._checksum = None

    payload = property(__get_payload, __set_payload)
