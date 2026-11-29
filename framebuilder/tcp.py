'''Module for TCP functions'''

import struct
from time import time_ns
from framebuilder import tools, errors as err, layer4, ipv4

class TCPOption:
    '''
    Create a TCP option
    '''

    def __init__(self, opt_data=None):
        '''
        Initialize TCP Option
        :param opt_data: Dictionary containing option data as follows
        {
            'kind': <int> specifies the option type (1 Byte)
            'length': <int> length of the option incl. kind and length (1 Byte)
            'option_data': <bytes> option data
        }
        '''

        if opt_data is None:
            opt_data = {}

        self._okind = opt_data.get('kind', 0)
        self._olength = opt_data.get('length', None)
        self._odata = opt_data.get('option_data', None)

        if self._olength is not None:
            self._olength &= 0xff


    @classmethod
    def from_bytes(cls, opt_bytes):
        '''
        Initialize TCP options object from bytes
        :param opt_bytes: <bytes> data
        '''
        opt_data = {}

        if len(opt_bytes) >= 1:
            opt_data['kind'] = tools.get_value_at(opt_bytes, 1, 0)
        if len(opt_bytes) > 1:
            opt_data['length'] = tools.get_value_at(opt_bytes, 1, 1)
        if len(opt_bytes) > 2:
            opt_data['option_data'] = opt_bytes[2:]
        return cls(opt_data)


    def get_opt_str(self):
        '''
        Returns the name of the TCP option
        '''
        opt_str = {0: 'End of option list',
                   1: 'No operation',
                   2: 'Maximum segment size',
                   3: 'Window scaling',
                   4: 'SACK permitted',
                   8: 'Timestamp option'}

        return opt_str.get(self._okind, 'Unknown')


    def info(self):
        '''
        Print option information
        '''
        print('OPT Kind            : ' + self.get_opt_str())
        if self._olength is not None:
            print('OPT Length          : ' + str(self._olength))
        if self._odata is not None:
            print('OPT Data            : ' + str(self._odata))


    def get_length(self):
        '''
        Get option length
        '''
        if self._olength is not None:
            return self._olength
        return 1


    def get_bytes(self):
        '''
        Return option as bytes
        '''
        otype = tools.to_bytes(self._okind, 1)
        if self._olength is not None:
            olength = tools.to_bytes(self._olength, 1)
            if self._odata is not None:
                return bytes(otype + olength + self._odata)
            return bytes(otype + olength)
        return otype


    def get_dict(self):
        '''
        Return option data as dictionary
        '''
        return {'kind': self._okind,
                'length': self._olength,
                'option_data': self._odata}


class TCPSegment(layer4.Base):
    '''
    Create a TCP segment according to RFC 793

     0                   1                   2                   3
     0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |          Source Port          |       Destination Port        |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                        Sequence Number                        |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                    Acknowledgment Number                      |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |  Data |0 0 0 0|C|E|U|A|P|R|S|F|                               |
    | Offset| Rsrvd.|W|C|R|C|S|S|Y|I|            Window             |
    |       |       |R|E|G|K|H|T|N|N|                               |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |           Checksum            |         Urgent Pointer        |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                    Options                    |    Padding    |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                             data                              |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    '''

    def __init__(self, tcp_data=None):
        '''
        Initialize TCP segment
        :param tcp_data: Dictionary containing TCP data as follows:
        {
            layer3_proto: <int> Id of layer 3 protocol; eq. ethertype
            pseudo_header: <bytes> Pseudo header of network layer protocol
            src_port: <int> Source port (2 Bytes)
            dst_port: <int> Destination port (2 bytes)
            seq_nr: <int> Sequence number (4 Bytes)
            ack_nr: <int> Acknowledgment number (4 Bytes)
            data_offset: <int> Header length in 32 Bit blocks (4 Bits)
            flags: <int> TCP flags (1 Byte)
            window: <int> Size of the sender's receive window (2 Bytes)
            checksum: <int> TCP checksum (2 Bytes)
            urg_ptr: <int> points to the first byte after urgent data (2 Bytes)
            options: []<dict> List of TCP option dictionaries
            payload: <bytes> Payload data
        }
        '''
        if tcp_data is None:
            tcp_data = {}

        self._seq_nr = tcp_data.get('seq_nr', 0)
        self._ack_nr = tcp_data.get('ack_nr', 0)
        self._data_offset = tcp_data.get('data_offset', 5)
        self._flags = tcp_data.get('flags', 0)
        self._window = tcp_data.get('window', 0)
        self._urg_ptr = tcp_data.get('urg_ptr', 0)
        self._options = []
        if tcp_data.get('options', None) is not None:
            for opt in tcp_data['options']:
                next_option = TCPOption(opt)
                self._options.append(next_option)

        proto = tcp_data.get('layer3_proto', 0x0800)
        # CHANGED: pseudo_header was undefined (UnboundLocalError) for layer 3
        # protocols other than IPv4/IPv6; both branches were identical anyway
        pseudo_header = tcp_data.get('pseudo_header', None)
        super().__init__(
            tcp_data.get('src_port', 0),
            tcp_data.get('dst_port', 0),
            proto,
            pseudo_header,
            tcp_data.get('payload', b''),
            tcp_data.get('checksum', 0)
            )


    @classmethod
    def from_bytes(cls, tcp_bytes):
        '''
        create TCP segment from bytes
        '''
        tcp_data = {}

        # CHANGED: reject truncated segments with a clear exception
        if len(tcp_bytes) < 20:
            raise err.InvalidHeaderValueException(
                    'TCP header too short ({} bytes)'.format(len(tcp_bytes)))
        # CHANGED: one struct.unpack call instead of nine get_value_at() calls
        (tcp_data['src_port'], tcp_data['dst_port'], tcp_data['seq_nr'],
         tcp_data['ack_nr'], offset_byte, tcp_data['flags'],
         tcp_data['window'], tcp_data['checksum'],
         tcp_data['urg_ptr']) = struct.unpack_from('!HHIIBBHHH', tcp_bytes)
        tcp_data['data_offset'] = offset_byte >> 4
        # CHANGED: validate the data offset
        if tcp_data['data_offset'] < 5 or \
                tcp_data['data_offset'] * 4 > len(tcp_bytes):
            raise err.InvalidHeaderValueException(
                    'TCP data offset {}'.format(tcp_data['data_offset']))
        tcp_data['options'] = []
        if tcp_data['data_offset'] > 5:
            options = tcp_bytes[20:(tcp_data['data_offset'])*4]
            index = 0
            while index < len(options):
                if options[index] == 0 or \
                   options[index] == 1:
                    opt = {'kind': options[index]}
                    tcp_data['options'].append(opt)
                    index += 1
                else:
                    # CHANGED: an option length < 2 led to an endless loop
                    # (index never advanced), a missing length byte to an
                    # IndexError. Both can be triggered by a single crafted
                    # packet from the network.
                    if index + 1 >= len(options) or options[index+1] < 2:
                        raise err.InvalidHeaderValueException(
                                'malformed TCP option')
                    olength = int(options[index+1])
                    opt = {'kind': int(options[index]),
                           'length': int(options[index+1]),
                           'option_data': options[index+2:index + olength]}
                    tcp_data['options'].append(opt)
                    index += olength
        tcp_data['payload'] = tcp_bytes[tcp_data['data_offset']*4:]
        return cls(tcp_data)


    @classmethod
    def from_packet(cls, packet):
        '''
        Create TCP segment from payload of layer 3 packet
        '''
        # strip ethernet padding
        packet.payload = packet.payload[0:packet.total_length - packet.ihl * 4]
        segment = cls.from_bytes(packet.payload)
        # CHANGED: keep the received checksum, otherwise verify_checksum()
        # compares against a freshly calculated one and always succeeds
        segment.create_pseudo_header(packet, keep_checksum=True)
        return segment


    def get_dict(self):
        '''
        Return TCP segment data as dictionary
        '''
        tcp_data = {}

        tcp_data['pseudo_header'] = self.pseudo_header
        tcp_data['src_port'] = self.src_port
        tcp_data['dst_port'] = self.dst_port
        tcp_data['seq_nr'] = self.seq_nr
        tcp_data['ack_nr'] = self.ack_nr
        tcp_data['data_offset'] = self.data_offset
        tcp_data['flags'] = self.flags
        tcp_data['window'] = self.window
        tcp_data['checksum'] = self.checksum
        tcp_data['urg_ptr'] = self.urg_ptr
        tcp_data['options'] = []
        for opt in self.options:
            tcp_data['options'].append(opt.get_dict())
        tcp_data['payload'] = self.payload
        return tcp_data


    def get_bytes(self):
        '''
        Return segment data as bytes
        '''
        opt_bytes = b''.join(opt.get_bytes() for opt in self.options)
        # CHANGED: one struct.pack call instead of nine to_bytes() calls;
        # out of range values raise InvalidHeaderValueException
        # CHANGED: without pseudo header no checksum can be calculated; use 0
        # instead of failing (e.g. for printing a segment)
        checksum = self.checksum
        if checksum is None:
            checksum = 0
        try:
            header = struct.pack('!HHIIBBHHH', self.src_port, self.dst_port,
                                 self.seq_nr, self.ack_nr,
                                 self.data_offset << 4, self.flags,
                                 self.window, checksum, self.urg_ptr)
        except struct.error as ex:
            raise err.InvalidHeaderValueException(str(ex)) from ex
        return header + opt_bytes + self.payload


    def get_flag_str(self):
        '''
        Return string representation of set flags
        '''
        f_str_lst = []
        if 1 & self._flags != 0:
            f_str_lst.append('fin')
        if 2 & self._flags != 0:
            f_str_lst.append('syn')
        if 4 & self._flags != 0:
            f_str_lst.append('rst')
        if 8 & self._flags != 0:
            f_str_lst.append('psh')
        if 16 & self._flags != 0:
            f_str_lst.append('ack')
        if 32 & self._flags != 0:
            f_str_lst.append('urg')
        if 64 & self._flags != 0:
            f_str_lst.append('ece')
        if 128 & self._flags != 0:
            f_str_lst.append('cwr')
        if len(f_str_lst) == 0:
            return 'no flags'
        return '|'.join(f_str_lst)


    def info(self):
        '''
        Print TCP segment info
        :param calc_cs: <bool> Calculate checksum?
        '''
        print('TCP source port     : ' + str(self.src_port))
        print('TCP destination port: ' + str(self.dst_port))
        print('TCP sequence number : ' + str(self.seq_nr))
        print('TCP ack number      : ' + str(self.ack_nr))
        print('TCP data offset     : ' + str(self.data_offset))
        print('TCP flags           : ' + self.get_flag_str())
        print('TCP receive window  : ' + str(self.window))
        if self.pseudo_header is not None:
            valid_str = '(incorrect)'
            if self.verify_checksum():
                valid_str = '(correct)'
            print('TCP checksum        : 0x' + format(self.checksum, '04x'),
                  valid_str)
        print('TCP urgent pointer  : ' + str(self.urg_ptr))
        print('TCP payload length  : ' + str(len(self.payload)))
        opt_count = 1
        for opt in self.options:
            print('TCP Option #{}'.format(opt_count))
            opt.info()
            opt_count += 1


    def __get_seq_nr(self):
        '''
        Getter for seq_nr
        '''
        return self._seq_nr


    def __set_seq_nr(self, seq_nr):
        '''
        Setter for seq_nr
        '''
        self.checksum = None
        self._seq_nr = seq_nr

    seq_nr = property(__get_seq_nr, __set_seq_nr)


    def __get_ack_nr(self):
        '''
        Getter for ack_nr
        '''
        return self._ack_nr


    def __set_ack_nr(self, ack_nr):
        '''
        Setter for ack_nr
        '''
        self.checksum = None
        self._ack_nr = ack_nr

    ack_nr = property(__get_ack_nr, __set_ack_nr)


    def __get_data_offset(self):
        '''
        Getter for data_offset
        '''
        return self._data_offset


    def __set_data_offset(self, data_offset):
        '''
        Setter for data_offset
        '''
        self.checksum = None
        self._data_offset = data_offset

    data_offset = property(__get_data_offset, __set_data_offset)


    def __get_flags(self):
        '''
        Getter for flags
        '''
        return self._flags


    def __set_flags(self, flags):
        '''
        Setter for flags
        '''
        self.checksum = None
        self._flags = flags

    flags = property(__get_flags, __set_flags)


    def __get_fin(self):
        '''
        Get value of fin flag
        '''
        return self._flags & 1


    def __set_fin(self, f_val):
        '''
        Set fin flag
        '''
        pos = 1
        if self.__get_fin() == 0 and f_val & 1 == 1:
            self.checksum = None
            self._flags += pos
        if self.__get_fin() == 1 and f_val & 1 == 0:
            self.checksum = None
            self._flags -= pos

    fin = property(__get_fin, __set_fin)


    def __get_syn(self):
        '''
        Get value of syn flag
        '''
        return self._flags >> 1 & 1


    def __set_syn(self, f_val):
        '''
        Set syn flag
        '''
        pos = 2
        if self.__get_syn() == 0 and f_val & 1 == 1:
            self.checksum = None
            self._flags += pos
        if self.__get_syn() == 1 and f_val & 1 == 0:
            self.checksum = None
            self._flags -= pos

    syn = property(__get_syn, __set_syn)


    def __get_rst(self):
        '''
        Get value of rst flag
        '''
        return self._flags >> 2 & 1


    def __set_rst(self, f_val):
        '''
        Set rst flag
        '''
        pos = 4
        if self.__get_rst() == 0 and f_val & 1 == 1:
            self.checksum = None
            self._flags += pos
        if self.__get_rst() == 1 and f_val & 1 == 0:
            self.checksum = None
            self._flags -= pos

    rst = property(__get_rst, __set_rst)


    def __get_psh(self):
        '''
        Get value of psh flag
        '''
        return self._flags >> 3 & 1


    def __set_psh(self, f_val):
        '''
        Set psh flag
        '''
        pos = 8
        if self.__get_psh() == 0 and f_val & 1 == 1:
            self.checksum = None
            self._flags += pos
        if self.__get_psh() == 1 and f_val & 1 == 0:
            self.checksum = None
            self._flags -= pos

    psh = property(__get_psh, __set_psh)


    def __get_ack(self):
        '''
        Get value of ack flag
        '''
        return self._flags >> 4 & 1


    def __set_ack(self, f_val):
        '''
        Set ack flag
        '''
        pos = 16
        if self.__get_ack() == 0 and f_val & 1 == 1:
            self.checksum = None
            self._flags += pos
        if self.__get_ack() == 1 and f_val & 1 == 0:
            self.checksum = None
            self._flags -= pos

    ack = property(__get_ack, __set_ack)


    def __get_urg(self):
        '''
        Get value of urg flag
        '''
        return self._flags >> 5 & 1


    def __set_urg(self, f_val):
        '''
        Set urg flag
        '''
        pos = 32
        if self.__get_urg() == 0 and f_val & 1 == 1:
            self.checksum = None
            self._flags += pos
        if self.__get_urg() == 1 and f_val & 1 == 0:
            self.checksum = None
            self._flags -= pos

    urg = property(__get_urg, __set_urg)


    def __get_ece(self):
        '''
        Get value of ece flag
        '''
        return self._flags >> 6 & 1


    def __set_ece(self, f_val):
        '''
        Set ece flag
        '''
        pos = 64
        if self.__get_ece() == 0 and f_val & 1 == 1:
            self.checksum = None
            self._flags += pos
        if self.__get_ece() == 1 and f_val & 1 == 0:
            self.checksum = None
            self._flags -= pos

    ece = property(__get_ece, __set_ece)


    def __get_cwr(self):
        '''
        Get value of cwr flag
        '''
        return self._flags >> 7 & 1


    def __set_cwr(self, f_val):
        '''
        Set cwr flag
        '''
        pos = 128
        if self.__get_cwr() == 0 and f_val & 1 == 1:
            self.checksum = None
            self._flags += pos
        if self.__get_cwr() == 1 and f_val & 1 == 0:
            self.checksum = None
            self._flags -= pos

    cwr = property(__get_cwr, __set_cwr)


    def __get_window(self):
        '''
        Getter for window
        '''
        return self._window


    def __set_window(self, window):
        '''
        Setter for window
        '''
        self.checksum = None
        self._window = window

    window = property(__get_window, __set_window)


    def __get_urg_ptr(self):
        '''
        Getter for urg_ptr
        '''
        return self._urg_ptr


    def __set_urg_ptr(self, urg_ptr):
        '''
        Setter for urg_ptr
        '''
        self.checksum = None
        self._urg_ptr = urg_ptr

    urg_ptr = property(__get_urg_ptr, __set_urg_ptr)


    def __get_options(self):
        '''
        Setter for options
        '''
        return self._options


    def __set_options(self, options):
        '''
        Setter for options
        '''
        self.checksum = None
        self._options = options

    options = property(__get_options, __set_options)


    def delete_options(self):
        '''
        Deletes all options and resets data offset
        '''
        self.options = []
        self.data_offset = 5


    def __get_length(self):
        '''
        Getter for (payload) length
        '''
        return len(self.payload)

    length = property(__get_length)


    def add_tcp_mss_option(self, mss=1460):
        '''
        Add a TCP maximum segment size option

        If this option is present, then it communicates the maximum
        receive segment size at the TCP which sends this segment.
        This field must only be sent in the initial connection request
        (i.e., in segments with the SYN control bit set).  If this
        option is not used, any segment size is allowed.

        +--------+--------+---------+--------+
        |00000010|00000100|   max seg size   |
        +--------+--------+---------+--------+
            1        1              2

        :param mss: Maximum segment size (Default value = 1460)
        '''
        o_kind = 2
        o_length = 4
        o_val = mss

        opt = TCPOption({'kind': o_kind,
                         'length': o_length,
                         'option_data': tools.to_bytes(o_val, 2)})

        self.options.append(opt)
        self.data_offset += 1
        if self.data_offset > 15:
            raise err.MaxTCPHeaderSizeExceeded('Data offset greater than 16')


    def get_mss(self):
        '''
        Search for TCP MSS otion and return MSS or None
        '''
        for opt in self.options:
            odict = opt.get_dict()
            if odict['kind'] == 2:
                return tools.get_value_at(odict['option_data'], 2)
        return None


    def add_tcp_wscale_option(self, shift_ct=0):
        '''
        Add a TCP window scaling option according to RFC 7323

        The three-byte Window Scale option MAY be sent in a <SYN> segment by
        a TCP.  It has two purposes: (1) indicate that the TCP is prepared to
        both send and receive window scaling, and (2) communicate the
        exponent of a scale factor to be applied to its receive window.
        Thus, a TCP that is prepared to scale windows SHOULD send the option,
        even if its own scale factor is 1 and the exponent 0.  The scale
        factor is limited to a power of two and encoded logarithmically, so
        it may be implemented by binary shift operations.  The maximum scale
        exponent is limited to 14 for a maximum permissible receive window
        size of 1 GiB (2^(14+16)).

        +---------+---------+---------+
        | Kind=3  |Length=3 |shift.cnt|
        +---------+---------+---------+
            1         1         1

        :param shift_ct: Shift count (Default value = 0)
        '''
        o_kind = 3
        o_length = 3
        o_val = shift_ct

        opt = TCPOption({'kind': o_kind,
                         'length': o_length,
                         'option_data': tools.to_bytes(o_val, 1)})

        self.add_tcp_noop_option()
        self.options.append(opt)
        self.data_offset += 1
        if self.data_offset > 15:
            raise err.MaxTCPHeaderSizeExceeded('Data offset greater than 16')


    def get_wscale(self):
        '''
        Search for TCP window scaling otion and return shift count or None
        '''
        for opt in self.options:
            odict = opt.get_dict()
            if odict['kind'] == 3:
                return tools.get_value_at(odict['option_data'], 1)
        return None


    def add_tcp_ts_option(self, ts_val=0, ts_ecr=0):
        '''
        Add a TCP timestamp option

        :param ts_val: Timestamp value (Default value = 0)
        :param ts_ecr: Timestamp echo request (Default value = 0)
        '''
        o_kind = 8
        o_length = 10

        opt = TCPOption({'kind': o_kind,
                         'length': o_length,
                         'option_data': tools.to_bytes(ts_val, 4)
                         + tools.to_bytes(ts_ecr, 4)})

        self.add_tcp_noop_option()
        self.add_tcp_noop_option()
        self.options.append(opt)
        self.data_offset += 3
        if self._data_offset > 15:
            raise err.MaxTCPHeaderSizeExceeded('Data offset greater than 16')


    def get_time_stamp(self):
        '''
        Search for TCP time stamp otion and return time stamp value and echo
        request as tuple (tsval, tsecr) or None
        '''
        for opt in self.options:
            odict = opt.get_dict()
            if odict['kind'] == 8:
                return (tools.get_value_at(odict['option_data'], 4),
                        tools.get_value_at(odict['option_data'], 4, 4))
        return None


    def add_tcp_sack_perm_option(self):
        '''
        Add a TCP SACK permitted option (RFC2018)
        '''
        o_kind = 4
        o_length = 2

        opt = TCPOption({'kind': o_kind, 'length': o_length})

        self.add_tcp_noop_option()
        self.add_tcp_noop_option()
        self.options.append(opt)
        self.data_offset += 1
        if self.data_offset > 15:
            raise err.MaxTCPHeaderSizeExceeded('Data offset greater than 16')


    def sack_permitted(self):
        '''
        Search for TCP SACK permitted option and return True if found and False
        if not
        '''
        for opt in self.options:
            odict = opt.get_dict()
            if odict['kind'] == 4:
                return True
        return False


    def add_tcp_sack_option(self, sack_blocks):
        '''
        Add a TCP SACK option (RFC2018)

        Left Edge of Block. 32 bits.
        The first sequence number of this block.

        Right Edge of Block. 32 bits.
        The sequence number immediately following the last sequence number of
        this block.

        :param sack_blocks: list of SACK blocks where every block is a tuple of
        (<int> left_edge, <int> right_edge)
        '''
        o_kind = 5
        o_length = 2
        o_data = b''

        for sack_blk in sack_blocks:
            o_data += tools.to_bytes(sack_blk[0], 4)
            o_data += tools.to_bytes(sack_blk[1], 4)
            o_length += 8

        opt = TCPOption({'kind': o_kind, 'length': o_length,
                         'option_data': o_data})

        self.add_tcp_noop_option()
        self.add_tcp_noop_option()
        # CHANGED: integer division - '/' produced a float data offset, which
        # made get_bytes() fail
        self.data_offset += (o_length + 2) // 4
        if self.data_offset > 15:
            raise err.MaxTCPHeaderSizeExceeded('Data offset greater than 16')
        self.options.append(opt)


    def add_tcp_noop_option(self):
        '''
        Add a TCP no operation option
        '''
        opt = TCPOption({'kind': 1})

        self.options.append(opt)


    def add_tcp_eol_option(self):
        '''
        Add a TCP end of option list option
        '''
        opt = TCPOption({'kind': 0})

        self.add_tcp_noop_option()
        self.add_tcp_noop_option()
        self.add_tcp_noop_option()
        self.options.append(opt)
        self.data_offset += 1
        if self.data_offset > 15:
            raise err.MaxTCPHeaderSizeExceeded('Data offset greater than 16')


class TCPHandler(ipv4.IPv4Handler):
    '''
    Convenience layer for TCP functions

    A take on implementing basic custom TCP connection management

    RFCs:   793     TCP core RFC
            1122    Requirements for Internet Hosts
            2018    Selective Acknowledgement Options
            2525    Known TCP Implemenation Problems
            5681    Congestion Control
            6298    Computing the Retransmission Timer
            6691    MSS and TCP Options
            7414    Implementation Roadmap

    Todo:
    - prevent kernel from interfering with our connection
    - local port selection for client connections
    '''

    ##### define connection state constants #####
    # no connection state at all
    CLOSED = 0
    # represents waiting for a connection request from any remote TCP and port
    LISTEN = 1
    # represents waiting for a matching connection request after having sent a
    # connection request
    SYN_SENT = 2
    # represents waiting for a confirming connection request acknowledgment
    # after having both received and sent a connection request
    SYN_RECEIVED = 3
    # represents an open connection, data received can be delivered to the
    # user; the normal state for the data transfer phase of the connection.
    ESTABLISHED = 4
    # represents waiting for a connection termination request from the remote
    # TCP, or an acknowledgment of the connection termination request
    # previously sent
    FIN_WAIT_1 = 5
    # represents waiting for a connection termination request from remote TCP
    FIN_WAIT_2 = 6
    # represents waiting for a connection termination request from the local
    # user
    CLOSE_WAIT = 7
    # represents waiting for a connection termination request acknowledgment
    # from the remote TCP
    CLOSING = 8
    # represents waiting for an acknowledgment of the connection termination
    # request previously sent to the remote TCP (which includes an
    # acknowledgment of its connection termination request)
    LAST_ACK = 9
    # represents waiting for enough time to pass to be sure the remote TCP
    # received the acknowledgment of its connection termination request
    # -- not implemented here --
    TIME_WAIT = 10

    ##### define segment categories #####
    SEG_UNKNOWN = 0
    SEG_SYN = 1
    SEG_SYN_ACK = 2
    SEG_FIRST_ACK = 4
    SEG_PURE_ACK = 8
    SEG_ACK = 16
    SEG_DUP_ACK = 32
    SEG_FIN = 64
    SEG_RST = 128
    SEG_RETX = 256
    SEG_OOO = 512

    MAX_RWIN = 65535

    # CHANGED: maximum number of retransmissions of one segment before the
    # connection is aborted (was a magic number in __process_rtx_queue)
    MAX_RETRIES = 6

    # CHANGED: upper bound for the retransmission timeout (RFC 6298, 2.5)
    MAX_RTO = 60 * 10**9

    # CHANGED: lower bound for the retransmission timeout in ns (was a magic
    # number). RFC 6298 (2.4) recommends 1 s; Linux uses 200 ms. With small
    # RTTs every timeout costs ~1 s, so lowering this value (at your own
    # responsibility) improves throughput on lossy links considerably.
    MIN_RTO = 10**9

    # CHANGED: how long close() waits in FIN-WAIT-2 for the peer's FIN
    # (seconds; Linux uses 60 s as well, see tcp_fin_timeout)
    FIN_WAIT_2_TIMEOUT = 60

    # CHANGED: loss recovery states (see __process_segment)
    REC_NONE = 0
    REC_FAST = 1    # fast retransmit / fast recovery (RFC 5681, RFC 6582)
    REC_LOSS = 2    # after a retransmission timeout

    def __init__(self, interface, local_port=None, remote_ip=None, block=0,
                 t_out=3.0, debug=False):
        '''
        initialize TCP connection parameters

        :param interface: <str> local interface (name or address)
        :param local_port: local port

        Send Sequence Space

                   1         2          3          4
              ----------|----------|----------|----------
                     SND.UNA    SND.NXT    SND.UNA
                                          +SND.WND

        Receive Sequence Space

                       1          2          3
                   ----------|----------|----------
                          RCV.NXT    RCV.NXT
                                    +RCV.WND
        '''
        self.debug = debug
        # CHANGED: remember whether iptables rules have been installed, so
        # that only existing rules are removed again (see __unhide)
        self._hidden_out = False
        self._hidden_in = False
        self._interface = interface
        self._local_port = local_port
        self._remote_port = None
        self._remote_ip = remote_ip

        # retransmission queue
        # [{
        #   'segment': <TCPSegment>,
        #   'time': <int>,
        #   'delay': <int>
        # }, ...]
        self._rtx_queue = []

        self._rtx_timer = 0

        # out-of-order queue
        # {
        #   <Sequence Number>: <TCPSegment>,
        #   ...
        # }
        self._ooo_queue = {}

        # bytes in flight
        self._in_flight = 0

        # initial retransmission timeout 1s
        self._rto = self.MIN_RTO

        self._send_buffer = bytearray()
        self._recv_buffer = bytearray()

        # initial send sequence number
        self._iss = tools.get_rfc793_isn()

        # lowest unacknowledged sequence number
        self._snd_una = self._iss

        # sequence number of next segment to be sent
        self._snd_nxt = self._iss

        # sequence number of next segment to be received
        self._rcv_nxt = 0

        # receive urgent pointer
        self._rcv_up = None

        # initial receive sequence number
        self._irs = None

        self.state = self.CLOSED

        # list of functions to be implemented that handle incoming packets
        # in different connection states
        self._recv_seg_handlers = {
                self.LISTEN: self.__recv_listen,
                self.SYN_SENT: self.__recv_syn_sent,
                self.SYN_RECEIVED: self.__recv_syn_recv,
                self.ESTABLISHED: self.__recv_established,
                self.FIN_WAIT_1: self.__recv_fin_wait1,
                self.FIN_WAIT_2: self.__recv_fin_wait2,
                self.CLOSE_WAIT: self.__recv_close_wait,
                self.CLOSING: self.__recv_closing,
                self.LAST_ACK: self.__recv_last_ack,
                self.TIME_WAIT: self.__recv_time_wait
                }

        super().__init__(interface, remote_ip, block=0, t_out=t_out, proto=6)

        # CHANGED: clear error if the MTU of the interface cannot be determined
        if self.mtu is None:
            raise err.InvalidInterfaceException(
                    'cannot determine MTU of {}'.format(self.interface))
        self._mss = self.mtu - 40

        # receive window
        self._max_rwin = self.MAX_RWIN
        self._rcv_wnd = (self._max_rwin // self._mss) * self._mss

        # remote receive window
        self._rem_rwnd = 0

        # CHANGED: largest receive window ever announced by the peer (needed
        # for sender side silly window syndrome avoidance)
        self._max_rem_rwnd = 0

        # send window size (start with 1 MSS)
        self._snd_wnd = self._mss

        # slow start threshold
        self._ssthresh = 65535 << 8

        # round trip time
        self._rtt = None

        # smoothed round trip time
        self._srtt = None

        # rtt variance
        self._rttvar = None

        # duplicate ACK counter
        self._dup_ack_cnt = 0

        # CHANGED: loss recovery state and the highest sequence number sent
        # when recovery was entered ("recover" in RFC 6582)
        self._recovery = self.REC_NONE
        self._recover = self._iss
        # SND.UNA at the last cleanup of the retransmission queue
        self._rtx_una = self._iss

        # debug
        self.send_cnt = 0
        self.recv_cnt = 0


    def __del__(self):
        '''
        Remove iptables rules
        '''
        # CHANGED: only remove rules that have actually been added (the old
        # code ran iptables with 'None' as port/address for every handler)
        # and close the socket of the parent class, which was never done
        # because super().__del__() was not called
        try:
            self.__unhide()
        finally:
            super().__del__()


    def __unhide(self):
        '''
        CHANGED: remove the iptables rules installed by open() or listen()
        '''
        if getattr(self, '_hidden_out', False):
            tools.unhide_from_kernel(self.interface, self.remote_ip,
                    self.remote_port)
            self._hidden_out = False
        if getattr(self, '_hidden_in', False):
            tools.unhide_from_krnl_in(self.interface, self.local_ip,
                    self.local_port)
            self._hidden_in = False


    def info(self):
        '''
        Print debugging inormation
        '''
        print('MTU: {} -- RCV WIN: {} -- STATE: {}'.format(self.mtu,
            self._rcv_wnd, self.get_state_str()))
        print('LOCAL ADDR:', self.local_ip, self.local_port)
        print('REMOTE ADDR:', self.remote_ip, self.remote_port)
        print('ISN:', self._iss)
        print('NEXT RCV SEQNR:', self._rcv_nxt)
        print('NEXT SND SEQNR:', self._snd_nxt)
        print('UNACK:', self._snd_una)
        print('RCV BUFFER LEN:', len(self._recv_buffer))
        print('SND BUFFER LEN:', len(self._send_buffer))
        print('CWND:', self._snd_wnd)
        print('REM RCV WND:', self._rem_rwnd)
        print('BYTES IN FLIGHT:', self._in_flight)


    def get_state_str(self):
        '''
        Return the current state as string
        '''
        stat = {
            self.CLOSED: 'closed',
            self.LISTEN: 'listen',
            self.SYN_SENT: 'SYN sent',
            self.SYN_RECEIVED: 'SYN received',
            self.ESTABLISHED: 'established',
            self.FIN_WAIT_1: 'FIN wait 1',
            self.FIN_WAIT_2: 'FIN wait 2',
            self.CLOSE_WAIT: 'close wait',
            self.CLOSING: 'closing',
            self.LAST_ACK: 'last ACK',
            self.TIME_WAIT: 'time wait'
            }
        return stat.get(self.state, 'unknown!')


    def __get_remote_port(self):
        '''
        Getter for remote port
        '''
        return self._remote_port


    def __set_remote_port(self, remote_port):
        '''
        Setter for remote port
        '''
        if self._remote_port is None:
            self._remote_port = remote_port

    remote_port = property(__get_remote_port, __set_remote_port)


    def __get_local_port(self):
        '''
        Getter for local port
        '''
        return self._local_port


    def __set_local_port(self, local_port):
        '''
        Setter for local port
        '''
        if self._local_port is None:
            self._local_port = local_port

    local_port = property(__get_local_port, __set_local_port)


    @classmethod
    def listen(cls, interface, local_port, debug=False):
        '''
        Wait for incoming connections on interface and local port
        :param interface: interface (name or address) to listen on
        :param local_port: port number to bind to
        '''
        handler = cls(interface, local_port, debug=debug)
        handler.state = cls.LISTEN
        if handler.debug:
            tools.print_rgb('LISTEN on interface {} port {}'.format(
                interface, local_port),
                rgb=(127, 127, 127), bold=True)
        handler._hidden_in = tools.hide_from_krnl_in(handler.interface,
                handler.local_ip, handler.local_port)
        while True:
            handler.receive_segment()
            if handler.state == cls.ESTABLISHED:
                return handler


    def open(self, remote_ip, remote_port, local_port=None):
        '''
        Establish a TCP connection to a remote TCP server

        :param remote_ip: IP address of the server
        :param remote_port: TCP port to connect to
        :param local_port: local TCP port
        '''
        if self.state != self.CLOSED:
            raise err.NoTCPConnectionException('open() while status not closed')
        self.interface = tools.get_route_if_name(remote_ip)
        if local_port is not None:
            self.local_port = local_port
        else:
            self.local_port = tools.get_local_tcp_port()
        self.remote_ip = remote_ip
        self.remote_port = remote_port
        self._hidden_out = tools.hide_from_kernel(self.interface,
                self.remote_ip, self.remote_port)

        segment = TCPSegment()
        segment.src_port = self.local_port
        segment.dst_port = self.remote_port
        segment.seq_nr = self._snd_nxt
        segment.ack_nr = self._rcv_nxt
        segment.window = self._rcv_wnd
        segment.syn = 1
        segment.add_tcp_mss_option(self._mss)
        self.send_segment(segment)
        self.state = self.SYN_SENT
        if self.debug:
            tools.print_rgb('SYN-SENT to {}:{}'.format(
                self.remote_ip, self.remote_port),
                rgb=(127, 127, 127), bold=True)
        while self.state != self.CLOSED:
            self.receive_segment()
            if self.state == self.ESTABLISHED:
                break
        # CHANGED: a refused (RST) or timed out connection attempt returned
        # silently before; the caller could not tell that open() failed
        if self.state != self.ESTABLISHED:
            raise err.NoTCPConnectionException(
                    'connection to {}:{} failed (reset or timeout)'.format(
                        remote_ip, remote_port))


    def receive(self, size=MAX_RWIN, pass_on_error=True):
        '''
        Receive up to size bytes of data (returns b'' if nothing is available)
        :param size: if less or equal 0 read everything
        '''
        # CHANGED: The old loop dropped data: it copied size - len(result)
        # bytes but then removed size bytes from the receive buffer. If the
        # buffer already held size bytes or more, nothing was returned at
        # all. size <= 0 now really returns everything as documented.
        if size is None or size <= 0:
            size = None
        if size is None or len(self._recv_buffer) < size:
            self.receive_segment(pass_on_error)
        count = len(self._recv_buffer) if size is None else \
                min(size, len(self._recv_buffer))
        result = bytes(self._recv_buffer[:count])
        # CHANGED: delete in place instead of creating a new copy of the rest
        del self._recv_buffer[:count]

        old_wnd = self._rcv_wnd
        self._rcv_wnd = max(0, self._max_rwin - len(self._recv_buffer))
        # CHANGED: Send a window update if the window has been (nearly)
        # closed and now opened by a relevant amount (receiver side SWS
        # avoidance, RFC 1122 4.2.3.3). Without it, a peer that saw a zero
        # window had to wait for its persist timer.
        if count > 0 and old_wnd < self._max_rwin // 2 and \
                self._rcv_wnd - old_wnd >= min(self._max_rwin // 2,
                                               self._mss) and \
                self.state in (self.ESTABLISHED, self.FIN_WAIT_1,
                               self.FIN_WAIT_2):
            self.__send_window_update()
        return result


    def __send_window_update(self):
        '''
        CHANGED: send a pure ACK announcing the current receive window
        (unlike __send_ack this never changes the connection state)
        '''
        segment = TCPSegment()
        segment.ack = 1
        segment.src_port = self.local_port
        segment.dst_port = self.remote_port
        segment.seq_nr = self._snd_nxt
        segment.ack_nr = self._rcv_nxt
        segment.window = self._rcv_wnd
        self.send_segment(segment)


    def __get_send_payload(self, eff_snd_wnd):
        '''
        Implements Nagle's algorithm
        :param eff_snd_wnd: effective send window
        :returns: payload as bytes or None if payload < MSS and outstanding acks
        '''
        slen = min(self._mss, eff_snd_wnd)
        # There is still unacknowledged data: only send full sized segments
        if len(self._rtx_queue) > 0 and len(self._send_buffer) < self._mss:
            return None
        # CHANGED: The former branches all boiled down to "take
        # min(slen, len(buffer)) bytes". 'self._send_buffer =
        # self._send_buffer[slen:]' copied the complete remaining buffer for
        # every segment (O(n^2) for large transfers); 'del' works in place.
        count = min(slen, len(self._send_buffer))
        payload = bytes(self._send_buffer[:count])
        del self._send_buffer[:count]
        return payload


    def send(self, data, dont_frag=True):
        '''
        Send data over an established TCP connection
        '''
        if self.state == self.CLOSED:
            raise err.NoTCPConnectionException('send() while status closed')

        if self.remote_port is None:
            raise err.InvalidPortException('remote TCP port missing')

        if self.remote_ip is None:
            raise err.InvalidIPv4AddrException('None')

        self._send_buffer.extend(data)

        while True:
            if self.state == self.CLOSED:
                break

            # nothing to (re-)send anymore
            if len(self._send_buffer) == 0 and len(self._rtx_queue) == 0:
                break

            # receive acknowledgements
            self.receive_segment()
            if self.state == self.CLOSE_WAIT:
                self.close()
                break

            # CHANGED: no new data after our FIN has been sent; only wait for
            # outstanding acknowledgements
            if self.state not in (self.ESTABLISHED, self.CLOSE_WAIT):
                if len(self._send_buffer) > 0:
                    break
                continue

            if len(self._send_buffer) == 0:
                continue

            # CHANGED: The effective send window is
            #   min(cwnd, rwnd) - (SND.NXT - SND.UNA)
            # (RFC 5681 / RFC 793). Before, the window was computed *before*
            # the ACKs were processed, and an additional check
            # 'SND.NXT < SND.UNA + eff_snd_wnd' subtracted the data in flight
            # a second time - effectively only half of the congestion window
            # could ever be used.
            flight_size = tools.mod32(self._snd_nxt - self._snd_una)
            # CHANGED: Limited Transmit (RFC 3042): on the first and second
            # duplicate ACK one new segment may be sent each, so that enough
            # duplicate ACKs for a fast retransmit are generated even with a
            # small window (otherwise every loss ends in a timeout of >= 1 s).
            lim_tx = 0
            if self._recovery == self.REC_NONE:
                lim_tx = min(self._dup_ack_cnt, 2) * self._mss
            eff_snd_wnd = max(0, min(self._snd_wnd + lim_tx, self._rem_rwnd)
                              - flight_size)

            # send window full, do not send anything and wait for acks
            if eff_snd_wnd == 0:
                continue

            # CHANGED: Sender side silly window syndrome avoidance (RFC 1122
            # 4.2.3.4): do not send a segment smaller than one MSS unless all
            # buffered data fits or at least half of the peer's maximum
            # window can be used. Before, tiny segments (down to 1 byte) were
            # sent whenever a few bytes of window became available.
            if eff_snd_wnd < min(self._mss, len(self._send_buffer)) and \
                    eff_snd_wnd < self._max_rem_rwnd // 2:
                continue

            payload = self.__get_send_payload(eff_snd_wnd)
            if payload is None:
                continue

            if self.debug:
                tools.print_rgb('\teffective send window = {} bytes'.format(
                        eff_snd_wnd), rgb=(127, 127, 127))
            segment = TCPSegment()
            segment.payload = payload
            segment.src_port = self.local_port
            segment.dst_port = self.remote_port
            segment.ack = 1
            if len(segment.payload) < self._mss:
                segment.psh = 1
            segment.seq_nr = self._snd_nxt
            segment.ack_nr = self._rcv_nxt
            segment.window = self._rcv_wnd
            self.send_segment(segment)

        # CHANGED: data that could not be sent (or was never acknowledged
        # because the connection was reset/aborted) was silently discarded
        if len(self._send_buffer) > 0 or (self.state == self.CLOSED and
                                          self._snd_una != self._snd_nxt):
            unsent = len(self._send_buffer)
            self._send_buffer.clear()
            raise err.NoTCPConnectionException(
                    'connection {} while sending, {} bytes not sent'.format(
                        self.get_state_str(), unsent))


    def close(self):
        '''
        Close the connection
        '''
        if self.state == self.CLOSED:
            raise err.NoTCPConnectionException('invalid state: ' + \
                    self.get_state_str())
        # CHANGED: nothing to tear down if the connection is not synchronized
        if self.state in (self.LISTEN, self.SYN_SENT):
            self.state = self.CLOSED
            self._rtx_queue.clear()
            self.__unhide()
            return
        # CHANGED: Only send a FIN if none has been sent yet. Calling close()
        # in FIN-WAIT, CLOSING or LAST-ACK state sent a second FIN with a
        # wrong sequence number. In CLOSE-WAIT the next state is LAST-ACK
        # (RFC 793), not FIN-WAIT-1.
        if self.state in (self.ESTABLISHED, self.SYN_RECEIVED,
                          self.CLOSE_WAIT):
            segment = TCPSegment()
            segment.src_port = self.local_port
            segment.dst_port = self.remote_port
            segment.fin = 1
            segment.ack = 1
            segment.seq_nr = self._snd_nxt
            segment.ack_nr = self._rcv_nxt
            segment.window = self._rcv_wnd
            self.send_segment(segment)
            if self.state == self.CLOSE_WAIT:
                self.state = self.LAST_ACK
            else:
                self.state = self.FIN_WAIT_1
        # CHANGED: Also wait in CLOSING state until our FIN is acknowledged.
        # The FIN is retransmitted by the retransmission queue and the
        # connection is aborted after MAX_RETRIES; FIN-WAIT-2 (peer does not
        # send its FIN) is limited by FIN_WAIT_2_TIMEOUT.
        fin_wait_2_since = None
        while self.state not in (self.TIME_WAIT, self.CLOSED):
            self.receive_segment()
            if self.state == self.FIN_WAIT_2:
                if fin_wait_2_since is None:
                    fin_wait_2_since = time_ns()
                elif time_ns() - fin_wait_2_since > \
                        self.FIN_WAIT_2_TIMEOUT * 10**9:
                    break
        if self.state != self.CLOSED:
            self.state = self.CLOSED
        self._rtx_queue.clear()
        self.__unhide()
        if self.debug:
            tools.print_rgb('connection CLOSED',
                    rgb=(127, 127, 127), bold=True)


    def abort(self):
        '''
        Actively reset the connection and send RST
        '''
        # CHANGED: without a peer (e.g. in LISTEN state) building the RST
        # segment failed because the remote port/address were None
        if self.state not in (self.CLOSED, self.LISTEN) and \
                self.remote_port is not None and self.remote_ip is not None:
            segment = TCPSegment()
            segment.src_port = self.local_port
            segment.dst_port = self.remote_port
            segment.rst = 1
            segment.seq_nr = self._snd_nxt
            segment.window = self._rcv_wnd
            self.send_segment(segment)
        self.state = self.CLOSED
        # CHANGED: nothing will ever be retransmitted after a reset
        self._rtx_queue.clear()
        self._in_flight = 0


    def __send_ack(self):
        '''
        Send acknowledgement
        '''
        answer = TCPSegment()
        answer.ack = 1
        if self.state == self.CLOSE_WAIT:
            answer.fin = 1
            if self.debug:
                tools.print_rgb('\n\tentering LAST-ACK state',
                        rgb=(127, 127, 127), bold=True)
            self.state = self.LAST_ACK
        if self.state == self.SYN_RECEIVED:
            # CHANGED: If our SYN-ACK has already been sent (the peer
            # retransmitted its SYN), retransmit the queued SYN-ACK. Before, a
            # second SYN-ACK with the already advanced SND.NXT as sequence
            # number was created and queued.
            if self._snd_nxt != self._iss and len(self._rtx_queue) > 0:
                return self.__retransmit(self._rtx_queue[0])
            answer.syn = 1
            answer.add_tcp_mss_option(self._mss)
        answer.src_port = self.local_port
        answer.dst_port = self.remote_port
        answer.window = self._rcv_wnd
        answer.seq_nr = self._snd_nxt
        answer.ack_nr = self._rcv_nxt
        return self.send_segment(answer)


    def __recv_listen(self, segment: TCPSegment):
        '''
        Process incoming segment in LISTEN state
        :param packet: Incoming packet
        '''
        conditions = (
                segment.ack == 0,
                segment.rst == 0,
                segment.fin == 0,
                segment.syn == 1
                )

        if all(conditions):
            seg_mss = segment.get_mss()
            if seg_mss is not None:
                if seg_mss < self._mss:
                    self._mss = seg_mss
            else:
                self._mss = 536
            # CHANGED: initial cwnd = 1 (negotiated) MSS; before, it kept the
            # old value if no MSS option was present
            self._snd_wnd = self._mss
            self._irs = segment.seq_nr
            self._rcv_nxt = self._irs
            self.remote_port = segment.src_port
            self.state = self.SYN_RECEIVED
            if self.debug:
                tools.print_rgb('\n\tentering SYN-RECEIVED state',
                        rgb=(127, 127, 127), bold=True)
            return segment
        return None


    def __recv_syn_sent(self, segment: TCPSegment):
        '''
        Process incoming segment in SYN_SENT state
        :param packet: Incoming packet
        '''
        # CHANGED: RFC 793 p. 66: an ACK that does not acknowledge our SYN is
        # not acceptable - such segments (incl. RSTs) are dropped. Before,
        # any SYN-ACK or RST was accepted (e.g. from old connections).
        if segment.ack == 1 and segment.ack_nr != self._snd_nxt:
            return None

        conditions = (
                segment.ack == 1,
                segment.rst == 0,
                segment.fin == 0,
                segment.syn == 1
                )

        if all(conditions):
            seg_mss = segment.get_mss()
            if seg_mss is not None:
                if seg_mss < self._mss:
                    self._mss = seg_mss
            else:
                # CHANGED: default MSS if no option is present (RFC 1122)
                self._mss = 536
            # CHANGED: initial cwnd = 1 negotiated MSS
            self._snd_wnd = self._mss
            self._irs = segment.seq_nr
            self._rcv_nxt = self._irs
            self.remote_port = segment.src_port
            self.state = self.ESTABLISHED
            if self.debug:
                tools.print_rgb('\n\tentering ESTABLISHED state',
                        rgb=(127, 127, 127), bold=True)
            return segment
        # CHANGED: an RST is only acceptable if it acknowledges our SYN
        if segment.rst == 1 and segment.ack == 1:
            if self.debug:
                tools.print_rgb('\n\tRST received, entering CLOSED state',
                        rgb=(127, 127, 127), bold=True)
            self.state = self.CLOSED
            return segment
        return None


    def __recv_syn_recv(self, segment: TCPSegment):
        '''
        Process incoming segment in SYN_RECV state
        :param packet: Incoming packet
        '''
        # CHANGED: a FIN with ACK is processed like in ESTABLISHED state
        # (RFC 793 p. 75: enter CLOSE-WAIT). Before, the connection went into
        # FIN-WAIT-1, which is the state for a *locally* initiated close.
        # Segments without ACK are dropped (RFC 793 p. 72).
        conditions = (
                segment.ack == 1,
                segment.rst == 0,
                segment.syn == 0
                )

        if all(conditions):
            # CHANGED: the ACK has to acknowledge our SYN-ACK
            if not self.__ack_acceptable(segment.ack_nr):
                return None
            self.state = self.ESTABLISHED
            if self.debug:
                tools.print_rgb('\n\tentering ESTABLISHED state',
                        rgb=(127, 127, 127), bold=True)
            if segment.fin == 1:
                self.state = self.CLOSE_WAIT
                if self.debug:
                    tools.print_rgb(
                            '\n\tFIN received, entering CLOSE-WAIT state',
                            rgb=(127, 127, 127), bold=True)
            return segment
        if segment.syn == 1 and segment.rst == 0:
            # probably a retransmission
            return segment
        if segment.rst == 1:
            self.state = self.LISTEN
            if self.debug:
                tools.print_rgb('\n\tRST received, entering LISTEN state',
                        rgb=(127, 127, 127), bold=True)
            return segment
        return None


    def __recv_established(self, segment: TCPSegment):
        '''
        Process incoming segment in ESTABLISHED state
        :param packet: Incoming packet
        '''
        conditions = (
                segment.ack == 1,
                segment.rst == 0,
                segment.syn == 0
                )

        if all(conditions):
            if segment.fin == 1:
                self.state = self.CLOSE_WAIT
                if self.debug:
                    tools.print_rgb('\n\tFIN received, entering CLOSE-WAIT state',
                            rgb=(127, 127, 127), bold=True)
            return segment
        if segment.rst == 1:
            if self.debug:
                tools.print_rgb('\n\tRST received, aborting connection',
                        rgb=(127, 127, 127), bold=True)
            self.state = self.CLOSED
            return segment
        return None


    def __recv_fin_wait1(self, segment: TCPSegment):
        '''
        Process incoming segment in FIN_WAIT_1 state
        :param packet: Incoming packet
        '''
        conditions = (
                segment.ack == 1,
                segment.rst == 0,
                segment.syn == 0
                )

        if all(conditions):
            # CHANGED: Only an ACK of our FIN leads to FIN-WAIT-2 (RFC 793
            # p. 73). Before, any ACK (e.g. for data sent before the FIN) was
            # taken as acknowledgement of the FIN. FIN + ACK of our FIN leads
            # to TIME-WAIT, a FIN without ACK of our FIN to CLOSING.
            fin_acked = segment.ack_nr == self._snd_nxt
            if fin_acked:
                self.state = self.FIN_WAIT_2
                if self.debug:
                    tools.print_rgb('\n\tentering FIN-WAIT-2 state',
                            rgb=(127, 127, 127), bold=True)
            if segment.fin == 1:
                self.state = self.TIME_WAIT if fin_acked else self.CLOSING
                if self.debug:
                    tools.print_rgb('\n\tFIN received, entering {} state'.format(
                            self.get_state_str()),
                            rgb=(127, 127, 127), bold=True)
            return segment
        if segment.rst == 1:
            if self.debug:
                tools.print_rgb('\n\tRST received, aborting connection',
                        rgb=(127, 127, 127), bold=True)
            self.state = self.CLOSED
            return segment
        return None


    def __recv_fin_wait2(self, segment: TCPSegment):
        '''
        Process incoming segment in FIN_WAIT2 state
        :param packet: Incoming packet
        '''
        conditions = (
                segment.ack == 1,
                segment.rst == 0,
                segment.syn == 0
                )

        if all(conditions):
            if segment.fin == 1:
                self.state = self.TIME_WAIT
                if self.debug:
                    tools.print_rgb('\n\tFIN received, entering TIME-WAIT state',
                            rgb=(127, 127, 127), bold=True)
            return segment
        if segment.rst == 1:
            self.state = self.CLOSED
            if self.debug:
                tools.print_rgb('\n\tRST received, entering CLOSED state',
                        rgb=(127, 127, 127), bold=True)
        return None


    def __recv_close_wait(self, segment: TCPSegment):
        '''
        Process incoming segment in CLOSE_WAIT state
        :param packet: Incoming packet
        '''
        # CHANGED: also accept retransmitted FINs (our ACK may have been
        # lost); they were dropped before and never acknowledged
        conditions = (
                segment.ack == 1,
                segment.rst == 0,
                segment.syn == 0
                )

        if all(conditions):
            return segment
        if segment.rst == 1:
            self.state = self.CLOSED
            if self.debug:
                tools.print_rgb('\n\tRST received, entering CLOSED state',
                        rgb=(127, 127, 127), bold=True)
            return segment
        return None


    def __recv_closing(self, segment: TCPSegment):
        '''
        Process incoming segment in CLOSING state
        :param packet: Incoming packet
        '''
        # CHANGED: only the ACK of our FIN ends the CLOSING state
        if segment.ack == 1 and segment.ack_nr == self._snd_nxt:
            self.state = self.TIME_WAIT
            if self.debug:
                tools.print_rgb('\n\tentering TIME-WAIT state',
                        rgb=(127, 127, 127), bold=True)
            return segment
        if segment.rst == 1:
            self.state = self.CLOSED
            return segment
        # still process retransmitted FINs etc. (they will be acknowledged)
        if segment.ack == 1:
            return segment
        return None


    def __recv_time_wait(self, segment: TCPSegment):
        '''
        Process incoming segment in TIME_WAIT state
        :param packet: Incoming packet
        '''
        if self.debug:
            tools.print_rgb('\n\treceived segment in TIME-WAIT state, sending RST',
                    rgb=(127, 127, 127), bold=True)
            tools.print_rgb('\n\tdroped segment SEQ {}'.format(segment.ack_nr),
                    rgb=(127, 127, 127))
        # CHANGED: this assignment was indented into the 'if self.debug'
        # block, so the state only changed with debugging enabled
        self.state = self.CLOSED
        return None


    def __recv_last_ack(self, segment: TCPSegment):
        '''
        Process incoming segment in LAST_ACK state
        :param packet: Incoming packet
        '''
        # CHANGED: only the ACK of our FIN closes the connection
        if segment.ack == 1 and segment.ack_nr == self._snd_nxt:
            self.state = self.CLOSED
            if self.debug:
                tools.print_rgb('\n\tentering CLOSED state',
                        rgb=(127, 127, 127), bold=True)
            self.__unhide()
            return segment
        if segment.ack == 1 and segment.rst == 0:
            # e.g. a retransmitted FIN - process it so that it is acknowledged
            return segment
        if segment.rst == 1:
            self.state = self.CLOSED
            return segment
        return None


    def __ack_acceptable(self, ack_nr):
        '''
        CHANGED: new helper - SND.UNA < ack_nr <= SND.NXT (RFC 793)
        '''
        return tools.tcp_sn_lt(self._snd_una, ack_nr) and \
                not tools.tcp_sn_gt(ack_nr, self._snd_nxt)


    def __retransmit(self, rtx_entry, dont_frag=True):
        '''
        CHANGED: new helper - retransmit the segment of a retransmission queue
        entry. ACK number and window are updated to the current values (the
        old code resent stale values) and the entry is marked as
        retransmitted, so that no RTT sample is taken from it (Karn's
        algorithm, RFC 6298 section 3). Before, fast retransmits did not mark
        the segment and produced wrong RTT samples.
        '''
        segment = rtx_entry['segment']
        if segment.ack == 1:
            segment.ack_nr = self._rcv_nxt
            segment.window = self._rcv_wnd
        rtx_entry['rtx'] = True
        rtx_entry['time'] = time_ns()
        return super().send(segment, dont_frag)


    def __clean_rtx_queue(self):
        '''
        remove acknowledged segments from rtx_queue

        CHANGED (rewritten):
        - A segment was considered acknowledged if SND.UNA > SEQ + LEN - 1.
          For segments without payload (SYN, FIN) this is true for
          SND.UNA == SEQ, i.e. *before* they were acknowledged, so a lost FIN
          was never retransmitted. The SYN/FIN flags now count as one
          sequence number each.
        - Partially acknowledged segments were truncated with
          payload[SND.UNA:], i.e. the absolute sequence number was used as
          index, which removed (nearly) all data, and the sequence number of
          the segment was not advanced. Now exactly the acknowledged bytes are
          removed and SEQ is set to SND.UNA.
        - Only one RTT sample per ACK is taken (from the most recently sent,
          not retransmitted segment acknowledged by it) and never from
          retransmitted segments (Karn).
        - The retransmission timer is restarted whenever new data is
          acknowledged (RFC 6298 5.3), also for partial acknowledgements.
        - The queue is ordered by sequence numbers, so processing stops at the
          first segment that is not acknowledged.
        '''
        now = time_ns()
        rtt_sample = None
        acked_new = False
        acked_cnt = 0
        for rtx_entry in self._rtx_queue:
            segment = rtx_entry['segment']
            seg_end = tools.mod32(segment.seq_nr + segment.length +
                                  segment.syn + segment.fin)
            if not tools.tcp_sn_lt(self._snd_una, seg_end):
                # completely acknowledged
                self._in_flight -= segment.length
                if not rtx_entry['rtx']:
                    rtt_sample = now - rtx_entry['time']
                acked_new = True
                acked_cnt += 1
                if self.debug:
                    tools.print_rgb(
                            '\tremoving segment from retransmission queue',
                            rgb=(127, 127, 127))
                    tools.print_rgb('\t\tSEQNR {} ACKNR {} UNA {}'.format(
                        segment.seq_nr, segment.ack_nr, self._snd_una),
                        rgb=(127, 127, 127))
                continue
            if tools.tcp_sn_lt(segment.seq_nr, self._snd_una):
                # partially acknowledged
                acked_len = tools.mod32(self._snd_una - segment.seq_nr)
                segment.payload = segment.payload[acked_len:]
                segment.seq_nr = self._snd_una
                self._in_flight -= acked_len
                if not rtx_entry['rtx']:
                    rtt_sample = now - rtx_entry['time']
                acked_new = True
                if self.debug:
                    tools.print_rgb(
                            '\ttruncating segment payload in rtx queue by '
                            '{} bytes'.format(acked_len), rgb=(127, 100, 100))
            break
        if acked_cnt > 0:
            del self._rtx_queue[:acked_cnt]
        self._in_flight = max(0, self._in_flight)
        if rtt_sample is not None:
            self.__calc_rto(rtt_sample)
        if acked_new:
            self._rtx_timer = now if len(self._rtx_queue) > 0 else 0


    def __process_rtx_queue(self, dont_frag=True, pass_on_error=True):
        '''
        resend unacknowledged segments if rto is exceeded

        CHANGED: Fast retransmit has been moved to __fast_retransmit(); this
        method only handles retransmission timeouts now. Changes:
        - ssthresh = max(FlightSize / 2, 2 * SMSS) as stated in the comment
          (RFC 5681 eq. 4). The code used cwnd instead of FlightSize, which
          is exactly the mistake the RFC warns about.
        - ssthresh is only reduced on the first timeout of a segment; for
          further timeouts of the same segment it is held constant (RFC 5681
          section 3.1).
        - after abort() nothing is sent anymore (the segment was still
          retransmitted after the RST before).
        '''
        if len(self._rtx_queue) == 0:
            return
        if self.state == self.CLOSED:
            self._rtx_queue.clear()
            return
        if self._rtx_timer == 0:
            return

        rtx_entry = self._rtx_queue[0]
        curr_time = time_ns()
        if self._rtx_timer + (self._rto << rtx_entry['delay']) >= curr_time:
            return

        # Timeout!
        if rtx_entry['delay'] >= self.MAX_RETRIES:
            if self.debug:
                tools.print_rgb('\tmaximum number of retransmissions '
                                'exceeded, aborting connection',
                                rgb=(255, 50, 50), bold=True)
            self.abort()
            return

        if rtx_entry['delay'] == 0:
            flight_size = tools.mod32(self._snd_nxt - self._snd_una)
            self._ssthresh = max(flight_size // 2, 2 * self._mss)
        # loss window: 1 segment (RFC 5681 section 3.1)
        self._snd_wnd = self._mss
        # CHANGED: every segment sent before the timeout is regarded as lost;
        # further partial ACKs up to 'recover' trigger the retransmission of
        # the next segment (see __process_segment). No fast retransmit for
        # duplicate ACKs caused by these segments (RFC 6582 section 3.2).
        self._recovery = self.REC_LOSS
        self._recover = self._snd_nxt
        self._dup_ack_cnt = 0
        if self.debug:
            tools.print_rgb(
                '\tretransmission timeout exceeded, resend segment',
                rgb=(255, 50, 50), bold=True)
            tools.print_rgb(
                    '\t\tSEQNR {} ACKNR {} WAITT {} ns RTO {} ns'.format(
                    rtx_entry['segment'].seq_nr,
                    rtx_entry['segment'].ack_nr,
                    curr_time - self._rtx_timer,
                    self._rto), rgb=(255, 50, 50))
            tools.print_rgb(
                '\t\tset SND_WND {} SSTHRESH {}'.format(
                    self._snd_wnd, self._ssthresh),
                rgb=(150, 50, 50), bold=True)
        self.__retransmit(rtx_entry, dont_frag)
        self._rtx_timer = curr_time
        rtx_entry['delay'] += 1


    def __fast_retransmit(self):
        '''
        CHANGED: new method - fast retransmit on the third duplicate ACK
        (RFC 5681 section 3.2 steps 2 and 3, RFC 6582 section 3.2 step 2)

        The old implementation retransmitted on every third duplicate ACK and
        halved cwnd each time, so a single loss with a large window collapsed
        cwnd to 2 * SMSS. Fast recovery (window inflation) was missing.
        '''
        if len(self._rtx_queue) == 0:
            return
        flight_size = tools.mod32(self._snd_nxt - self._snd_una)
        self._ssthresh = max(flight_size // 2, 2 * self._mss)
        self.__retransmit(self._rtx_queue[0])
        self._rtx_timer = time_ns()
        # inflate cwnd by the 3 segments that have left the network
        self._snd_wnd = self._ssthresh + 3 * self._mss
        self._recovery = self.REC_FAST
        self._recover = self._snd_nxt
        if self.debug:
            tools.print_rgb('\ttriple DUP-ACK: resending {}'.format(
                    self._rtx_queue[0]['segment'].seq_nr),
                    rgb=(255, 50, 50), bold=True)
            tools.print_rgb('\tset slow start threshold to {}'.format(
                self._ssthresh), rgb=(224, 127, 127))


    def __on_new_ack(self, acked):
        '''
        CHANGED: new method - congestion control for an ACK that acknowledges
        acked bytes of new data (SND.UNA has already been advanced and the
        retransmission queue cleaned).

        The old code increased cwnd for *every* acceptable segment, including
        data segments of the peer and ACKs that did not acknowledge anything
        new. RFC 5681 only allows growth for ACKs of new data:
          slow start:            cwnd += min(N, SMSS)
          congestion avoidance:  cwnd += SMSS * SMSS / cwnd  (at least 1 byte)
        '''
        self._dup_ack_cnt = 0
        if self._recovery != self.REC_NONE:
            if not tools.tcp_sn_lt(self._snd_una, self._recover):
                # full acknowledgement: leave recovery
                if self._recovery == self.REC_FAST:
                    # RFC 6582 section 3.2 step 3, option (1)
                    flight_size = tools.mod32(self._snd_nxt - self._snd_una)
                    self._snd_wnd = min(self._ssthresh,
                                        max(flight_size, self._mss)
                                        + self._mss)
                self._recovery = self.REC_NONE
                if self.debug:
                    tools.print_rgb('\tleaving loss recovery, cwnd = {}'.format(
                        self._snd_wnd), rgb=(127, 127, 127))
                return
            # partial acknowledgement: the next segment has been lost as well
            if len(self._rtx_queue) > 0:
                self.__retransmit(self._rtx_queue[0])
            if self._recovery == self.REC_FAST:
                # RFC 6582 section 3.2 step 4: deflate by the amount of new
                # data acknowledged, add back one SMSS if >= SMSS was acked
                self._snd_wnd = max(self._mss, self._snd_wnd - acked +
                                    (self._mss if acked >= self._mss else 0))
                return
            # REC_LOSS: grow cwnd by slow start below

        if self._snd_wnd < self._ssthresh:
            # Slow Start
            self._snd_wnd += min(acked, self._mss)
            if self.debug:
                tools.print_rgb('\tSLOW_START: cwnd = {} bytes'.format(
                    self._snd_wnd), rgb=(127, 127, 127))
        else:
            # Congestion Avoidance
            self._snd_wnd += max(1, self._mss * self._mss // self._snd_wnd)
            if self.debug:
                tools.print_rgb('\tAIMD: cwnd = {} bytes'.format(
                            self._snd_wnd), rgb=(127, 127, 127))


    def send_segment(self, segment, dont_frag=True):
        '''
        Send a single TCP segment to remote host
        Remote port and remote IP must be set appropriately

        :param segment: <TCPSegment> segment to send
        :param dont_frag: Add DF Flag in IP header?
        '''
        ack_len = segment.length
        # SYN and FIN are treated as 1 virtual byte
        if segment.syn == 1 or segment.fin == 1:
            ack_len += 1
        if ack_len > 0:
            self._in_flight += segment.length
            if len(self._rtx_queue) == 0:
                self._rtx_timer = time_ns()
            # CHANGED: 'rtx' marks retransmitted segments (Karn's algorithm)
            self._rtx_queue.append({'segment': segment,
                                    'time': time_ns(),
                                    'delay': 0,
                                    'rtx': False})
        self._snd_nxt = tools.mod32(self._snd_nxt + ack_len)
        if self.debug:
            tools.print_rgb(
                    '\n-{:->9}-Bytes--SEQ-{:-<10}--ACK-{:-<10}'.format(
                        segment.length,
                        segment.seq_nr,
                        segment.ack_nr) + \
                        '--RWND-{:-<8}--FLAGS-{:-<15}> '.format(
                        segment.window,
                        segment.get_flag_str()), rgb=(50, 255, 50), bold=True)
        # CHANGED: never return a negative number of payload bytes if the
        # frame could not be sent (send() returns 0 in that case)
        return max(0, super().send(segment, dont_frag) -
                   segment.data_offset * 4)


    def __get_cat_str(self, cat_bitmap):
        '''
        Return a string representation of the category bitmap
        :param cat_bitmap: category bitmap
        '''
        cat_list = []
        if cat_bitmap == self.SEG_UNKNOWN:
            return 'unknown'
        if cat_bitmap & self.SEG_SYN:
            cat_list.append('SYN')
        if cat_bitmap & self.SEG_SYN_ACK:
            cat_list.append('SYN-ACK')
        if cat_bitmap & self.SEG_DUP_ACK:
            cat_list.append('DUP-ACK')
        if cat_bitmap & self.SEG_FIN:
            cat_list.append('FIN')
        if cat_bitmap & self.SEG_FIRST_ACK:
            cat_list.append('FIRST-ACK')
        if cat_bitmap & self.SEG_ACK:
            cat_list.append('ACK')
        if cat_bitmap & self.SEG_PURE_ACK:
            cat_list.append('PURE-ACK')
        if cat_bitmap & self.SEG_RST:
            cat_list.append('RST')
        if cat_bitmap & self.SEG_RETX:
            cat_list.append('RETRANS')
        if cat_bitmap & self.SEG_OOO:
            cat_list.append('OOO')
        return '|'.join(cat_list)


    def __categorize_segment(self, segment: TCPSegment):
        '''
        Categorize segment, OR-ing all category flags together and return result

        :param segment: segment to evaluate
        '''
        result = 0
        seg_size = segment.length
        if segment.syn == 1 and segment.ack == 0:
            result |= self.SEG_SYN
        if segment.syn == 1 and segment.ack == 1:
            result |= self.SEG_SYN_ACK
        if segment.rst == 1:
            result |= self.SEG_RST
        if segment.fin == 1:
            result |= self.SEG_FIN
        if seg_size == 0 \
                and segment.ack_nr == self._snd_una \
                and segment.window == self._rem_rwnd \
                and self._rcv_nxt != 0 \
                and self._snd_una != self._snd_nxt \
                and result == 0:
            # CHANGED: RFC 5681 requires outstanding data for a duplicate ACK
            # (SND.UNA != SND.NXT). 'SND.NXT != ISS' was true for the whole
            # connection, so every window probe/keep-alive while no data was
            # outstanding was counted as duplicate ACK.
            result |= self.SEG_DUP_ACK
        if result == 0 and self._is_in_rcv_seq_space(segment):
            if seg_size == 0:
                if segment.ack_nr == tools.mod32(self._iss + 1):
                    result |= self.SEG_FIRST_ACK
                result |= self.SEG_PURE_ACK
            result |= self.SEG_ACK
        if tools.tcp_sn_lt(segment.seq_nr, self._rcv_nxt):
            result |= self.SEG_RETX
        if tools.tcp_sn_lt(self._rcv_nxt, segment.seq_nr):
            result |= self.SEG_OOO
        return result


    def receive_segment(self, pass_on_error=True):
        '''
        Reveive a single TCP segment
        local port and local IP must be set appropriately

        :param pass_on_error: <bool> return None if non-blocking socket does
                                     not receive anything
        '''
        if self.state == self.CLOSED:
            # do not process any segments if connection is closed
            return None

        self.__process_rtx_queue()
        # CHANGED: the retransmission timer may have aborted the connection
        if self.state == self.CLOSED:
            return None

        if self.local_port is None:
            raise err.InvalidPortException('local TCP port missing')

        if self.local_ip is None:
            raise err.InvalidIPv4AddrException('None')

        packet = super().receive(pass_on_error)
        if packet is None:
            return None

        # CHANGED: malformed segments from the network raised exceptions
        # (or caused endless loops) inside the state machine
        try:
            segment = TCPSegment.from_packet(packet)
        except (err.InvalidHeaderValueException, IndexError, ValueError,
                struct.error) as ex:
            if pass_on_error:
                if self.debug:
                    tools.print_rgb('\n\tmalformed segment dropped: {}'.format(
                        ex), rgb=(199, 30, 30))
                return None
            raise ex
        if segment.dst_port != self.local_port:
            return None

        if self.remote_port is not None:
            if segment.src_port != self.remote_port:
                return None

        # CHANGED: Verify the checksum *before* the state handler runs. The
        # handlers change the state (e.g. on RST/FIN), so a corrupted segment
        # could tear down the connection although it was discarded afterwards.
        # Frames whose checksum has not been calculated yet by the sending
        # local kernel (checksum offloading, see EthernetHandler) cannot be
        # verified and are accepted.
        if not self.rx_csum_not_ready and not segment.verify_checksum():
            if self.debug:
                tools.print_rgb('\n\t!invalid TCP checksum!',
                        rgb=(199, 30, 30))
            return None

        # CHANGED: In synchronized states an RST is only accepted if its
        # sequence number lies in the receive window (RFC 793 p. 37,
        # RFC 5961). Otherwise everybody who knows the ports could reset the
        # connection with an arbitrary sequence number.
        if segment.rst == 1 and \
                self.state not in (self.LISTEN, self.SYN_SENT) and \
                not self._is_in_rcv_seq_space(segment):
            if self.debug:
                tools.print_rgb('\n\tRST outside receive window dropped',
                        rgb=(199, 30, 30))
            return None

        if self.state not in [self.SYN_SENT, self.LISTEN] and self.debug:
            if not self._is_in_rcv_seq_space(segment):
                tools.print_rgb('\n\treceived segment out of sequence space',
                        rgb=(199, 30, 30))
                tools.print_rgb(f'\tseq nr: {segment.seq_nr}',
                        rgb=(199, 30, 30))
                tools.print_rgb(f'\texpected: {self._rcv_nxt}',
                        rgb=(199, 30, 30))
                tools.print_rgb(f'\twindow: {self._rcv_wnd}',
                        rgb=(199, 30, 30))

        next_seg = self._recv_seg_handlers[self.state](segment)

        if next_seg is None:
            if self.debug:
                tools.print_rgb('\n\t!segment discarded by state handler!',
                        rgb=(199, 30, 30))
                tools.print_rgb(f'\tSTATE: {self.get_state_str()}',
                        rgb=(199, 30, 30), bold=True)
            return None

        if self.state == self.SYN_RECEIVED:
            self.remote_ip = packet.src_addr

        return self.__process_segment(next_seg)


    def __extend_recv_buffer(self, next_seg):
        '''
        Add payload data of next_seg to the receive buffer and
        update the receive window

        :param next_seg: TCP segment to be processed
        '''
        pl_len = next_seg.length
        if pl_len > 0:
            self._recv_buffer.extend(next_seg.payload)
            # CHANGED: The window is the free space in the receive buffer.
            # Before, the *complete* buffer length was subtracted from the
            # already reduced window on every segment, so buffered bytes were
            # counted several times and the window closed much too early
            # (which throttled the peer).
            self._rcv_wnd = max(0, self._max_rwin - len(self._recv_buffer))


    def __process_segment(self, next_seg):
        '''
        Categorize and process incoming or buffered TCP segment

        :param next_seg: TCP segment to process
        '''
        # CHANGED: Trim data that has already been received from the start of
        # the segment (e.g. a retransmission that overlaps new data). Before,
        # such segments were categorized as retransmission and dropped
        # completely, including their new data.
        if next_seg.length > 0 and self._irs is not None and \
                tools.tcp_sn_lt(next_seg.seq_nr, self._rcv_nxt) and \
                tools.tcp_sn_lt(self._rcv_nxt, tools.mod32(
                    next_seg.seq_nr + next_seg.length)):
            overlap = tools.mod32(self._rcv_nxt - next_seg.seq_nr)
            next_seg.payload = next_seg.payload[overlap:]
            next_seg.seq_nr = self._rcv_nxt

        seg_cat = self.__categorize_segment(next_seg)
        in_order = not seg_cat & self.SEG_RETX and not seg_cat & self.SEG_OOO

        if in_order:
            self.__extend_recv_buffer(next_seg)
            # advance self._rcv_nxt
            self._rcv_nxt = tools.mod32(self._rcv_nxt + next_seg.length)
            # SYN and FIN flag are treated as one virtual byte
            if next_seg.syn == 1 or next_seg.fin == 1:
                self._rcv_nxt = tools.mod32(self._rcv_nxt + 1)
            # now process previously received out-of-order segments
            if len(self._ooo_queue) > 0:
                self.__process_ooo_queue()

        # CHANGED: Only accept ACKs with SND.UNA < SEG.ACK <= SND.NXT
        # (RFC 793 p. 72). Before, SND.UNA was set to any ACK number >=
        # SND.UNA, even to ACKs for data that has never been sent, and also
        # for segments without ACK flag (e.g. the initial SYN, whose ACK
        # field is undefined).
        acked = 0
        if next_seg.ack == 1 and self.__ack_acceptable(next_seg.ack_nr):
            acked = tools.mod32(next_seg.ack_nr - self._snd_una)
            # CHANGED: the SYN occupies one sequence number but is no data;
            # it must not increase cwnd (cwnd = MSS + 1 led to 1 byte segments)
            if self._snd_una == self._iss:
                acked -= 1
            self._snd_una = next_seg.ack_nr

        if not seg_cat & self.SEG_RETX:
            # update remote receive window, if necessary
            if self._rem_rwnd != next_seg.window:
                self._rem_rwnd = next_seg.window
                self._max_rem_rwnd = max(self._max_rem_rwnd, self._rem_rwnd)

        if self.debug:
            tools.print_rgb(
                    '\n<{:->9}-Bytes--SEQ-{:-<10}--ACK-{:-<10}'.format(
                        next_seg.length,
                        next_seg.seq_nr,
                        next_seg.ack_nr) + \
                        '--RWND-{:-<8}--FLAGS-{:-<16}'.format(
                        next_seg.window,
                        next_seg.get_flag_str()),
                    rgb=(150, 150, 255), bold=True)
            tools.print_rgb('\tsegment categories: [{}]'.format(
                    self.__get_cat_str(seg_cat)),
                    rgb=(75, 75, 127), bold=True)

        # CHANGED: Clean the retransmission queue whenever new data has been
        # acknowledged - also if the segment itself is a retransmission or
        # out of order (its ACK field is valid nevertheless). Before, the
        # queue was only cleaned for in-order segments.
        if acked > 0 or self._snd_una != self._rtx_una:
            self.__clean_rtx_queue()
            self._rtx_una = self._snd_una
        if acked > 0:
            self.__on_new_ack(acked)

        # only acknowledge if segment is not a pure ACK and not a reset
        if not seg_cat & self.SEG_PURE_ACK \
                and not seg_cat & self.SEG_RST \
                and not seg_cat & self.SEG_DUP_ACK:
            self.__send_ack()

        if seg_cat & self.SEG_DUP_ACK:
            # duplicate ACK received
            # CHANGED: fast retransmit only on the *third* duplicate ACK and
            # only once per loss event (RFC 5681 3.2, RFC 6582 3.2 step 2);
            # every further duplicate ACK during fast recovery inflates cwnd
            # by one SMSS (RFC 5681 3.2 step 4).
            self._dup_ack_cnt += 1
            if self._recovery == self.REC_FAST:
                self._snd_wnd += self._mss
            elif self._recovery == self.REC_NONE and \
                    self._dup_ack_cnt == 3 and \
                    not tools.tcp_sn_lt(next_seg.ack_nr, self._recover):
                # self._recover holds SND.NXT at the start of the last
                # recovery, i.e. "highest sequence number transmitted" + 1
                self.__fast_retransmit()

        if seg_cat & self.SEG_RETX:
            return None
        if seg_cat & self.SEG_OOO:
            # buffering out-of-order segments
            self._ooo_queue[next_seg.seq_nr] = next_seg
            return None
        return next_seg


    def __process_ooo_queue(self):
        '''
        CHANGED: new method (moved out of __process_segment and fixed)
        Append buffered out-of-order segments that now fit to the receive
        buffer.
        - the segments are sorted relative to RCV.NXT (sorting by the raw
          sequence number failed at the 2**32 wrap around)
        - the FIN flag of the *buffered* segment is evaluated (the old code
          checked the flags of the current segment instead)
        - segments that are completely covered by data received in the
          meantime are removed (before, they stayed in the queue forever)
        - partially covered segments are trimmed
        '''
        if self.debug:
            tools.print_rgb('\tprocessing OOO queue', rgb=(127, 127, 127))
            tools.print_rgb(f'\t{len(self._ooo_queue)} segments -->',
                    rgb=(127, 127, 127),
                    bold=True,
                    end='')
        rcv_nxt = self._rcv_nxt
        for seq_nr in sorted(self._ooo_queue,
                             key=lambda sn: tools.mod32(sn - rcv_nxt)):
            ooo_seg = self._ooo_queue[seq_nr]
            seg_end = tools.mod32(seq_nr + ooo_seg.length + ooo_seg.fin)
            if not tools.tcp_sn_lt(self._rcv_nxt, seg_end):
                # already received completely
                del self._ooo_queue[seq_nr]
                continue
            if tools.tcp_sn_lt(self._rcv_nxt, seq_nr):
                # there is still a gap
                break
            overlap = tools.mod32(self._rcv_nxt - seq_nr)
            if overlap > 0:
                ooo_seg.payload = ooo_seg.payload[overlap:]
                ooo_seg.seq_nr = self._rcv_nxt
            self.__extend_recv_buffer(ooo_seg)
            self._rcv_nxt = tools.mod32(self._rcv_nxt + ooo_seg.length)
            if ooo_seg.fin == 1:
                self._rcv_nxt = tools.mod32(self._rcv_nxt + 1)
            del self._ooo_queue[seq_nr]
        if self.debug:
            tools.print_rgb(f'\t{len(self._ooo_queue)} segments',
                    rgb=(127, 127, 127), bold=True)


    def _is_in_rcv_seq_space(self, segment: TCPSegment):
        '''
        Check if incoming TCP segment lies within receive sequence space

        :param segment: <TCPSegment> incoming TCP segment
        :returns: True/False
        '''
        seg_length = segment.length

        if self._rcv_wnd == 0:
            if seg_length == 0:
                return segment.seq_nr == self._rcv_nxt
            return False
        if seg_length == 0:
            return (self._rcv_nxt == segment.seq_nr or \
                    tools.tcp_sn_lt(self._rcv_nxt, segment.seq_nr)) and \
                    tools.tcp_sn_gt(self._rcv_nxt + self._rcv_wnd,
                                    segment.seq_nr)
        return (self._rcv_nxt == segment.seq_nr or \
                tools.tcp_sn_lt(self._rcv_nxt, segment.seq_nr)) and \
                tools.tcp_sn_gt(self._rcv_nxt + self._rcv_wnd,
                                segment.seq_nr) or \
               (self._rcv_nxt == segment.seq_nr + seg_length - 1 or \
                tools.tcp_sn_lt(self._rcv_nxt,
                                segment.seq_nr + seg_length - 1)) and \
                tools.tcp_sn_gt(self._rcv_nxt + self._rcv_wnd,
                                segment.seq_nr + seg_length - 1)


    def __calc_rto(self, newrtt, alpha=0.125, beta=0.25):
        '''
        Calculates the retransmission timeout

        :param newrtt: new round trip time
        :param alpha: smoothing factor for _srtt
        :param beta: smoothing factor for _rttvar
        '''
        if self._rtt is None:
            self._rtt = newrtt
            self._srtt = self._rtt
            self._rttvar = self._rtt >> 1
        else:
            self._rtt = newrtt
            self._rttvar = (1 - beta) * self._rttvar + \
                    beta * abs(self._srtt - self._rtt)
            self._srtt = (1 - alpha) * self._srtt + alpha * self._rtt
        self._rto = int(self._srtt + (self._rttvar * 4))
        if self._rto < self.MIN_RTO:
            self._rto = self.MIN_RTO
        # CHANGED: upper bound (RFC 6298 2.5); also keeps 'rto << delay'
        # within reasonable limits
        self._rto = min(self._rto, self.MAX_RTO)
