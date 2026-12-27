"""Minimal pure-Python reader for Sysdig .scap capture files (no sysdig needed).

Yields (timestamp_ns, cpu, thread_id, event_type) for every event block.
Event types are the numeric sysdig event codes; even codes are syscall-enter
events and odd codes the matching exit events. Checked on one CAShift trace
(13 MB, 115,363 events, 166 distinct event types); not yet validated against
`sysdig -r` output.

    python3 scap_reader.py trace.scap
"""
import struct, sys, collections

EVENT_BLOCKS = {0x204, 0x216, 0x221}          # event blocks without a flags field
EVENT_BLOCKS_FLAGS = {0x208, 0x217, 0x222}    # event blocks with a 4-byte flags field

def events(buf):
    n, pos = len(buf), 0
    while pos + 12 <= n:
        btype, blen = struct.unpack_from('<II', buf, pos)
        if blen < 12 or pos + blen > n:
            raise ValueError('corrupt block at byte %d' % pos)
        if btype in EVENT_BLOCKS or btype in EVENT_BLOCKS_FLAGS:
            off = pos + 8
            cpu = struct.unpack_from('<H', buf, off)[0]
            off += 6 if btype in EVENT_BLOCKS_FLAGS else 2
            ts, tid, _len, etype = struct.unpack_from('<QQIH', buf, off)
            yield ts, cpu, tid, etype
        pos += blen + (-blen % 4)

if __name__ == '__main__':
    data = open(sys.argv[1], 'rb').read()
    c = collections.Counter(e[3] for e in events(data))
    print('events', sum(c.values()), 'distinct event types', len(c))
    print('most common', c.most_common(15))
