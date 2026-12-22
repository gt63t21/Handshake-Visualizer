from handshake_visualizer.analyzer import Ending, Gap, Handshake, Kind, analyze, fold
from handshake_visualizer.reader import ACK, FIN, RST, SYN, Endpoint, Segment

CLIENT = Endpoint("192.0.2.10", 50000)
SERVER = Endpoint("198.51.100.20", 443)


class Talk:
    """Builds a list of segments. Sequence numbers are relative to each ISN."""

    def __init__(self, client_isn=1000, server_isn=9000):
        self.isn = {CLIENT: client_isn, SERVER: server_isn}
        self.segments = []

    def send(self, src, flags, seq, ack=0, length=0, time=None):
        dst = SERVER if src == CLIENT else CLIENT
        number = len(self.segments) + 1
        self.segments.append(
            Segment(
                number,
                number / 100 if time is None else time,
                src,
                dst,
                (self.isn[src] + seq) % 2**32,
                (self.isn[dst] + ack) % 2**32 if flags & ACK else 0,
                flags,
                length,
            )
        )
        return self

    def open(self):
        self.send(CLIENT, SYN, 0)
        self.send(SERVER, SYN | ACK, 0, 1)
        return self.send(CLIENT, ACK, 1, 1)

    def one(self):
        connections = analyze(self.segments)
        assert len(connections) == 1
        return connections[0]

    def kinds(self):
        return [event.kind for event in self.one().events]


def test_clean_connection():
    talk = Talk().open()
    talk.send(CLIENT, ACK, 1, 1, 50).send(SERVER, ACK, 1, 51)
    talk.send(CLIENT, FIN | ACK, 51, 1).send(SERVER, FIN | ACK, 1, 52).send(CLIENT, ACK, 52, 2)
    connection = talk.one()
    assert connection.handshake is Handshake.COMPLETE
    assert connection.ending is Ending.CLOSED
    assert round(connection.setup_time, 6) == 0.02
    assert round(connection.syn_rtt, 6) == 0.01
    assert talk.kinds() == [Kind.HANDSHAKE] * 3 + [Kind.DATA, Kind.ACK, Kind.FIN, Kind.FIN, Kind.ACK]


def test_handshake_ack_may_carry_data():
    talk = Talk().send(CLIENT, SYN, 0).send(SERVER, SYN | ACK, 0, 1).send(CLIENT, ACK, 1, 1, 10)
    assert talk.one().handshake is Handshake.COMPLETE
    assert talk.kinds()[-1] is Kind.HANDSHAKE


def test_refused():
    talk = Talk().send(CLIENT, SYN, 0).send(SERVER, RST | ACK, 0, 1)
    connection = talk.one()
    assert connection.handshake is Handshake.REFUSED
    assert connection.ending is None
    assert connection.events[-1].note == "connection refused"


def test_unanswered_syn_is_resent():
    talk = Talk().send(CLIENT, SYN, 0, time=0).send(CLIENT, SYN, 0, time=1)
    connection = talk.one()
    assert connection.handshake is Handshake.UNANSWERED
    assert connection.count(Kind.RETRANSMISSION) == 1
    assert connection.events[1].note == "resends packet 1 after 1.00 s"


def test_half_open_and_aborted():
    talk = Talk().send(CLIENT, SYN, 0).send(SERVER, SYN | ACK, 0, 1)
    assert talk.one().handshake is Handshake.HALF_OPEN
    talk.send(CLIENT, RST, 1)
    assert talk.one().handshake is Handshake.ABORTED


def test_resent_syn_hides_round_trip_time():
    talk = Talk().send(CLIENT, SYN, 0).send(CLIENT, SYN, 0)
    talk.send(SERVER, SYN | ACK, 0, 1).send(CLIENT, ACK, 1, 1)
    assert talk.one().syn_rtt is None
    assert talk.one().setup_time is not None


def test_reset_midway():
    talk = Talk().open().send(CLIENT, ACK, 1, 1, 10).send(SERVER, RST, 1)
    connection = talk.one()
    assert connection.ending is Ending.RESET
    assert connection.reset_by_client is False


def test_reset_after_close_still_counts_as_closed():
    talk = Talk().open().send(CLIENT, FIN | ACK, 1, 1).send(SERVER, FIN | ACK, 1, 2)
    talk.send(CLIENT, RST, 2)
    assert talk.one().ending is Ending.CLOSED
    assert talk.one().was_reset


def test_repacketized_retransmission():
    talk = Talk().open().send(CLIENT, ACK, 1, 1, 100).send(CLIENT, ACK, 51, 1, 100)
    assert talk.kinds()[-1] is Kind.RETRANSMISSION


def test_late_segment_is_out_of_order_not_resent():
    talk = Talk().open().send(CLIENT, ACK, 101, 1, 100).send(CLIENT, ACK, 1, 1, 100)
    assert talk.kinds()[-2:] == [Kind.DATA, Kind.OUT_OF_ORDER]


def test_keep_alive_is_not_a_retransmission():
    talk = Talk().open().send(CLIENT, ACK, 1, 1, 10).send(SERVER, ACK, 1, 11)
    talk.send(CLIENT, ACK, 10, 1, 1).send(CLIENT, ACK, 10, 1, 0)
    assert talk.kinds()[-2:] == [Kind.KEEPALIVE] * 2


def test_unacknowledged_single_byte_is_a_retransmission():
    talk = Talk().open().send(CLIENT, ACK, 1, 1, 1).send(CLIENT, ACK, 1, 1, 1)
    assert talk.kinds()[-1] is Kind.RETRANSMISSION


def test_sequence_numbers_wrap():
    talk = Talk(client_isn=2**32 - 5).open()
    talk.send(CLIENT, ACK, 1, 1, 100).send(CLIENT, ACK, 101, 1, 100).send(CLIENT, ACK, 1, 1, 100)
    assert talk.kinds()[-3:] == [Kind.DATA, Kind.DATA, Kind.RETRANSMISSION]
    assert "seq=101" in talk.one().events[-2].label


def test_reused_ports_start_a_new_connection():
    first = Talk().open().send(CLIENT, RST, 1)
    second = Talk(client_isn=500_000, server_isn=700_000).open()
    connections = analyze(first.segments + second.segments)
    assert [c.handshake for c in connections] == [Handshake.COMPLETE] * 2


def test_simultaneous_open():
    talk = Talk().send(CLIENT, SYN, 0).send(SERVER, SYN, 0)
    talk.send(CLIENT, SYN | ACK, 0, 1).send(SERVER, SYN | ACK, 0, 1)
    connection = talk.one()
    assert connection.simultaneous_open
    assert connection.handshake is Handshake.COMPLETE


def test_capture_started_midway():
    talk = Talk().send(SERVER, ACK, 500, 1, 10).send(CLIENT, ACK, 1, 510)
    connection = talk.one()
    assert connection.handshake is Handshake.NOT_CAPTURED
    assert connection.client.endpoint == CLIENT


def test_fold_hides_only_ordinary_segments():
    talk = Talk().open()
    for i in range(5):
        talk.send(CLIENT, ACK, 1 + i * 10, 1, 10)
    talk.send(CLIENT, ACK, 1, 1, 10)
    events = talk.one().events
    rows = fold(events)
    assert rows[3] == Gap(5, 50)
    assert rows[4].kind is Kind.RETRANSMISSION
    assert fold(events, show_all=True) == events
