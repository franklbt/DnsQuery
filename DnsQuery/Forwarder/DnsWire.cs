using System.Buffers.Binary;

namespace DnsQuery;

public static class DnsWire
{
    // Standard recursive queries have one uncompressed question.
    public static int QuestionEnd(ReadOnlySpan<byte> packet)
    {
        if (!DnsMessage.IsQuery(packet) || (packet[2] & 0x78) != 0 || packet[4] != 0 || packet[5] != 1)
            return 0;
        int i = 12;
        while (i < packet.Length && i < 267)
        {
            int length = packet[i++];
            if (length == 0) return i + 4 <= packet.Length ? i + 4 : 0;
            if (length > 63) break;
            i += length;
        }
        return 0;
    }

    public static bool Matches(ReadOnlySpan<byte> query, ReadOnlySpan<byte> reply)
    {
        int end = QuestionEnd(query);
        return end != 0 && reply.Length >= end && DnsMessage.IsResponse(reply)
            && DnsMessage.ReadId(query) == DnsMessage.ReadId(reply)
            && (reply[2] & 0x78) == 0 && reply[4] == 0 && reply[5] == 1
            && query[12..end].SequenceEqual(reply[12..end]);
    }

    public static int UdpLimit(ReadOnlySpan<byte> query)
    {
        int i = QuestionEnd(query);
        if (i == 0 || query.Length < i + 11 || query[10] != 0 || query[11] == 0
            || BinaryPrimitives.ReadUInt32BigEndian(query[6..]) != 0
            || query[i] != 0 || query[i + 1] != 0 || query[i + 2] != 41) return 512;
        return Math.Clamp((int)BinaryPrimitives.ReadUInt16BigEndian(query[(i + 3)..]), 512, 65507);
    }

    public static int Error(ReadOnlySpan<byte> query, Span<byte> reply, byte code)
    {
        int end = QuestionEnd(query);
        query[..end].CopyTo(reply);
        reply[2] = (byte)(0x80 | (query[2] & 1) | (code == 0 ? 2 : 0));
        reply[3] = (byte)(0x80 | code);
        reply[6..12].Clear();
        return end;
    }
}
