using System;
using System.IO;

public static class Sena30KProtocol
{
    public const int MainReportSize = 1023;
    public const int MainReplySize = 67;
    public const int MainChunkSize = 1019;
    public const int MeshReportSize = 62;
    public const int MeshChunkSize = 58;

    public static byte[] QueryMainVersion()
    {
        byte[] report = MainCommand(0x01);
        report[2] = 0x1d;
        return report;
    }

    public static byte[] BeginFullUpdate()
    {
        return MainCommand(0x50);
    }

    public static byte[] BeginMainComponent(int selector)
    {
        if (selector != 0 && selector != 1)
            throw new ArgumentOutOfRangeException("selector");

        byte[] report = MainCommand(0x05);
        report[2] = (byte)selector;
        return report;
    }

    public static byte[] MainData(byte[] image, int offset, int count)
    {
        if (image == null)
            throw new ArgumentNullException("image");
        if (offset < 0 || count < 1 || count > MainChunkSize ||
            offset > image.Length - count)
            throw new ArgumentOutOfRangeException("count");

        byte[] report = MainCommand(0x06);
        report[2] = (byte)(count >> 8);
        report[3] = (byte)count;
        Buffer.BlockCopy(image, offset, report, 4, count);
        return report;
    }

    public static byte[] EndMainComponent()
    {
        return MainCommand(0x07);
    }

    public static byte[] FinishMainUpdate()
    {
        return MainCommand(0x08);
    }

    public static bool MainReplyIsBusy(byte[] report, byte expectedCommand)
    {
        if (report == null || report.Length != MainReplySize)
            throw new InvalidDataException("Unexpected main-device reply length.");
        if (report[0] != 2 || report[1] != expectedCommand)
            throw new InvalidDataException("Unexpected main-device reply command.");
        if (report[2] == 0)
            return false;
        if (report[2] == 1)
            return true;
        throw new InvalidDataException("Main-device error status: " + report[2]);
    }

    public static byte[] BeginMesh()
    {
        return MeshCommand(0x05);
    }

    public static byte[] MeshData(byte[] image, int offset, int count)
    {
        if (image == null)
            throw new ArgumentNullException("image");
        if (offset < 0 || count < 1 || count > MeshChunkSize ||
            offset > image.Length - count)
            throw new ArgumentOutOfRangeException("count");

        byte[] report = MeshCommand(0x06);
        report[3] = (byte)count;
        Buffer.BlockCopy(image, offset, report, 4, count);
        return report;
    }

    public static byte[] CommitMesh(ushort crc)
    {
        byte[] report = MeshCommand(0x5b);
        report[4] = 2;
        report[5] = (byte)crc;
        report[6] = (byte)(crc >> 8);
        return report;
    }

    public static byte[] RestartMesh()
    {
        return MeshCommand(0x08);
    }

    public static byte[] QueryMeshStatus()
    {
        return MeshCommand(0x0a);
    }

    public static ushort MeshCrc(ushort crc, byte[] bytes, int offset, int count)
    {
        if (bytes == null)
            throw new ArgumentNullException("bytes");
        if (offset < 0 || count < 0 || offset > bytes.Length - count)
            throw new ArgumentOutOfRangeException("count");

        for (int i = 0; i < count; i++)
        {
            crc ^= (ushort)(bytes[offset + i] << 8);
            for (int bit = 0; bit < 8; bit++)
                crc = (ushort)(((crc & 0x8000) != 0) ? (crc << 1) ^ 0x1021 : crc << 1);
        }
        return crc;
    }

    private static byte[] MainCommand(byte command)
    {
        byte[] report = new byte[MainReportSize];
        report[0] = 1;
        report[1] = command;
        return report;
    }

    private static byte[] MeshCommand(byte command)
    {
        byte[] report = new byte[MeshReportSize];
        report[0] = 1;
        report[1] = 60;
        report[2] = command;
        return report;
    }
}
