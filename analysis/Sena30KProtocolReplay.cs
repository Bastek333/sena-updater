using System;
using System.IO;
using System.Text;

public static class Sena30KProtocolReplay
{
    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidDataException(message);
    }

    private static int U16(byte[] data, int offset)
    {
        return data[offset] | (data[offset + 1] << 8);
    }

    private static uint U32(byte[] data, int offset)
    {
        return (uint)(data[offset] | (data[offset + 1] << 8) |
            (data[offset + 2] << 16) | (data[offset + 3] << 24));
    }

    private static void EqualFrame(byte[] capture, int offset, int length, byte[] expected)
    {
        Require(length == expected.Length, "Unexpected captured report length.");
        for (int i = 0; i < length; i++)
            if (capture[offset + i] != expected[i])
                throw new InvalidDataException("Report differs at byte " + i + ".");
    }

    private static void TestReplyValidation()
    {
        byte[] reference = Encoding.ASCII.GetBytes("123456789");
        Require(Sena30KProtocol.MeshCrc(0, reference, 0, reference.Length) == 0x31c3,
            "CRC-16 reference check failed.");
        byte[] response = new byte[Sena30KProtocol.MainReplySize];
        response[0] = 2;
        response[1] = 6;
        Require(!Sena30KProtocol.MainReplyIsBusy(response, 6), "Success reply rejected.");
        response[2] = 1;
        Require(Sena30KProtocol.MainReplyIsBusy(response, 6), "Busy reply rejected.");
        response[2] = 2;
        bool rejected = false;
        try { Sena30KProtocol.MainReplyIsBusy(response, 6); }
        catch (InvalidDataException) { rejected = true; }
        Require(rejected, "Device error status was accepted.");
        response[2] = 0;
        rejected = false;
        try { Sena30KProtocol.MainReplyIsBusy(response, 7); }
        catch (InvalidDataException) { rejected = true; }
        Require(rejected, "Wrong reply command was accepted.");
    }

    private static void Replay(string capturePath, string mainPath, string voicePath, string meshPath)
    {
        byte[] capture = File.ReadAllBytes(capturePath);
        byte[][] images = { File.ReadAllBytes(mainPath), File.ReadAllBytes(voicePath) };
        byte[] meshImage = File.ReadAllBytes(meshPath);
        Require(images[0].Length > 0 && images[1].Length > 0 && meshImage.Length > 0,
            "Empty component.");
        Require(capture.Length >= 24 && U32(capture, 0) == 0xa1b2c3d4 &&
            U16(capture, 4) == 2 && U16(capture, 6) == 4 && U32(capture, 20) == 249,
            "Expected little-endian USBPcap file.");

        int mainBus = -1;
        int mainAddress = -1;
        int meshBus = -1;
        int meshAddress = -1;
        int meshStage = 0;
        int meshOffset = 0;
        int meshPending = -1;
        int meshCommands = 0;
        int meshReplies = 0;
        int meshReplyLength = 0;
        byte[] meshReply = new byte[4];
        ushort meshCrc = 0;
        ushort meshBlockCrc = 0;
        byte meshStatusValue = 0;
        int stage = 0;
        int imageOffset = 0;
        int pending = -1;
        int commands = 0;
        int replies = 0;
        bool active = false;
        bool finished = false;

        for (int pos = 24; pos < capture.Length; )
        {
            Require(capture.Length - pos >= 16, "Truncated PCAP record.");
            uint capturedLength = U32(capture, pos + 8);
            int record = pos + 16;
            Require(capturedLength <= (uint)(capture.Length - record), "Truncated packet.");
            int length = (int)capturedLength;
            if (length >= 27)
            {
                int header = U16(capture, record);
                Require(header >= 27 && header <= length, "Invalid USBPcap header.");
                int bus = U16(capture, record + 17);
                int address = U16(capture, record + 19);
                int endpoint = capture[record + 21];
                int transfer = capture[record + 22];
                int info = capture[record + 16];
                int payload = record + header;
                int payloadLength = length - header;

                if (transfer == 2 && info == 1 && payloadLength >= 18 &&
                    capture[payload] == 18 && capture[payload + 1] == 1 &&
                    U16(capture, payload + 8) == 0x092b)
                {
                    int product = U16(capture, payload + 10);
                    if (product == 0x3211)
                    {
                        if (mainAddress != -1)
                            Require(mainBus == bus && mainAddress == address,
                                "Multiple main-device USB addresses in capture.");
                        mainBus = bus;
                        mainAddress = address;
                    }
                    else if (product == 0x3220)
                    {
                        if (meshAddress != -1)
                            Require(meshBus == bus && meshAddress == address,
                                "Multiple mesh USB addresses in capture.");
                        meshBus = bus;
                        meshAddress = address;
                    }
                }

                if (bus == meshBus && address == meshAddress && transfer == 2)
                {
                    if (endpoint == 0 && info == 0 &&
                        payloadLength == 8 + Sena30KProtocol.MeshReportSize &&
                        capture[payload] == 0x21 && capture[payload + 1] == 0x09 &&
                        capture[payload + 8] == 1)
                    {
                        int report = payload + 8;
                        int command = capture[report + 2];
                        byte[] expected = null;
                        if (command == 5 && meshStage == 0)
                        {
                            expected = Sena30KProtocol.BeginMesh();
                            meshStage = 1;
                        }
                        else if (command == 6 && meshStage == 1)
                        {
                            int remaining = meshImage.Length - meshOffset;
                            Require(remaining > 0, "Extra mesh component data.");
                            int count = Math.Min(remaining, Sena30KProtocol.MeshChunkSize);
                            expected = Sena30KProtocol.MeshData(meshImage, meshOffset, count);
                            meshBlockCrc = Sena30KProtocol.MeshCrc(0, meshImage, meshOffset, count);
                            meshCrc = Sena30KProtocol.MeshCrc(meshCrc, meshImage, meshOffset, count);
                            meshOffset += count;
                        }
                        else if (command == 0x5b && meshStage == 1)
                        {
                            Require(meshOffset == meshImage.Length, "Mesh ended before all bytes.");
                            expected = Sena30KProtocol.CommitMesh(meshCrc);
                            meshStage = 2;
                        }
                        else if (command == 8 && meshStage == 2)
                        {
                            expected = Sena30KProtocol.RestartMesh();
                            meshStage = 3;
                        }
                        else if (command == 10 && meshStage == 3)
                        {
                            expected = Sena30KProtocol.QueryMeshStatus();
                            meshStage = 4;
                        }
                        else if (meshStage > 0 && meshStage < 4)
                        {
                            throw new InvalidDataException("Unexpected mesh command: " + command);
                        }
                        if (expected != null)
                        {
                            Require(meshPending == -1, "Mesh command sent before acknowledgement.");
                            EqualFrame(capture, report, payloadLength - 8, expected);
                            meshPending = command;
                            meshReplyLength = 0;
                            meshCommands++;
                        }
                    }
                    else if (endpoint == 0x80 && info == 1 && meshPending >= 0 &&
                        payloadLength == Sena30KProtocol.MeshReportSize && capture[payload] == 2)
                    {
                        Require(U32(capture, record + 10) == 0, "USB mesh reply transfer failed.");
                        int fragmentLength = capture[payload + 1];
                        int expectedLength = meshPending == 6 ? 4 : meshPending == 10 ? 3 : 2;
                        Require(fragmentLength <= expectedLength - meshReplyLength,
                            "Invalid mesh reply fragment length.");
                        Buffer.BlockCopy(capture, payload + 2, meshReply, meshReplyLength, fragmentLength);
                        meshReplyLength += fragmentLength;
                        if (meshReplyLength == expectedLength)
                        {
                            Require(meshReply[0] == meshPending && meshReply[1] == 0,
                                "Mesh returned an unexpected command or error status.");
                            if (meshPending == 6)
                                Require(U16(meshReply, 2) == meshBlockCrc, "Mesh block CRC mismatch.");
                            if (meshPending == 10)
                                meshStatusValue = meshReply[2];
                            meshReplies++;
                            meshPending = -1;
                        }
                    }
                }

                if (bus == mainBus && address == mainAddress && transfer == 1)
                {
                    if (endpoint == 2 && info == 0 && payloadLength >= 2 &&
                        capture[payload] == 1)
                    {
                        byte command = capture[payload + 1];
                        if (command >= 5 && command <= 8 && !finished)
                        {
                            Require(pending == -1, "Command sent before previous acknowledgement.");
                            byte[] expected;
                            if (command == 5)
                            {
                                Require(!active && stage < 2, "Unexpected begin command.");
                                expected = Sena30KProtocol.BeginMainComponent(stage);
                                imageOffset = 0;
                                active = true;
                            }
                            else if (command == 6)
                            {
                                Require(active && stage < 2, "Data outside a component.");
                                int remaining = images[stage].Length - imageOffset;
                                Require(remaining > 0, "Extra component data.");
                                int count = Math.Min(remaining, Sena30KProtocol.MainChunkSize);
                                expected = Sena30KProtocol.MainData(images[stage], imageOffset, count);
                                imageOffset += count;
                            }
                            else if (command == 7)
                            {
                                Require(active && imageOffset == images[stage].Length,
                                    "Component ended before all bytes were sent.");
                                expected = Sena30KProtocol.EndMainComponent();
                                active = false;
                                stage++;
                            }
                            else
                            {
                                Require(!active && stage == 2, "Unexpected final command.");
                                expected = Sena30KProtocol.FinishMainUpdate();
                                finished = true;
                            }
                            EqualFrame(capture, payload, payloadLength, expected);
                            pending = command;
                            commands++;
                        }
                    }
                    else if (endpoint == 0x81 && info == 1 && pending >= 0)
                    {
                        Require(U32(capture, record + 10) == 0, "USB reply transfer failed.");
                        Require(payloadLength == Sena30KProtocol.MainReplySize,
                            "Unexpected captured reply length.");
                        byte[] response = new byte[payloadLength];
                        Buffer.BlockCopy(capture, payload, response, 0, payloadLength);
                        if (!Sena30KProtocol.MainReplyIsBusy(response, (byte)pending))
                        {
                            replies++;
                            pending = -1;
                        }
                    }
                }
            }
            pos = record + length;
        }

        Require(mainAddress != -1 && meshAddress != -1, "Sena USB descriptors not found.");
        Require(meshStage == 4 && meshPending == -1 && meshCommands == meshReplies,
            "Incomplete mesh update or missing acknowledgement.");
        Require(finished && stage == 2 && pending == -1 && commands == replies,
            "Incomplete main-device update or missing acknowledgement.");
        Console.WriteLine("Replay verified: main, vp and mesh frames match the capture.");
        Console.WriteLine("Main commands and successful replies: " + commands);
        Console.WriteLine("Mesh commands and successful replies: " + meshCommands +
            "; CRC: " + meshCrc.ToString("X4"));
        Console.WriteLine("Captured mesh 0A response data byte: " + meshStatusValue.ToString("X2"));
        Console.WriteLine("No USB device was opened or written.");
    }

    public static int Main(string[] args)
    {
        if (args.Length != 4)
        {
            Console.Error.WriteLine("Usage: Sena30KProtocolReplay <capture.pcap> <30K.img> <vp.bin> <mesh.bin>");
            return 2;
        }
        try
        {
            TestReplyValidation();
            Replay(args[0], args[1], args[2], args[3]);
            return 0;
        }
        catch (InvalidDataException ex) { return Fail(ex); }
        catch (IOException ex) { return Fail(ex); }
        catch (UnauthorizedAccessException ex) { return Fail(ex); }
        catch (ArgumentException ex) { return Fail(ex); }
        catch (OverflowException ex) { return Fail(ex); }
    }

    private static int Fail(Exception ex)
    {
        Console.Error.WriteLine("Replay failed: " + ex.Message);
        return 1;
    }
}
