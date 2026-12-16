using System;
using System.IO;

public static class Sena30KMainFlashTests
{
    private sealed class FakeTransport : ISenaMainTransport
    {
        public readonly byte[] Image;
        public readonly int FailCommand;
        public int Offset;
        public int Stage;
        public bool Finalized;

        public FakeTransport(byte[] image, int failCommand)
        {
            Image = image;
            FailCommand = failCommand;
        }

        public byte[] Exchange(byte[] report)
        {
            int command = report[1];
            if (command == FailCommand)
                throw new IOException("Simulated device failure.");
            if (command == 5)
            {
                Check(Stage == 0 && report[2] == 0, "Invalid begin.");
                Stage = 1;
            }
            else if (command == 6)
            {
                Check(Stage == 1, "Data outside component.");
                int count = (report[2] << 8) | report[3];
                Check(count == Math.Min(Sena30KProtocol.MainChunkSize, Image.Length - Offset),
                    "Invalid data length.");
                for (int i = 0; i < count; i++)
                    Check(report[4 + i] == Image[Offset + i], "Data mismatch.");
                Offset += count;
            }
            else if (command == 7)
            {
                Check(Stage == 1 && Offset == Image.Length, "Premature end.");
                Stage = 2;
            }
            else if (command == 8)
            {
                Check(Stage == 2, "Premature finalization.");
                Finalized = true;
                Stage = 3;
            }
            else
                throw new InvalidDataException("Unexpected command.");
            return new byte[Sena30KProtocol.MainReplySize];
        }

        public void Dispose() { }
    }

    private static void Check(bool condition, string message)
    {
        if (!condition)
            throw new InvalidDataException(message);
    }

    private static void Quiet(string message) { }

    public static int Main(string[] args)
    {
        try
        {
            byte[] image = File.ReadAllBytes(args[0]);
            FakeTransport success = new FakeTransport(image, -1);
            Sena30KMainUpdate.SendImage(success, image, Quiet);
            Check(success.Finalized && success.Offset == image.Length, "Incomplete successful sequence.");

            foreach (int command in new int[] { 5, 6, 7 })
            {
                FakeTransport failure = new FakeTransport(image, command);
                bool rejected = false;
                try { Sena30KMainUpdate.SendImage(failure, image, Quiet); }
                catch (IOException) { rejected = true; }
                Check(rejected && !failure.Finalized, "Failed component was finalized.");
            }
            Console.WriteLine("Main-only orchestration and failure-stop tests passed.");
            return 0;
        }
        catch (IOException ex) { Console.Error.WriteLine(ex.Message); return 1; }
    }
}
