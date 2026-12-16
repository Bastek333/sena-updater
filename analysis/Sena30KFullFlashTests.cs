using System;
using System.ComponentModel;
using System.IO;

public static class Sena30KFullFlashTests
{
    private static void Check(bool condition, string message)
    {
        if (!condition)
            throw new InvalidDataException(message);
    }

    private sealed class Mesh : ISenaMeshTransport
    {
        private readonly byte[] image;
        private readonly bool corruptCrc;
        private readonly int restartFailure;
        private int offset;
        private int stage;
        private ushort total;
        public bool Restarted;

        public Mesh(byte[] image, bool corruptCrc, int restartFailure)
        {
            this.image = image;
            this.corruptCrc = corruptCrc;
            this.restartFailure = restartFailure;
        }

        public byte[] Exchange(byte[] report, int expectedLength)
        {
            int command = report[2];
            byte[] result = new byte[expectedLength];
            result[0] = (byte)command;
            if (command == 5)
            {
                Check(stage == 0, "Invalid mesh begin.");
                stage = 1;
            }
            else if (command == 6)
            {
                Check(stage == 1, "Invalid mesh data stage.");
                int count = Math.Min(Sena30KProtocol.MeshChunkSize, image.Length - offset);
                Check(count > 0 && report[3] == count && result.Length == 4, "Invalid mesh chunk size.");
                for (int i = 0; i < count; i++)
                    Check(report[4 + i] == image[offset + i], "Mesh payload differs.");
                ushort crc = Sena30KProtocol.MeshCrc(0, image, offset, count);
                total = Sena30KProtocol.MeshCrc(total, image, offset, count);
                offset += count;
                result[2] = (byte)(crc ^ (corruptCrc ? 1 : 0));
                result[3] = (byte)(crc >> 8);
            }
            else if (command == 0x5b)
            {
                Check(stage == 1 && offset == image.Length && report[4] == 2 &&
                    (report[5] | (report[6] << 8)) == total, "Invalid mesh commit.");
                stage = 2;
            }
            else if (command == 8)
            {
                Check(stage == 2, "Premature mesh restart.");
                stage = 3;
                Restarted = true;
                if (restartFailure == 1)
                    throw new SenaMeshInputException(31);
                if (restartFailure == 2)
                    throw new Win32Exception(31);
            }
            else
                throw new InvalidDataException("Unexpected mesh command.");
            return result;
        }

        public void Dispose() { }
    }

    private sealed class FakeMain : ISenaMainTransport
    {
        private readonly byte[][] images;
        private readonly bool failVoice;
        private int stage;
        private int offset;
        public bool Finalized;

        public FakeMain(byte[] main, byte[] voice, bool failVoice)
        {
            images = new byte[][] { main, voice };
            this.failVoice = failVoice;
        }

        public byte[] Exchange(byte[] report)
        {
            int command = report[1];
            if (command == 5)
            {
                Check(stage == 0 || stage == 2, "Invalid begin stage.");
                int selector = stage / 2;
                Check(report[2] == selector, "Wrong component order.");
                if (selector == 1 && failVoice)
                    throw new IOException("Simulated voice failure.");
                offset = 0;
                stage++;
            }
            else if (command == 6)
            {
                Check(stage == 1 || stage == 3, "Invalid main data stage.");
                byte[] image = images[stage / 2];
                int count = (report[2] << 8) | report[3];
                Check(count == Math.Min(Sena30KProtocol.MainChunkSize, image.Length - offset),
                    "Invalid main chunk size.");
                for (int i = 0; i < count; i++)
                    Check(report[4 + i] == image[offset + i], "Main payload differs.");
                offset += count;
            }
            else if (command == 7)
            {
                Check((stage == 1 || stage == 3) && offset == images[stage / 2].Length,
                    "Premature component end.");
                stage++;
            }
            else if (command == 8)
            {
                Check(stage == 4, "Premature finalization.");
                Finalized = true;
            }
            else
                throw new InvalidDataException("Unexpected main command.");
            return new byte[Sena30KProtocol.MainReplySize];
        }

        public void Dispose() { }
    }

    private static void Quiet(string message) { }

    public static int Main(string[] args)
    {
        try
        {
            byte[] main = File.ReadAllBytes(args[0]);
            byte[] voice = File.ReadAllBytes(args[1]);
            byte[] meshImage = File.ReadAllBytes(args[2]);
            Mesh mesh = new Mesh(meshImage, false, 0);
            Sena30KFullUpdate.SendMesh(mesh, meshImage, Quiet);
            Check(mesh.Restarted, "Mesh did not reach restart.");

            Mesh badMesh = new Mesh(meshImage, true, 0);
            bool rejected = false;
            try { Sena30KFullUpdate.SendMesh(badMesh, meshImage, Quiet); }
            catch (InvalidDataException) { rejected = true; }
            Check(rejected && !badMesh.Restarted, "CRC failure did not stop mesh.");

            Mesh disconnected = new Mesh(meshImage, false, 1);
            Check(!Sena30KFullUpdate.SendMesh(disconnected, meshImage, Quiet, true) && disconnected.Restarted,
                "Forced restart disconnect was not reported.");
            Mesh strict = new Mesh(meshImage, false, 1);
            rejected = false;
            try { Sena30KFullUpdate.SendMesh(strict, meshImage, Quiet); }
            catch (SenaMeshInputException) { rejected = true; }
            Check(rejected, "Restart disconnect was accepted without force.");
            Mesh badForced = new Mesh(meshImage, true, 0);
            rejected = false;
            try { Sena30KFullUpdate.SendMesh(badForced, meshImage, Quiet, true); }
            catch (InvalidDataException) { rejected = true; }
            Check(rejected && !badForced.Restarted, "Force bypassed a mesh CRC error.");
            Mesh outputFailure = new Mesh(meshImage, false, 2);
            rejected = false;
            try { Sena30KFullUpdate.SendMesh(outputFailure, meshImage, Quiet, true); }
            catch (Win32Exception) { rejected = true; }
            Check(rejected, "Force bypassed a failed mesh output report.");

            FakeMain success = new FakeMain(main, voice, false);
            Sena30KFullUpdate.SendMainAndVoice(success, main, voice, Quiet);
            Check(success.Finalized, "Full main update was not finalized.");
            FakeMain failure = new FakeMain(main, voice, true);
            rejected = false;
            try { Sena30KFullUpdate.SendMainAndVoice(failure, main, voice, Quiet); }
            catch (IOException) { rejected = true; }
            Check(rejected && !failure.Finalized, "Voice failure did not stop finalization.");
            Console.WriteLine("Full component ordering, CRC and failure-stop tests passed.");
            return 0;
        }
        catch (InvalidDataException ex) { Console.Error.WriteLine(ex.Message); return 1; }
        catch (IOException ex) { Console.Error.WriteLine(ex.Message); return 1; }
    }
}
