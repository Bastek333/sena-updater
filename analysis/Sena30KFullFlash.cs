using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public interface ISenaMeshTransport : IDisposable
{
    byte[] Exchange(byte[] report, int expectedLength);
}

public sealed class SenaMeshInputException : Win32Exception
{
    public SenaMeshInputException(int error)
        : base(error, "Mesh input report failed (Win32 " + error + ").") { }
}

public sealed class SenaMeshHidTransport : ISenaMeshTransport
{
    private readonly SafeFileHandle handle;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
        IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("hid.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool HidD_SetOutputReport(SafeFileHandle handle, byte[] report, int length);
    [DllImport("hid.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool HidD_GetInputReport(SafeFileHandle handle, byte[] report, int length);

    public SenaMeshHidTransport(string path)
    {
        handle = CreateFile(path, 0xc0000000, 0, IntPtr.Zero, 3, 0x80, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new Win32Exception(error, "Could not open mesh HID interface exclusively (Win32 " + error + ").");
        }
    }

    public byte[] Exchange(byte[] report, int expectedLength)
    {
        if (report == null || report.Length != Sena30KProtocol.MeshReportSize ||
            report[0] != 1 || report[1] != 60 || expectedLength < 2 || expectedLength > 4)
            throw new ArgumentException("Invalid mesh report or expected response size.");
        if (!HidD_SetOutputReport(handle, report, report.Length))
        {
            int error = Marshal.GetLastWin32Error();
            throw new Win32Exception(error, "Mesh output report failed (Win32 " + error + ").");
        }

        byte[] response = new byte[expectedLength];
        int received = 0;
        Stopwatch timer = Stopwatch.StartNew();
        while (received < response.Length && timer.Elapsed < TimeSpan.FromSeconds(20))
        {
            Thread.Sleep(1);
            byte[] fragment = new byte[Sena30KProtocol.MeshReportSize];
            fragment[0] = 2;
            if (!HidD_GetInputReport(handle, fragment, fragment.Length))
            {
                int error = Marshal.GetLastWin32Error();
                throw new SenaMeshInputException(error);
            }
            if (fragment[0] != 2 || fragment[1] > response.Length - received)
                throw new InvalidDataException("Malformed mesh response fragment.");
            Buffer.BlockCopy(fragment, 2, response, received, fragment[1]);
            received += fragment[1];
        }
        if (received != response.Length)
            throw new TimeoutException("Timed out waiting for mesh response.");
        if (response[0] != report[2] || response[1] != 0)
            throw new InvalidDataException("Unexpected mesh response or device error for command 0x" +
                report[2].ToString("X2") + ": " + BitConverter.ToString(response));
        return response;
    }

    public void Dispose()
    {
        handle.Dispose();
    }
}

public static class Sena30KFullUpdate
{
    public static void SendMesh(ISenaMeshTransport transport, byte[] image, Action<string> log)
    {
        SendMesh(transport, image, log, false);
    }

    public static bool SendMesh(ISenaMeshTransport transport, byte[] image, Action<string> log,
        bool allowRestartDisconnect)
    {
        if (transport == null)
            throw new ArgumentNullException("transport");
        if (image == null || image.Length == 0)
            throw new ArgumentException("Empty mesh image.");
        if (log == null)
            throw new ArgumentNullException("log");
        log("Mesh begin (05).");
        transport.Exchange(Sena30KProtocol.BeginMesh(), 2);
        ushort totalCrc = 0;
        int nextPercent = 10;
        for (int offset = 0; offset < image.Length; )
        {
            int count = Math.Min(Sena30KProtocol.MeshChunkSize, image.Length - offset);
            byte[] response = transport.Exchange(Sena30KProtocol.MeshData(image, offset, count), 4);
            ushort expected = Sena30KProtocol.MeshCrc(0, image, offset, count);
            ushort actual = (ushort)(response[2] | (response[3] << 8));
            if (actual != expected)
                throw new InvalidDataException("Mesh block CRC mismatch at offset " + offset + ".");
            totalCrc = Sena30KProtocol.MeshCrc(totalCrc, image, offset, count);
            offset += count;
            int percent = (int)((long)offset * 100 / image.Length);
            if (percent >= nextPercent)
            {
                log("Mesh CRC-acknowledged: " + offset + "/" + image.Length + " bytes (" + percent + "%).");
                nextPercent += 10;
            }
        }
        log("Mesh final CRC (5B): " + totalCrc.ToString("X4"));
        transport.Exchange(Sena30KProtocol.CommitMesh(totalCrc), 2);
        log("Mesh restart (08).");
        try
        {
            transport.Exchange(Sena30KProtocol.RestartMesh(), 2);
            return true;
        }
        catch (SenaMeshInputException ex)
        {
            if (!allowRestartDisconnect || ex.NativeErrorCode != 31)
                throw;
            log("Mesh restart acknowledgement missing (Win32 31); status verification is required.");
            return false;
        }
    }

    public static void SendMainAndVoice(ISenaMainTransport transport, byte[] main,
        byte[] voice, Action<string> log)
    {
        log("Sending main image.");
        Sena30KMainUpdate.SendComponent(transport, 0, main, log);
        log("Sending voice image.");
        Sena30KMainUpdate.SendComponent(transport, 1, voice, log);
        log("Finalizing main and voice (08).");
        transport.Exchange(Sena30KProtocol.FinishMainUpdate());
        log("Finalization acknowledged; flash persistence is not verified.");
    }
}

public static class Sena30KFullFlash
{
    private static StreamWriter logFile;

    private static void Log(string message)
    {
        string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff zzz") + " " + message;
        Console.WriteLine(line);
        if (logFile != null)
            logFile.WriteLine(line);
    }

    public static byte[] Verified(string path, int length, string expectedHash)
    {
        byte[] bytes = File.ReadAllBytes(path);
        using (SHA256 sha = SHA256.Create())
        {
            string hash = BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "");
            if (bytes.Length != length || hash != expectedHash)
                throw new InvalidDataException("Component size or SHA-256 does not match: " + Path.GetFileName(path));
        }
        return bytes;
    }

    public static string FindMesh(int attempts)
    {
        for (int i = 0; i < attempts; i++)
        {
            string path = Sena30KHidInspect.FindMeshPathOrNull();
            if (path != null)
                return path;
            Thread.Sleep(1000);
        }
        throw new InvalidOperationException("Mesh HID interface not found.");
    }

    public static string FindMain(int attempts)
    {
        for (int i = 0; i < attempts; i++)
        {
            string path = Sena30KHidInspect.FindMainPathOrNull();
            if (path != null)
                return path;
            Thread.Sleep(1000);
        }
        throw new InvalidOperationException("Main HID interface not found.");
    }

    public static string Version(ISenaMainTransport transport)
    {
        byte[] reply = transport.Exchange(Sena30KProtocol.QueryMainVersion());
        return BitConverter.ToString(reply, 3, 4);
    }

    private static void ValidateInterruptedMeshLog(string path)
    {
        string[] lines = File.ReadAllLines(path);
        if (lines.Length < 4 ||
            !lines[lines.Length - 4].Contains("Mesh CRC-acknowledged: 1135276/1135276 bytes (100%).") ||
            !lines[lines.Length - 3].Contains("Mesh final CRC (5B): A31D") ||
            !lines[lines.Length - 2].Contains("Mesh restart (08).") ||
            !lines[lines.Length - 1].Contains("FAILED: Mesh input report failed (Win32 31)."))
            throw new InvalidDataException("Previous log does not match the interrupted mesh restart.");
    }

    public static int Main(string[] args)
    {
        if ((args.Length != 1 || args[0] != "--mesh-probe") &&
            (args.Length != 5 || (args[0] != "--flash-all" && args[0] != "--resume-main-voice")))
        {
            Console.Error.WriteLine("Usage: Sena30KFullFlash --mesh-probe | --flash-all <main> <voice> <mesh> <new-log> | --resume-main-voice <main> <voice> <previous-log> <new-log>");
            return 2;
        }
        try
        {
            if (args[0] == "--mesh-probe")
            {
                using (ISenaMeshTransport mesh = new SenaMeshHidTransport(FindMesh(1)))
                    Log("Mesh 0A response: " + BitConverter.ToString(mesh.Exchange(Sena30KProtocol.QueryMeshStatus(), 3)));
                return 0;
            }
            bool resume = args[0] == "--resume-main-voice";
            byte[] main = Verified(args[1], 1062186, "885A44CFE0D20F3ACE64EDE34BAFC9EC904E039D8171FF637DED05C96640942F");
            byte[] voice = Verified(args[2], 5211712, "6CFE0341C2AE6BD7D892DF44D54B622BD50AA146108A93EEE9E6A9E1ABD1BD20");
            byte[] meshImage = null;
            if (resume)
                ValidateInterruptedMeshLog(args[3]);
            else
                meshImage = Verified(args[3], 1135276, "825E806EE87373A749A66766AC3EF9B1C7601FCC1E32B8DCD2FA1EF09F5AC7CF");
            logFile = new StreamWriter(new FileStream(args[4], FileMode.CreateNew, FileAccess.Write, FileShare.Read));
            logFile.AutoFlush = true;
            Log(resume ? "Main and voice components verified; resuming after interrupted mesh restart." :
                "All three 4.5.2 components verified by size and SHA-256.");
            string before;
            using (ISenaMainTransport mainTransport = new SenaMainHidTransport(FindMain(1)))
            {
                before = Version(mainTransport);
                Log("Version response before: " + before);
                if (!resume)
                {
                    Log("Sending update initialization (50).");
                    mainTransport.Exchange(Sena30KProtocol.BeginFullUpdate());
                    Thread.Sleep(3000);
                    using (ISenaMeshTransport mesh = new SenaMeshHidTransport(FindMesh(100)))
                        Sena30KFullUpdate.SendMesh(mesh, meshImage, Log);
                    Log("Waiting for mesh to return after restart.");
                    Thread.Sleep(6000);
                }
                using (ISenaMeshTransport mesh = new SenaMeshHidTransport(FindMesh(100)))
                {
                    byte[] status = mesh.Exchange(Sena30KProtocol.QueryMeshStatus(), 3);
                    Log("Mesh 0A response: " + BitConverter.ToString(status));
                    if (resume && status[2] != 1)
                        throw new InvalidDataException("Mesh status differs from the observed updater sequence.");
                }
                Sena30KFullUpdate.SendMainAndVoice(mainTransport, main, voice, Log);
            }
            Log("Waiting 65 seconds before re-identification.");
            Thread.Sleep(65000);
            using (ISenaMainTransport mainTransport = new SenaMainHidTransport(FindMain(100)))
            {
                string after = Version(mainTransport);
                Log("Version response after: " + after);
                Log(after == before ? "Version response unchanged." : "Version response changed.");
            }
            Log(resume
                ? "Main and voice transfers acknowledged; mesh restart acknowledgement was not received. Persistent flash and startup are unverified."
                : "All transfers acknowledged. Persistent flash and startup are unverified.");
            return 3;
        }
        catch (InvalidDataException ex) { Log("FAILED: " + ex.Message); return 1; }
        catch (IOException ex) { Log("FAILED: " + ex.Message); return 1; }
        catch (UnauthorizedAccessException ex) { Log("FAILED: " + ex.Message); return 1; }
        catch (InvalidOperationException ex) { Log("FAILED: " + ex.Message); return 1; }
        catch (ArgumentException ex) { Log("FAILED: " + ex.Message); return 1; }
        catch (Win32Exception ex) { Log("FAILED: " + ex.Message); return 1; }
        catch (TimeoutException ex) { Log("FAILED: " + ex.Message); return 1; }
        finally
        {
            if (logFile != null)
                logFile.Dispose();
        }
    }
}
