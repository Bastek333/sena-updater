using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public interface ISenaMainTransport : IDisposable
{
    byte[] Exchange(byte[] report);
}

public sealed class SenaMainHidTransport : ISenaMainTransport
{
    private const int IoPending = 997;
    private const uint WaitTimeout = 258;
    private readonly SafeFileHandle handle;

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeOverlapped
    {
        public IntPtr Internal;
        public IntPtr InternalHigh;
        public uint Offset;
        public uint OffsetHigh;
        public IntPtr Event;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
        IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadFile(SafeFileHandle handle, IntPtr buffer, uint length,
        out uint transferred, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteFile(SafeFileHandle handle, IntPtr buffer, uint length,
        out uint transferred, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetOverlappedResult(SafeFileHandle handle, IntPtr overlapped,
        out uint transferred, bool wait);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CancelIoEx(SafeFileHandle handle, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateEvent(IntPtr attributes, bool manualReset,
        bool initialState, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    public SenaMainHidTransport(string path)
    {
        handle = CreateFile(path, 0xc0000000, 0, IntPtr.Zero, 3, 0x40000080, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new Win32Exception(error, "Could not open main HID interface exclusively (Win32 " + error + ").");
        }
    }

    private void Transfer(byte[] bytes, bool write)
    {
        IntPtr evt = CreateEvent(IntPtr.Zero, true, false, null);
        if (evt == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not create I/O event.");

        IntPtr overlapped = IntPtr.Zero;
        GCHandle pinned = new GCHandle();
        try
        {
            overlapped = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(NativeOverlapped)));
            NativeOverlapped operation = new NativeOverlapped();
            operation.Event = evt;
            Marshal.StructureToPtr(operation, overlapped, false);
            pinned = GCHandle.Alloc(bytes, GCHandleType.Pinned);
            uint transferred;
            bool started = write
                ? WriteFile(handle, pinned.AddrOfPinnedObject(), (uint)bytes.Length, out transferred, overlapped)
                : ReadFile(handle, pinned.AddrOfPinnedObject(), (uint)bytes.Length, out transferred, overlapped);
            if (!started)
            {
                int error = Marshal.GetLastWin32Error();
                if (error != IoPending)
                    throw new Win32Exception(error, "HID I/O failed to start (Win32 " + error + ").");
                uint wait = WaitForSingleObject(evt, 15000);
                if (wait != 0)
                {
                    int waitError = wait == WaitTimeout ? 0 : Marshal.GetLastWin32Error();
                    CancelIoEx(handle, overlapped);
                    GetOverlappedResult(handle, overlapped, out transferred, true);
                    if (wait == WaitTimeout)
                        throw new TimeoutException("HID I/O timed out and was cancelled.");
                    throw new Win32Exception(waitError, "Waiting for HID I/O failed.");
                }
            }
            if (!GetOverlappedResult(handle, overlapped, out transferred, false))
            {
                int error = Marshal.GetLastWin32Error();
                throw new Win32Exception(error, "HID I/O failed (Win32 " + error + ").");
            }
            if (transferred != bytes.Length)
                throw new IOException("Short HID transfer: " + transferred + " of " + bytes.Length + " bytes.");
        }
        finally
        {
            if (pinned.IsAllocated)
                pinned.Free();
            if (overlapped != IntPtr.Zero)
                Marshal.FreeHGlobal(overlapped);
            CloseHandle(evt);
        }
    }

    public byte[] Exchange(byte[] report)
    {
        if (report == null || report.Length != Sena30KProtocol.MainReportSize || report[0] != 1)
            throw new ArgumentException("Invalid main HID report.");
        Transfer(report, true);
        Stopwatch timer = Stopwatch.StartNew();
        do
        {
            byte[] reply = new byte[Sena30KProtocol.MainReplySize];
            Transfer(reply, false);
            if (!Sena30KProtocol.MainReplyIsBusy(reply, report[1]))
                return reply;
        } while (timer.Elapsed < TimeSpan.FromSeconds(60));
        throw new TimeoutException("Device remained busy for command 0x" + report[1].ToString("X2") + ".");
    }

    public void Dispose()
    {
        handle.Dispose();
    }
}

public static class Sena30KMainUpdate
{
    public static void SendComponent(ISenaMainTransport transport, int selector, byte[] image, Action<string> log)
    {
        if (transport == null)
            throw new ArgumentNullException("transport");
        if (image == null || image.Length == 0)
            throw new ArgumentException("Empty firmware image.");
        if (log == null)
            throw new ArgumentNullException("log");

        log("Sending begin (05, selector " + selector.ToString("X2") + ").");
        transport.Exchange(Sena30KProtocol.BeginMainComponent(selector));
        int nextPercent = 10;
        for (int offset = 0; offset < image.Length; )
        {
            int count = Math.Min(Sena30KProtocol.MainChunkSize, image.Length - offset);
            transport.Exchange(Sena30KProtocol.MainData(image, offset, count));
            offset += count;
            int percent = (int)((long)offset * 100 / image.Length);
            if (percent >= nextPercent)
            {
                log("Data acknowledged: " + offset + "/" + image.Length + " bytes (" + percent + "%).");
                nextPercent += 10;
            }
        }
        log("Sending end (07).");
        transport.Exchange(Sena30KProtocol.EndMainComponent());
    }

    public static void SendImage(ISenaMainTransport transport, byte[] image, Action<string> log)
    {
        SendComponent(transport, 0, image, log);
        log("Sending experimental main-only finalization (08).");
        transport.Exchange(Sena30KProtocol.FinishMainUpdate());
        log("Finalization acknowledged. This does not establish persistent flash contents.");
    }
}

public static class Sena30KMainFlash
{
    private const string ExpectedSha256 = "885A44CFE0D20F3ACE64EDE34BAFC9EC904E039D8171FF637DED05C96640942F";
    private static StreamWriter logFile;

    private static void Log(string message)
    {
        string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff zzz") + " " + message;
        Console.WriteLine(line);
        if (logFile != null)
            logFile.WriteLine(line);
    }

    private static string QueryVersion(ISenaMainTransport transport)
    {
        byte[] reply = transport.Exchange(Sena30KProtocol.QueryMainVersion());
        return BitConverter.ToString(reply, 3, 4);
    }

    private static byte[] ReadVerifiedImage(string path)
    {
        byte[] image = File.ReadAllBytes(path);
        using (SHA256 hash = SHA256.Create())
        {
            string actual = BitConverter.ToString(hash.ComputeHash(image)).Replace("-", "");
            if (image.Length != 1062186 || actual != ExpectedSha256)
                throw new InvalidDataException("Main image does not match the verified 4.5.2 component.");
        }
        return image;
    }

    public static int Main(string[] args)
    {
        if (args.Length != 1 && args.Length != 3)
        {
            Console.Error.WriteLine("Usage: Sena30KMainFlash --probe | --flash-main <30K.img> <new-log-file>");
            return 2;
        }
        if ((args.Length == 1 && args[0] != "--probe") ||
            (args.Length == 3 && args[0] != "--flash-main"))
        {
            Console.Error.WriteLine("Invalid mode.");
            return 2;
        }

        try
        {
            byte[] image = args.Length == 3 ? ReadVerifiedImage(args[1]) : null;
            if (image != null)
            {
                logFile = new StreamWriter(new FileStream(args[2], FileMode.CreateNew,
                    FileAccess.Write, FileShare.Read));
                logFile.AutoFlush = true;
                Log("Verified main component SHA-256: " + ExpectedSha256);
                Log("Experimental main-only flash. Voice and mesh components will not be sent.");
            }
            string before;
            using (ISenaMainTransport transport = new SenaMainHidTransport(Sena30KHidInspect.FindMainPath()))
            {
                before = QueryVersion(transport);
                Log("Version query response data before: " + before);
                if (image == null)
                    return 0;
                Sena30KMainUpdate.SendImage(transport, image, Log);
            }
            Log("Waiting 65 seconds before re-identification, as in the original updater.");
            Thread.Sleep(65000);
            string path = null;
            for (int attempt = 0; attempt < 100 && path == null; attempt++)
            {
                path = Sena30KHidInspect.FindMainPathOrNull();
                if (path == null)
                    Thread.Sleep(1000);
            }
            if (path == null)
                throw new InvalidOperationException("Main HID interface did not return after finalization.");
            bool versionChanged;
            using (ISenaMainTransport transport = new SenaMainHidTransport(path))
            {
                string after = QueryVersion(transport);
                Log("Version query response data after: " + after);
                versionChanged = after != before;
                Log(versionChanged ? "Version response changed." : "Version response unchanged.");
            }
            Log("Version query is not flash readback; test device startup separately.");
            return versionChanged ? 0 : 3;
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
