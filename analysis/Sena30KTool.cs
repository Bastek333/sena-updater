using System;
using System.ComponentModel;
using System.IO;
using System.Threading;

public static class Sena30KTool
{
    private static readonly string Root = AppDomain.CurrentDomain.BaseDirectory;
    private static readonly string Components = Path.Combine(Root, "30K-v4.5.2-components");
    private static StreamWriter logFile;

    private static void Log(string message)
    {
        string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff zzz") + " " + message;
        Console.WriteLine(line);
        if (logFile != null)
            logFile.WriteLine(line);
    }

    private static byte[] Component(string name)
    {
        if (name == "main")
            return Sena30KFullFlash.Verified(Path.Combine(Components, "30K.img"), 1062186,
                "885A44CFE0D20F3ACE64EDE34BAFC9EC904E039D8171FF637DED05C96640942F");
        if (name == "voice")
            return Sena30KFullFlash.Verified(Path.Combine(Components, "vp.bin"), 5211712,
                "6CFE0341C2AE6BD7D892DF44D54B622BD50AA146108A93EEE9E6A9E1ABD1BD20");
        if (name == "mesh")
            return Sena30KFullFlash.Verified(Path.Combine(Components, "Submesh_v0.5b0.bin"), 1135276,
                "825E806EE87373A749A66766AC3EF9B1C7601FCC1E32B8DCD2FA1EF09F5AC7CF");
        throw new ArgumentException("Unknown component: " + name);
    }

    private static byte[] MeshStatus(int attempts)
    {
        using (ISenaMeshTransport mesh = new SenaMeshHidTransport(Sena30KFullFlash.FindMesh(attempts)))
        {
            byte[] status = mesh.Exchange(Sena30KProtocol.QueryMeshStatus(), 3);
            Log("Mesh 0A response: " + BitConverter.ToString(status));
            return status;
        }
    }

    private static bool UpdateMesh(ISenaMainTransport main, byte[] image, bool force)
    {
        Log("Starting update initialization (50).");
        main.Exchange(Sena30KProtocol.BeginFullUpdate());
        Thread.Sleep(3000);
        bool restartAcknowledged;
        using (ISenaMeshTransport mesh = new SenaMeshHidTransport(Sena30KFullFlash.FindMesh(100)))
            restartAcknowledged = Sena30KFullUpdate.SendMesh(mesh, image, Log, force);
        Log("Waiting for mesh after restart.");
        Thread.Sleep(6000);
        byte[] status = MeshStatus(100);
        if (!restartAcknowledged && status[2] != 1)
            throw new InvalidDataException("Mesh status differs from the observed updater sequence; stopping.");
        return restartAcknowledged;
    }

    private static void VerifyMainReturn(string before)
    {
        Log("Waiting 65 seconds before re-identification.");
        Thread.Sleep(65000);
        using (ISenaMainTransport main = new SenaMainHidTransport(Sena30KFullFlash.FindMain(100)))
        {
            string after = Sena30KFullFlash.Version(main);
            Log("Version response after: " + after);
            Log(after == before ? "Version response unchanged." : "Version response changed.");
        }
    }

    private static int Flash(string target, bool force)
    {
        if (target != "full" && target != "main" && target != "voice" && target != "mesh")
            throw new ArgumentException("Unknown flash target: " + target);
        if (target != "full" && !force)
            throw new InvalidOperationException("Individual component update is experimental; add --force to acknowledge it.");

        byte[] mainImage = target == "full" || target == "main" ? Component("main") : null;
        byte[] voiceImage = target == "full" || target == "voice" ? Component("voice") : null;
        byte[] meshImage = target == "full" || target == "mesh" ? Component("mesh") : null;
        string logPath = Path.Combine(Root, "sena30k-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") +
            "-" + Guid.NewGuid().ToString("N").Substring(0, 8) + ".log");
        logFile = new StreamWriter(new FileStream(logPath, FileMode.CreateNew, FileAccess.Write, FileShare.Read));
        logFile.AutoFlush = true;
        Log("Log: " + logPath);
        Log("Target: " + target + "; --force: " + force + ". Firmware hashes verified.");
        Log("--force never bypasses image, device, block CRC, or device-status validation.");
        string before;
        bool meshRestartAcknowledged = true;
        using (ISenaMainTransport main = new SenaMainHidTransport(Sena30KFullFlash.FindMain(1)))
        {
            before = Sena30KFullFlash.Version(main);
            Log("Version response before: " + before);
            if (meshImage != null)
                meshRestartAcknowledged = UpdateMesh(main, meshImage, force);
            if (target == "full")
                Sena30KFullUpdate.SendMainAndVoice(main, mainImage, voiceImage, Log);
            else if (target == "main")
                Sena30KMainUpdate.SendImage(main, mainImage, Log);
            else if (target == "voice")
            {
                Sena30KMainUpdate.SendComponent(main, 1, voiceImage, Log);
                Log("Voice-only update ended with 07; independent activation is unknown.");
            }
        }
        if (target == "full" || target == "main")
            VerifyMainReturn(before);
        if (!meshRestartAcknowledged)
            Log("Mesh restart acknowledgement was not received; returned status is not flash readback.");
        Log("Persistent flash contents and device startup have not been verified.");
        return 3;
    }

    private static void Usage()
    {
        Console.WriteLine("Sena30K status");
        Console.WriteLine("Sena30K flash full [--force]");
        Console.WriteLine("Sena30K flash main|voice|mesh --force");
        Console.WriteLine("Sena30K erase | boot (not supported)");
    }

    public static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0 || (args.Length == 1 && (args[0] == "help" || args[0] == "--help")))
            {
                Usage();
                return 0;
            }
            if (args[0] == "erase" || args[0] == "boot")
                throw new InvalidOperationException("Unsupported: no verified erase command or Sena 30K boot-mode procedure.");
            if (args.Length == 1 && args[0] == "status")
            {
                using (ISenaMainTransport main = new SenaMainHidTransport(Sena30KFullFlash.FindMain(1)))
                    Log("Main version response: " + Sena30KFullFlash.Version(main));
                MeshStatus(1);
                return 0;
            }
            if ((args.Length == 2 || args.Length == 3) && args[0] == "flash" &&
                (args.Length == 2 || args[2] == "--force"))
                return Flash(args[1], args.Length == 3);
            Usage();
            return 2;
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
