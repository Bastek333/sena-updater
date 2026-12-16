using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class Sena30KHidInspect
{
    private const int NoMoreItems = 259;
    private const int InsufficientBuffer = 122;
    private static readonly IntPtr InvalidHandle = new IntPtr(-1);

    [StructLayout(LayoutKind.Sequential)]
    private struct InterfaceData
    {
        public int Size;
        public Guid ClassGuid;
        public int Flags;
        public IntPtr Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HidAttributes
    {
        public int Size;
        public ushort VendorId;
        public ushort ProductId;
        public ushort Version;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct HidCaps
    {
        public ushort Usage;
        public ushort UsagePage;
        public ushort InputReportLength;
        public ushort OutputReportLength;
        public ushort FeatureReportLength;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 17)]
        public ushort[] Reserved;
        public ushort LinkCollections;
        public ushort InputButtonCaps;
        public ushort InputValueCaps;
        public ushort InputDataIndices;
        public ushort OutputButtonCaps;
        public ushort OutputValueCaps;
        public ushort OutputDataIndices;
        public ushort FeatureButtonCaps;
        public ushort FeatureValueCaps;
        public ushort FeatureDataIndices;
    }

    [DllImport("hid.dll")]
    private static extern void HidD_GetHidGuid(out Guid guid);
    [DllImport("hid.dll", SetLastError = true)]
    private static extern bool HidD_GetAttributes(SafeFileHandle handle, ref HidAttributes attributes);
    [DllImport("hid.dll", SetLastError = true)]
    private static extern bool HidD_GetPreparsedData(SafeFileHandle handle, out IntPtr data);
    [DllImport("hid.dll")]
    private static extern bool HidD_FreePreparsedData(IntPtr data);
    [DllImport("hid.dll")]
    private static extern int HidP_GetCaps(IntPtr data, out HidCaps caps);

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr SetupDiGetClassDevs(ref Guid guid, string enumerator,
        IntPtr parent, uint flags);
    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiEnumDeviceInterfaces(IntPtr info, IntPtr device,
        ref Guid guid, uint index, ref InterfaceData data);
    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool SetupDiGetDeviceInterfaceDetail(IntPtr info, ref InterfaceData data,
        IntPtr detail, int detailSize, out int requiredSize, IntPtr device);
    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr info);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
        IntPtr security, uint creation, uint flags, IntPtr template);

    private static string InterfacePath(IntPtr info, ref InterfaceData data)
    {
        int required;
        bool result = SetupDiGetDeviceInterfaceDetail(info, ref data, IntPtr.Zero, 0,
            out required, IntPtr.Zero);
        int error = Marshal.GetLastWin32Error();
        if (result || error != InsufficientBuffer || required < 6 || required > 65536)
            throw new Win32Exception(error, "Could not determine HID interface path size.");

        IntPtr detail = Marshal.AllocHGlobal(required);
        try
        {
            Marshal.WriteInt32(detail, IntPtr.Size == 8 ? 8 : 6);
            if (!SetupDiGetDeviceInterfaceDetail(info, ref data, detail, required,
                out required, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not read HID interface path.");
            string path = Marshal.PtrToStringUni(IntPtr.Add(detail, 4));
            if (String.IsNullOrEmpty(path))
                throw new InvalidOperationException("Empty HID interface path.");
            return path;
        }
        finally
        {
            Marshal.FreeHGlobal(detail);
        }
    }

    private static HidCaps Inspect(string path)
    {
        using (SafeFileHandle handle = CreateFile(path, 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))
        {
            if (handle.IsInvalid)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not inspect Sena HID interface.");

            HidAttributes attributes = new HidAttributes();
            attributes.Size = Marshal.SizeOf(typeof(HidAttributes));
            if (!HidD_GetAttributes(handle, ref attributes))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not read HID attributes.");
            if (attributes.VendorId != 0x092b ||
                (attributes.ProductId != 0x3211 && attributes.ProductId != 0x3220))
                throw new InvalidOperationException("Unexpected HID identity.");

            IntPtr data;
            if (!HidD_GetPreparsedData(handle, out data))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not read HID capabilities.");
            try
            {
                HidCaps caps;
                int status = HidP_GetCaps(data, out caps);
                if (status != 0x00110000)
                    throw new InvalidOperationException("HidP_GetCaps failed: 0x" + status.ToString("X8"));
                Console.WriteLine("PID={0:X4} usage={1:X4}:{2:X4} input={3} output={4} feature={5} updater-match={6}",
                    attributes.ProductId, caps.UsagePage, caps.Usage,
                    caps.InputReportLength, caps.OutputReportLength, caps.FeatureReportLength,
                    caps.UsagePage == 0xff00 && caps.Usage == 1 ? "yes" : "no");
                return caps;
            }
            finally
            {
                if (!HidD_FreePreparsedData(data))
                    throw new InvalidOperationException("Could not release HID capabilities.");
            }
        }
    }

    private static List<string> InterfacePaths()
    {
        Guid guid;
        HidD_GetHidGuid(out guid);
        IntPtr info = SetupDiGetClassDevs(ref guid, null, IntPtr.Zero, 0x12);
        if (info == InvalidHandle)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "HID enumeration failed.");
        try
        {
            List<string> paths = new List<string>();
            for (uint index = 0; ; index++)
            {
                InterfaceData data = new InterfaceData();
                data.Size = Marshal.SizeOf(typeof(InterfaceData));
                if (!SetupDiEnumDeviceInterfaces(info, IntPtr.Zero, ref guid, index, ref data))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == NoMoreItems)
                        break;
                    throw new Win32Exception(error, "HID enumeration failed.");
                }
                paths.Add(InterfacePath(info, ref data));
            }
            return paths;
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(info);
        }
    }

    public static string FindMainPathOrNull()
    {
        string found = null;
        foreach (string path in InterfacePaths())
        {
            if (path.IndexOf("vid_092b&pid_3211", StringComparison.OrdinalIgnoreCase) < 0)
                continue;
            HidCaps caps = Inspect(path);
            if (caps.UsagePage != 0xff00 || caps.Usage != 1 ||
                caps.InputReportLength != Sena30KProtocol.MainReplySize ||
                caps.OutputReportLength != Sena30KProtocol.MainReportSize)
                continue;
            if (found != null)
                throw new InvalidOperationException("Multiple matching main HID interfaces; refusing to choose.");
            found = path;
        }
        return found;
    }

    public static string FindMainPath()
    {
        string found = FindMainPathOrNull();
        if (found == null)
            throw new InvalidOperationException("No matching Sena 30K main HID interface found.");
        return found;
    }

    public static string FindMeshPathOrNull()
    {
        string found = null;
        foreach (string path in InterfacePaths())
        {
            if (path.IndexOf("vid_092b&pid_3220", StringComparison.OrdinalIgnoreCase) < 0)
                continue;
            HidCaps caps = Inspect(path);
            if (caps.UsagePage != 0xff00 || caps.Usage != 1 ||
                caps.InputReportLength != Sena30KProtocol.MeshReportSize ||
                caps.OutputReportLength != Sena30KProtocol.MeshReportSize)
                continue;
            if (found != null)
                throw new InvalidOperationException("Multiple matching mesh HID interfaces; refusing to choose.");
            found = path;
        }
        return found;
    }

    public static int Main()
    {
        try
        {
            int matches = 0;
            foreach (string path in InterfacePaths())
            {
                if (path.IndexOf("vid_092b&pid_3211", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    path.IndexOf("vid_092b&pid_3220", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    Inspect(path);
                    matches++;
                }
            }
            if (matches == 0)
                throw new InvalidOperationException("No Sena 30K HID interfaces found.");
            Console.WriteLine("Inspection only: no HID reports sent.");
            return 0;
        }
        catch (Win32Exception ex) { Console.Error.WriteLine(ex.Message); return 1; }
        catch (InvalidOperationException ex) { Console.Error.WriteLine(ex.Message); return 1; }
    }
}
