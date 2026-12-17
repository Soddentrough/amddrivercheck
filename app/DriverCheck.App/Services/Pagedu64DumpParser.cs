using System.Buffers.Binary;
using System.IO;
using DriverCheck.App.Models;

namespace DriverCheck.App.Services;

public static class Pagedu64DumpParser
{
    private const uint PageSignature = 0x45474150; // "PAGE"
    private const uint Du64ValidDump = 0x34365544; // "DU64"

    public static bool TryParse(string path, out Pagedu64Info info)
    {
        info = null!;
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            return false;

        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length < 4096) return false;

            Span<byte> buffer = stackalloc byte[4096];
            int totalRead = 0;
            while (totalRead < buffer.Length)
            {
                int read = fs.Read(buffer[totalRead..]);
                if (read <= 0) break;
                totalRead += read;
            }

            return totalRead == 4096 && TryParse(buffer, out info);
        }
        catch
        {
            return false;
        }
    }

    public static bool TryParse(ReadOnlySpan<byte> data, out Pagedu64Info info)
    {
        info = null!;
        if (data.Length < 4096) return false;

        uint sig = BinaryPrimitives.ReadUInt32LittleEndian(data[0x0000..]);
        uint valid = BinaryPrimitives.ReadUInt32LittleEndian(data[0x0004..]);
        if (sig != PageSignature || valid != Du64ValidDump)
            return false;

        uint minorVersion = BinaryPrimitives.ReadUInt32LittleEndian(data[0x000C..]);
        uint machineType = BinaryPrimitives.ReadUInt32LittleEndian(data[0x0030..]);
        uint processorCount = BinaryPrimitives.ReadUInt32LittleEndian(data[0x0034..]);
        uint bugCheckCode = BinaryPrimitives.ReadUInt32LittleEndian(data[0x0038..]);
        ulong p1 = BinaryPrimitives.ReadUInt64LittleEndian(data[0x0040..]);
        ulong p2 = BinaryPrimitives.ReadUInt64LittleEndian(data[0x0048..]);
        ulong p3 = BinaryPrimitives.ReadUInt64LittleEndian(data[0x0050..]);
        ulong p4 = BinaryPrimitives.ReadUInt64LittleEndian(data[0x0058..]);
        uint dumpType = BinaryPrimitives.ReadUInt32LittleEndian(data[0x0F88..]);
        long sysTimeRaw = BinaryPrimitives.ReadInt64LittleEndian(data[0x0FA8..]);
        long uptimeRaw = BinaryPrimitives.ReadInt64LittleEndian(data[0x0FB8..]);

        string arch = machineType switch
        {
            0x8664 => "64-bit (x64)",
            0xAA64 => "64-bit (ARM64)",
            0x014C => "32-bit (x86)",
            _ => $"Arch 0x{machineType:X}"
        };

        string dumpTypeName = dumpType switch
        {
            1 => "Full Memory Dump",
            2 => "Kernel Summary Dump",
            4 => "Small Memory Dump (Minidump)",
            5 => "Bitmap Dump",
            6 => "Active Memory Dump",
            _ => $"Kernel Dump ({dumpType})"
        };

        DateTime? crashTimeUtc = null;
        if (sysTimeRaw > 0)
        {
            try
            {
                if (sysTimeRaw <= DateTime.MaxValue.ToFileTimeUtc())
                {
                    crashTimeUtc = DateTime.FromFileTimeUtc(sysTimeRaw);
                }
            }
            catch
            {
                crashTimeUtc = null;
            }
        }

        TimeSpan? uptime = null;
        if (uptimeRaw > 0)
        {
            try
            {
                uptime = TimeSpan.FromTicks(uptimeRaw);
            }
            catch
            {
                uptime = null;
            }
        }

        info = new Pagedu64Info
        {
            OsBuild = minorVersion,
            Architecture = arch,
            ProcessorCount = processorCount,
            BugCheckCode = $"0x{bugCheckCode:X8}",
            BugCheckParameters = new[]
            {
                $"0x{p1:X}",
                $"0x{p2:X}",
                $"0x{p3:X}",
                $"0x{p4:X}"
            },
            DumpType = dumpType,
            DumpTypeName = dumpTypeName,
            CrashTimeUtc = crashTimeUtc,
            Uptime = uptime
        };

        return true;
    }
}
