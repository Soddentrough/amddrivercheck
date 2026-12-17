using System.Buffers.Binary;
using System.IO;
using DriverCheck.App.Services;
using Xunit;

namespace DriverCheck.App.Tests;

public class Pagedu64DumpParserTests
{
    private static byte[] CreateSyntheticPagedu64(
        uint bugCheckCode = 0x00000116,
        uint osBuild = 26100,
        uint machineType = 0x8664,
        uint dumpType = 4,
        DateTime? crashTimeUtc = null,
        TimeSpan? uptime = null)
    {
        var buf = new byte[4096];
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x0000), 0x45474150); // PAGE
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x0004), 0x34365544); // DU64
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x000C), osBuild);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x0030), machineType);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x0034), 16);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x0038), bugCheckCode);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(0x0040), 0xFFFFAA0011223344);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(0x0048), 0x0000000000000002);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(0x0050), 0xFFFFFFFFC00000B5);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(0x0058), 0x0000000000000000);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x0F88), dumpType);

        var dt = crashTimeUtc ?? new DateTime(2026, 11, 20, 14, 30, 0, DateTimeKind.Utc);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(0x0FA8), dt.ToFileTimeUtc());

        var up = uptime ?? new TimeSpan(1, 2, 15, 42, 500);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(0x0FB8), up.Ticks);
        return buf;
    }

    [Fact]
    public void TryParse_ValidPagedu64Span_ExtractsAllFields()
    {
        var crashDt = new DateTime(2026, 11, 20, 14, 30, 0, DateTimeKind.Utc);
        var up = new TimeSpan(1, 2, 15, 42, 500);
        var buf = CreateSyntheticPagedu64(0x00000116, 26100, 0x8664, 4, crashDt, up);

        bool ok = Pagedu64DumpParser.TryParse(buf, out var info);

        Assert.True(ok);
        Assert.Equal("PAGEDU64", info.Signature);
        Assert.Equal((uint)26100, info.OsBuild);
        Assert.Equal("64-bit (x64)", info.Architecture);
        Assert.Equal((uint)16, info.ProcessorCount);
        Assert.Equal("0x00000116", info.BugCheckCode);
        Assert.Equal("0xFFFFAA0011223344", info.BugCheckParameters[0]);
        Assert.Equal("0x2", info.BugCheckParameters[1]);
        Assert.Equal("0xFFFFFFFFC00000B5", info.BugCheckParameters[2]);
        Assert.Equal("0x0", info.BugCheckParameters[3]);
        Assert.Equal("Small Memory Dump (Minidump)", info.DumpTypeName);
        Assert.Equal(crashDt, info.CrashTimeUtc);
        Assert.Equal(up, info.Uptime);
    }

    [Fact]
    public void TryParse_InvalidOrTruncatedData_ReturnsFalse()
    {
        Assert.False(Pagedu64DumpParser.TryParse(new byte[1024], out _));

        var badSig = CreateSyntheticPagedu64();
        badSig[0] = (byte)'M'; // Not PAGE
        Assert.False(Pagedu64DumpParser.TryParse(badSig, out _));
    }

    [Fact]
    public void TryParse_FromFile_WorksCorrectly()
    {
        var tmp = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(tmp, CreateSyntheticPagedu64(0x0000009F));
            bool ok = Pagedu64DumpParser.TryParse(tmp, out var info);
            Assert.True(ok);
            Assert.Equal("0x0000009F", info.BugCheckCode);
        }
        finally
        {
            File.Delete(tmp);
        }
    }
}
