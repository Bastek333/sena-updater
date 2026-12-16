param(
    [Parameter(Mandatory = $true)]
    [string] $Image,

    [Parameter(Mandatory = $true)]
    [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
$imagePath = (Resolve-Path -LiteralPath $Image).ProviderPath
$outputPath = (Resolve-Path -LiteralPath $OutputDirectory).ProviderPath
if (-not [IO.Directory]::Exists($outputPath)) {
    throw "Output path is not a directory: $outputPath"
}

$bytes = [IO.File]::ReadAllBytes($imagePath)
if ($bytes.Length -lt 0x42c -or [BitConverter]::ToUInt32($bytes, 0x20) -ne 3) {
    throw 'Unsupported or incomplete Sena 30K image header.'
}

$entries = @(
    @{ Table = 0x2c; Name = 0x12c; Pattern = '^30K\.img$' },
    @{ Table = 0x4c; Name = 0x264; Pattern = '^vp\.bin$' },
    @{ Table = 0x6c; Name = 0x39c; Pattern = '^Submesh_[A-Za-z0-9._-]+\.bin$' }
)
$parts = @()
$nextOffset = 0x42c
$md5 = [Security.Cryptography.MD5]::Create()
try {
    foreach ($entry in $entries) {
        $nameBytes = [Text.Encoding]::ASCII.GetString($bytes, $entry.Name, 64)
        $end = $nameBytes.IndexOf([char]0)
        if ($end -lt 0) {
            throw 'Invalid component name in image header.'
        }
        $name = $nameBytes.Substring(0, $end)
        if ($name -cnotmatch $entry.Pattern) {
            throw "Unexpected component name: $name"
        }
        $offset = [BitConverter]::ToUInt32($bytes, $entry.Table)
        $length = [BitConverter]::ToUInt32($bytes, $entry.Table + 4)
        if ($offset -ne $nextOffset -or $length -eq 0 -or
            ([long]$offset + $length) -gt $bytes.Length) {
            throw "Invalid bounds for component $name."
        }
        $expected = [BitConverter]::ToString($bytes, $entry.Table + 8, 16)
        $actual = [BitConverter]::ToString($md5.ComputeHash($bytes, [int]$offset, [int]$length))
        if ($actual -ne $expected) {
            throw "MD5 mismatch for component $name; no files were extracted."
        }
        $destination = Join-Path $outputPath $name
        if ([IO.File]::Exists($destination) -or [IO.Directory]::Exists($destination)) {
            throw "Output already exists: $destination"
        }
        $parts += [pscustomobject]@{
            Name = $name
            Offset = [int]$offset
            Length = [int]$length
            MD5 = $actual.Replace('-', '')
            Destination = $destination
        }
        $nextOffset = [long]$offset + $length
    }
    if ($nextOffset -ne $bytes.Length) {
        throw 'Unexpected trailing data after firmware components.'
    }
}
finally {
    $md5.Dispose()
}

foreach ($part in $parts) {
    $stream = [IO.File]::Open($part.Destination, [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $stream.Write($bytes, $part.Offset, $part.Length)
    }
    finally {
        $stream.Dispose()
    }
    Write-Output ("{0}  {1} bytes  MD5 {2}" -f $part.Destination, $part.Length, $part.MD5)
}
