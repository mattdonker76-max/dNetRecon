<#
.SYNOPSIS
    Builds the portable single-file dNetRecon.exe (CLAUDE.md section 3).

.DESCRIPTION
    Self-contained: runs on a clean Windows 10/11 x64 machine with no .NET
    installed. Output is one exe in .\publish; the app creates its data folder
    next to wherever the exe is run from.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

dotnet test "$root\tests\NetRecon.Tests" --nologo
if ($LASTEXITCODE -ne 0) { throw "Tests failed; not publishing." }

dotnet publish "$root\src\NetRecon.App\NetRecon.App.csproj" `
    -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true `
    -p:DebugType=embedded `
    -o "$root\publish" --nologo
if ($LASTEXITCODE -ne 0) { throw "Publish failed." }

$exe = Get-Item "$root\publish\dNetRecon.exe"
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant()
"Published $($exe.FullName) ($([math]::Round($exe.Length / 1MB, 1)) MB)"
"SHA-256: $hash"
