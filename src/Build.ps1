$ErrorActionPreference = 'Stop'
$framework = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319'
$output = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\Package\WindowsUtil.exe'))
[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($output)) | Out-Null
$sources = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.cs' -File | ForEach-Object FullName)
& (Join-Path $framework 'csc.exe') /nologo /target:winexe /platform:anycpu /optimize+ /warn:4 /codepage:65001 /win32manifest:"$PSScriptRoot\WindowsUtil.manifest" /out:"$output" /r:System.Management.dll /r:System.Web.Extensions.dll /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll $sources
if ($LASTEXITCODE -ne 0) { throw "Compilation failed ($LASTEXITCODE)." }
