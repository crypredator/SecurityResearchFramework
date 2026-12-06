param(
    [Parameter(Mandatory = $true)]
    [string]$Python
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$build = Join-Path $root "build"
$classes = Join-Path $build "classes"
$testClasses = Join-Path $build "test-classes"
$apiJar = Join-Path $root ".deps\montoya-api-2026.7.jar"
if (-not (Test-Path $Python)) { throw "Python interpreter not found." }
if (-not (Test-Path $classes) -or -not (Test-Path $testClasses) -or -not (Test-Path $apiJar)) {
    throw "Run build.ps1 before verify-interop.ps1."
}

$javaHome = $env:JAVA_HOME
if (-not $javaHome -or -not (Test-Path (Join-Path $javaHome "bin\javac.exe"))) {
    $jdkRoot = Join-Path $env:ProgramFiles "Java"
    $jdk = Get-ChildItem $jdkRoot -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName "bin\javac.exe") } |
        Sort-Object Name -Descending |
        Select-Object -First 1
    if ($null -eq $jdk) { throw "JDK not found." }
    $javaHome = $jdk.FullName
}
$java = Join-Path $javaHome "bin\java.exe"
$classpath = "$classes;$testClasses;$apiJar"
$interopDir = Join-Path $build "interop"
if (Test-Path $interopDir) { Remove-Item $interopDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $interopDir | Out-Null

& $java -classpath $classpath srf.burp.ClockCaptureInteropFixture $interopDir
if ($LASTEXITCODE -ne 0) { throw "Java interop fixture generation failed." }

$env:PYTHONPATH = Join-Path (Split-Path -Parent (Split-Path -Parent $root)) "src"
$env:SRF_INTEROP_DIR = $interopDir
@'
import hashlib
import io
import os
from pathlib import Path
from srf.core.validation import ResearchCase
from srf.integrations.http.clock_provenance import verify_clock_attestation
from srf.integrations.http.har import import_artifact

base = Path(os.environ["SRF_INTEROP_DIR"])
har = (base / "interop.har").read_bytes()
sidecar = (base / "interop.clock.json").read_bytes()
public_der = (base / "interop.clock-public.der").read_bytes()
key_id = hashlib.sha256(public_der).hexdigest()
result = verify_clock_attestation(
    har,
    sidecar,
    {key_id: public_der},
    accepted_profiles={"srf.burp.proxy-callback-envelope.v1": "strict_order_only"},
)
assert result.integrity_verified, result.diagnostics
assert result.producer_trusted, result.diagnostics
assert result.temporal_capability == "strict_order_only", result.diagnostics
assert result.entry_count == 1, result.entry_count

imported = import_artifact(
    ResearchCase(case="synthetic-clock-capture-interop"),
    io.BytesIO(har),
)
assert imported.status == "complete", imported.status
assert imported.summary.discovered_records == 1
assert imported.summary.extracted_messages == 2
request, response = imported.exchanges[0].messages
assert request.body.decoded == b'{"id":"7"}'
assert response.body.decoded == b'{"id":"7","state":"open"}'
print("JAVA_TO_PYTHON_ATTESTATION=PASS")
print("HAR_IMPORT_AND_BASE64_BODIES=PASS")
'@ | & $Python -
if ($LASTEXITCODE -ne 0) { throw "Python rejected the Java-generated attestation." }
