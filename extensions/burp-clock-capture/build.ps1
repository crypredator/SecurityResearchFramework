$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$version = "2026.7"
$apiName = "montoya-api-$version.jar"
$deps = Join-Path $root ".deps"
$apiJar = Join-Path $deps $apiName
$apiUrl = "https://repo.maven.apache.org/maven2/net/portswigger/burp/extensions/montoya-api/$version/$apiName"
$expectedHash = "cb852b7b883290fcc1d21b13d80fa10f5b13a0f57335d710d2b1e5956ecb2a94"

New-Item -ItemType Directory -Force -Path $deps | Out-Null
if (-not (Test-Path $apiJar)) {
    Write-Host "Downloading Montoya API $version (compile-time only)..."
    Invoke-WebRequest -Uri $apiUrl -OutFile $apiJar -TimeoutSec 60
}

$actualHash = (Get-FileHash $apiJar -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualHash -ne $expectedHash) {
    throw "Montoya API checksum verification failed."
}

$javaHome = $env:JAVA_HOME
if (-not $javaHome -or -not (Test-Path (Join-Path $javaHome "bin\javac.exe"))) {
    $jdkRoot = Join-Path $env:ProgramFiles "Java"
    $jdk = Get-ChildItem $jdkRoot -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName "bin\javac.exe") } |
        Sort-Object Name -Descending |
        Select-Object -First 1
    if ($null -eq $jdk) {
        throw "JDK not found. Set JAVA_HOME to a JDK with javac --release 21 support."
    }
    $javaHome = $jdk.FullName
}
$javac = Join-Path $javaHome "bin\javac.exe"
$java = Join-Path $javaHome "bin\java.exe"
$jarTool = Join-Path $javaHome "bin\jar.exe"
foreach ($tool in @($javac, $java, $jarTool)) {
    if (-not (Test-Path $tool)) {
        throw "Required JDK tool is missing."
    }
}

$build = Join-Path $root "build"
$classes = Join-Path $build "classes"
$testClasses = Join-Path $build "test-classes"
New-Item -ItemType Directory -Force -Path $build | Out-Null
if (Test-Path $classes) { Remove-Item $classes -Recurse -Force }
if (Test-Path $testClasses) { Remove-Item $testClasses -Recurse -Force }
New-Item -ItemType Directory -Force -Path $classes, $testClasses | Out-Null

$mainSources = @(Get-ChildItem (Join-Path $root "src\main\java") -Filter "*.java" -Recurse |
    ForEach-Object { $_.FullName })
if ($mainSources.Count -eq 0) {
    throw "No Java main sources were found."
}
Write-Host "Compiling extension for Java 21..."
& $javac --release 21 -encoding UTF-8 -classpath $apiJar -d $classes $mainSources
if ($LASTEXITCODE -ne 0) { throw "javac failed." }

$resources = Join-Path $root "src\main\resources"
if (Test-Path $resources) {
    Copy-Item (Join-Path $resources "*") $classes -Recurse -Force
}

$testSources = @(Get-ChildItem (Join-Path $root "src\test\java") -Filter "*.java" -Recurse |
    ForEach-Object { $_.FullName })
if ($testSources.Count -gt 0) {
    & $javac --release 21 -encoding UTF-8 -classpath "$classes;$apiJar" -d $testClasses $testSources
    if ($LASTEXITCODE -ne 0) { throw "Java self-test compilation failed." }
    & $java -classpath "$classes;$testClasses;$apiJar" srf.burp.ClockCaptureSelfTest
    if ($LASTEXITCODE -ne 0) { throw "Java self-tests failed." }
}

$serviceFile = Join-Path $classes "META-INF\services\burp.api.montoya.BurpExtension"
$entryClass = Join-Path $classes "srf\burp\ClockCaptureExtension.class"
if (-not (Test-Path $serviceFile) -or -not (Test-Path $entryClass)) {
    throw "Montoya extension service registration or entry class is missing."
}

$output = Join-Path $build "srf-burp-clock-capture-0.1.1.jar"
if (Test-Path $output) { Remove-Item $output -Force }
& $jarTool --create --file $output -C $classes .
if ($LASTEXITCODE -ne 0) { throw "JAR packaging failed." }

$contents = & $jarTool --list --file $output
if ($LASTEXITCODE -ne 0 -or $contents -notcontains "META-INF/services/burp.api.montoya.BurpExtension") {
    throw "Packaged JAR is missing Montoya service registration."
}
Write-Host "BUILD=PASS"
Write-Host "JAVA_TARGET=21"
Write-Host "MONTOYA_API=$version"
Write-Host "MONTOYA_API_SHA256=$actualHash"
Write-Host "OUTPUT=$output"
