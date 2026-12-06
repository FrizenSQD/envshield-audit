<#
.SYNOPSIS
    Zero-dependency build, test, and JAR packaging script for envshield-audit (Java 21 LTS).
.EXAMPLE
    .\build.ps1
    .\build.ps1 -Task test
    .\build.ps1 -Task jar
    .\build.ps1 -Task clean
#>
param(
    [ValidateSet("all", "compile", "test", "jar", "clean")]
    [string]$Task = "all",
    [string]$Version = "1.0.0"
)

$ErrorActionPreference = "Stop"

$Root = $PSScriptRoot
$MainSrc = Join-Path $Root "src\main\java"
$TestSrc = Join-Path $Root "src\test\java"
$BuildDir = Join-Path $Root "build"
$MainClasses = Join-Path $BuildDir "classes\main"
$TestClasses = Join-Path $BuildDir "classes\test"
$ArtifactDir = Join-Path $Root "release-artifacts"
$JarPath = Join-Path $ArtifactDir "envshield-audit-v$Version.jar"
$MainClass = "dev.frizensqd.envshield.Main"

function Invoke-Clean {
    Write-Host "[clean] Removing build/ ..." -ForegroundColor Cyan
    if (Test-Path $BuildDir) {
        Remove-Item -Recurse -Force $BuildDir
    }
}

function Invoke-Compile {
    Write-Host "[compile] Compiling main sources with javac --release 21 -Xlint:all -Werror ..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path $MainClasses | Out-Null
    $sources = Get-ChildItem -Path $MainSrc -Recurse -Filter "*.java" | ForEach-Object { $_.FullName }
    if ($sources.Count -eq 0) {
        throw "No Java source files found in $MainSrc"
    }
    & javac --release 21 -Xlint:all -Werror -encoding UTF-8 -d $MainClasses $sources
    if ($LASTEXITCODE -ne 0) {
        throw "Main compilation failed with exit code $LASTEXITCODE"
    }
    Write-Host "[compile] Compiled $($sources.Count) source file(s) with 0 warnings." -ForegroundColor Green
}

function Invoke-Test {
    Invoke-Compile
    Write-Host "[test] Compiling test sources ..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path $TestClasses | Out-Null
    $testSources = Get-ChildItem -Path $TestSrc -Recurse -Filter "*.java" | ForEach-Object { $_.FullName }
    if ($testSources.Count -eq 0) {
        throw "No Java test files found in $TestSrc"
    }
    & javac --release 21 -Xlint:all -Werror -encoding UTF-8 -cp $MainClasses -d $TestClasses $testSources
    if ($LASTEXITCODE -ne 0) {
        throw "Test compilation failed with exit code $LASTEXITCODE"
    }
    Write-Host "[test] Running EnvShieldTestSuite ..." -ForegroundColor Cyan
    & java -cp "$MainClasses;$TestClasses" dev.frizensqd.envshield.EnvShieldTestSuite
    if ($LASTEXITCODE -ne 0) {
        throw "Test suite failed with exit code $LASTEXITCODE"
    }
}

function Invoke-Jar {
    Invoke-Compile
    Write-Host "[jar] Packaging runnable JAR -> $JarPath ..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path $ArtifactDir | Out-Null
    $manifestPath = Join-Path $BuildDir "MANIFEST.MF"
    $manifest = @(
        "Manifest-Version: 1.0",
        "Main-Class: $MainClass",
        "Implementation-Title: envshield-audit",
        "Implementation-Version: $Version",
        "Implementation-Vendor: FrizenSQD",
        ""
    ) -join "`r`n"
    [System.IO.File]::WriteAllText($manifestPath, $manifest, [System.Text.UTF8Encoding]::new($false))
    & jar cfm $JarPath $manifestPath -C $MainClasses .
    if ($LASTEXITCODE -ne 0) {
        throw "JAR creation failed with exit code $LASTEXITCODE"
    }
    $size = (Get-Item $JarPath).Length
    Write-Host "[jar] Created $JarPath ($size bytes)." -ForegroundColor Green
}

switch ($Task) {
    "clean"   { Invoke-Clean }
    "compile" { Invoke-Compile }
    "test"    { Invoke-Test }
    "jar"     { Invoke-Jar }
    "all"     { Invoke-Clean; Invoke-Test; Invoke-Jar }
}
