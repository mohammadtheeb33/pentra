<#
.SYNOPSIS
    Local single-node Apache Kafka for ADIS development, run natively on Windows (no Docker/WSL).

.DESCRIPTION
    setup   Download Kafka from downloads.apache.org (once), verify its SHA-512 checksum,
            unpack it into <project>\.adis\kafka and prepare a KRaft data directory.
    start   Start the broker in the background on 127.0.0.1:9092 (reachable from this computer
            only) and create the ADIS topics system_logs, auth_events and network_flows.
    stop    Stop the broker (stored events are kept in .adis\kafka\data).
    status  Show whether the broker is running.

    Development only: one broker, no TLS or authentication. Apache does not officially support
    Kafka on Windows; the Docker setup in deploy\kafka\compose.yaml is preferred once WSL works.
    Needs Java 17 or newer on PATH. Nothing outside the project folder is changed.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File deploy\kafka\windows\kafka-native.ps1 setup
    powershell -ExecutionPolicy Bypass -File deploy\kafka\windows\kafka-native.ps1 start
#>
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet('setup', 'start', 'stop', 'status')]
    [string]$Action,
    [string]$Version = '4.3.1'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$kafkaHome = Join-Path $projectRoot '.adis\kafka'
$dist = Join-Path $kafkaHome "kafka_2.13-$Version"
$dataDir = Join-Path $kafkaHome 'data'
$logDir = Join-Path $kafkaHome 'logs'
$properties = Join-Path $kafkaHome 'server.properties'
$pidFile = Join-Path $kafkaHome 'kafka.pid'
$topics = @('system_logs', 'auth_events', 'network_flows')
$clusterId = 'QURJUy1MQUItS0FGS0EtMQ'  # base64 of "ADIS-LAB-KAFKA-1", same as the Docker setup

function Get-JavaExe {
    # 'java' on PATH may be Oracle's launcher stub; use the real java.exe so the saved process
    # id is the broker itself.
    $settings = cmd /c "java -XshowSettings:properties -version 2>&1" | Out-String
    if ($settings -match 'java\.home = (.+)') {
        $exe = Join-Path $Matches[1].Trim() 'bin\java.exe'
        if (Test-Path $exe) { return $exe }
    }
    return (Get-Command java).Source
}

function Invoke-KafkaTool([string]$MainClass, [string[]]$Arguments) {
    $log4j = Join-Path $dist 'config\tools-log4j2.yaml'
    & java "-Dlog4j2.configurationFile=$log4j" -cp "$dist\libs\*" $MainClass @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$MainClass failed with exit code $LASTEXITCODE" }
}

function Get-BrokerProcess {
    if (-not (Test-Path $pidFile)) { return $null }
    $process = Get-Process -Id ([int](Get-Content $pidFile)) -ErrorAction SilentlyContinue
    if ($process -and $process.ProcessName -eq 'java') { return $process }
    return $null
}

function Test-BrokerPort {
    return [bool](Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 9092 -State Listen -ErrorAction SilentlyContinue)
}

switch ($Action) {
    'setup' {
        New-Item -ItemType Directory -Force -Path $kafkaHome, $logDir | Out-Null
        if (-not (Test-Path $dist)) {
            $name = "kafka_2.13-$Version.tgz"
            $url = "https://downloads.apache.org/kafka/$Version/$name"
            $archive = Join-Path $kafkaHome $name
            $checksumFile = "$archive.sha512"
            Write-Host "Downloading $url ..."
            Invoke-WebRequest -Uri $url -OutFile $archive -UseBasicParsing
            Invoke-WebRequest -Uri "$url.sha512" -OutFile $checksumFile -UseBasicParsing
            $published = Get-Content $checksumFile -Raw
            if ($published.Contains(':')) { $published = $published.Substring($published.IndexOf(':') + 1) }
            else { $published = ($published -split '\s+')[0] }
            $expected = ($published -replace '\s', '').ToLowerInvariant()
            $actual = (Get-FileHash -Path $archive -Algorithm SHA512).Hash.ToLowerInvariant()
            if ($actual -ne $expected) {
                Remove-Item $archive, $checksumFile -Force
                throw "SHA-512 checksum mismatch: the download was rejected and deleted."
            }
            Write-Host "SHA-512 checksum verified."
            tar -xzf $archive -C $kafkaHome
            if ($LASTEXITCODE -ne 0) { throw "Unpacking $name failed." }
            Remove-Item $archive, $checksumFile -Force
        }
        $dataPath = $dataDir -replace '\\', '/'
        @(
            '# ADIS development broker: one node, KRaft mode, this computer only.'
            'process.roles=broker,controller'
            'node.id=1'
            'controller.quorum.voters=1@127.0.0.1:9093'
            'listeners=PLAINTEXT://127.0.0.1:9092,CONTROLLER://127.0.0.1:9093'
            'advertised.listeners=PLAINTEXT://127.0.0.1:9092'
            'controller.listener.names=CONTROLLER'
            'listener.security.protocol.map=CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT'
            'inter.broker.listener.name=PLAINTEXT'
            "log.dirs=$dataPath"
            'num.partitions=3'
            'offsets.topic.replication.factor=1'
            'transaction.state.log.replication.factor=1'
            'transaction.state.log.min.isr=1'
            'group.initial.rebalance.delay.ms=0'
            'auto.create.topics.enable=false'
            'log.retention.hours=168'
        ) | Set-Content -Path $properties -Encoding Ascii
        if (-not (Test-Path (Join-Path $dataDir 'meta.properties'))) {
            Invoke-KafkaTool 'kafka.tools.StorageTool' @('format', '-t', $clusterId, '-c', $properties)
        }
        Write-Host "Kafka $Version is ready in $kafkaHome. Next: kafka-native.ps1 start"
    }
    'start' {
        if (-not (Test-Path $properties)) { throw "Run 'kafka-native.ps1 setup' first." }
        if (Get-BrokerProcess) { Write-Host 'Kafka is already running.'; return }
        $java = Get-JavaExe
        $commandLine = "`"$java`" -Xms512m -Xmx512m `"-Dkafka.logs.dir=$logDir`" " +
            "`"-Dlog4j2.configurationFile=$dist\config\log4j2.yaml`" -cp `"$dist\libs\*`" " +
            "kafka.Kafka `"$properties`""
        # Created through WMI so the broker runs detached, without inheriting this console.
        $created = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
            CommandLine = $commandLine; CurrentDirectory = $kafkaHome
        }
        if ($created.ReturnValue -ne 0) { throw "Starting Java failed (code $($created.ReturnValue))." }
        $brokerId = [int]$created.ProcessId
        $brokerId | Set-Content $pidFile
        $deadline = (Get-Date).AddSeconds(90)
        while (-not (Test-BrokerPort)) {
            if (-not (Get-Process -Id $brokerId -ErrorAction SilentlyContinue)) {
                throw "Kafka exited during start-up; see $logDir\server.log"
            }
            if ((Get-Date) -gt $deadline) { throw "Kafka did not open 127.0.0.1:9092 within 90 s; see $logDir" }
            Start-Sleep -Milliseconds 500
        }
        foreach ($topic in $topics) {
            Invoke-KafkaTool 'org.apache.kafka.tools.TopicCommand' @(
                '--bootstrap-server', '127.0.0.1:9092', '--create', '--if-not-exists',
                '--topic', $topic, '--partitions', '3', '--replication-factor', '1')
        }
        Write-Host "Kafka is running on 127.0.0.1:9092 (pid $brokerId); topics: $($topics -join ', ')."
    }
    'stop' {
        $process = Get-BrokerProcess
        if ($process) { Stop-Process -Id $process.Id -Force; Write-Host 'Kafka stopped. Stored events are kept.' }
        else { Write-Host 'Kafka is not running.' }
        Remove-Item $pidFile -ErrorAction SilentlyContinue
    }
    'status' {
        $process = Get-BrokerProcess
        if ($process -and (Test-BrokerPort)) { Write-Host "Kafka is running on 127.0.0.1:9092 (pid $($process.Id))." }
        else { Write-Host 'Kafka is not running.' }
    }
}
