import subprocess


def start_windows_hotspot(ssid: str, password: str = "TwinHunter123") -> tuple[bool, str]:
    safe_ssid = ssid.replace("'", "''")
    safe_pass = password.replace("'", "''")

    ps_script = f"""
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {{
        $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
    }})[0]

    Function Await($WinRtTask, $ResultType) {{
        $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
        $netTask = $asTask.Invoke($null, @($WinRtTask))
        $netTask.Wait(-1) | Out-Null
        $netTask.Result
    }}

    $connectionProfile = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile()
    if ($null -eq $connectionProfile) {{
        Write-Output "ERR_NO_INTERNET"
        exit 1
    }}

    $tetheringManager = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($connectionProfile)
    $config = $tetheringManager.GetCurrentAccessPointConfiguration()
    $config.Ssid = '{safe_ssid}'
    $config.Passphrase = '{safe_pass}'

    $cfgOp = $tetheringManager.ConfigureAccessPointAsync($config)
    $cfgTask = $cfgOp.AsTask()
    $cfgTask.Wait(-1) | Out-Null

    $result = Await ($tetheringManager.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
    Write-Output $result.Status
    """

    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            text=True,
            stderr=subprocess.STDOUT,
        ).strip()
        if "Success" in out:
            return True, f"Hotspot '{ssid}' is LIVE! (Password: {password})"
        if "ERR_NO_INTERNET" in out:
            return False, "Windows Mobile Hotspot requires an active internet connection (Wi-Fi or Ethernet) to share."
        return False, f"Windows returned: {out}"
    except subprocess.CalledProcessError as exc:
        return False, f"PowerShell error: {exc.output.strip()}"


def stop_windows_hotspot():
    ps_script = """
    $connectionProfile = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile()
    if ($null -ne $connectionProfile) {{
        $tetheringManager = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($connectionProfile)
        $tetheringManager.StopTetheringAsync() | Out-Null
    }}
    """
    subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
