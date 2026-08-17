# Invoke-PRTCookie

A PowerShell proof-of-concept that requests a Microsoft Entra nonce and communicates with Windows BrowserCore through its native-messaging protocol to retrieve authentication cookies.

Based on the ROADtoken technique by Dirk-jan Mollema.

## Requirements

- Windows
- PowerShell 5.1 or later
- A signed-in Microsoft Entra / Windows session
- `browsercore.exe` present in one of these locations:
  - `%ProgramFiles%\Windows Security\BrowserCore\browsercore.exe`
  - `%SystemRoot%\BrowserCore\browsercore.exe`

## Usage

```powershell
.\Invoke-PRTCookie.ps1
```

To print the full BrowserCore response:

```powershell
.\Invoke-PRTCookie.ps1 -Raw
```

## Disclaimer

This project is intended solely for authorized security testing, research, and educational use. You are responsible for ensuring that you have explicit permission to use this tool and for complying with all applicable laws, policies, and agreements. The author assumes no responsibility for misuse or unauthorized use.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

## References

- [ROADtools / ROADtoken](https://github.com/dirkjanm/ROADtools)
