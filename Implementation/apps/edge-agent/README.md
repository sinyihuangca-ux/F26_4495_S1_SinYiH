# Edge agent (Windows installer)

`pcap-agent.exe` captures a computer's network traffic in 15-second pcap files and uploads them over
plain HTTP to the pipeline's `ingest-api` (this is a test project; HTTPS also works if you add it later). From there `pcap-watcher` converts them to flow CSVs and
`csv-inference-watcher` sends those to the ML engine, the same path as the Linux `edge-capture` scripts.

Users install it with `PcapAgent-Setup-<version>.exe`, which they download from the website.

```text
user's PC                                   server (docker compose)
┌──────────────────────────────┐  HTTP     ┌────────────┐   pcaps/   ┌──────────────┐   csvs/   ┌──────────────────────┐
│ PCAP Edge Agent (service)    │ ────────▶ │ ingest-api │ ────────▶  │ pcap-watcher │ ───────▶  │ csv-inference-watcher│ ─▶ ML engine
│  Npcap → 15 s .pcap files    │  user_id  └────────────┘            └──────────────┘           └──────────────────────┘
└──────────────────────────────┘  computer_id
```

## What the user does

1. Installs **Npcap** from <https://npcap.com/#download> with its default options. The installer
   checks for it and offers the download link. Npcap's free license does not allow bundling it
   inside our installer without an OEM license.
2. Runs `PcapAgent-Setup-1.1.0.exe` and approves the admin prompt.
3. On the **Set up this computer** page, enters:
   - **Server address**: `http://<server-ip>:8080`, for example `http://192.168.1.50:8080`. It is
     pre-filled when the installer is built with `/DDefaultServer=...`.
   - **User ID**: their ID from the website.
   - **Computer ID**: pre-filled with the Windows computer name. They can keep it or type their own.

   IDs may contain letters, digits, `.`, `_` and `-` only. The installer checks them with the server
   before installing and reports problems on the same page. If the server can't be reached, the
   user can save the settings anyway; captures are kept and uploaded later.
4. Done. The agent runs as the **PCAP Edge Agent** Windows service, starts with Windows, and
   restarts itself if it crashes.

Files go to `<USERS_ROOT>/<User ID>/comp/<Computer ID>/pcaps/` on the server, the same layout the
Linux `edge-capture` scripts use.

## Files on the user's PC

| Path | What it is |
| --- | --- |
| `C:\Program Files\PcapAgent\pcap-agent.exe` | The agent |
| `C:\ProgramData\PcapAgent\config.json` | Server address, User ID, Computer ID, upload key, settings (only SYSTEM and Administrators can read or change it) |
| `C:\ProgramData\PcapAgent\captures\` | Capture files waiting to upload (`*.pcap.part` = being written) |
| `C:\ProgramData\PcapAgent\agent.log` | Log, 5 MB, one old copy kept |

Settings in `config.json` (restart the service after editing):

| Key | Default | Meaning |
| --- | --- | --- |
| `interface` | `auto` | `auto` = the adapter with the default route (follows Wi-Fi ↔ Ethernet switches), or part of a name from `list-interfaces`, e.g. `"Wi-Fi"` |
| `interval_seconds` | 15 | Length of each capture file |
| `upload_every_seconds` | 15 | How often finished files are uploaded |
| `max_files` | 100 | Finished files kept while the server is unreachable; oldest are deleted beyond this (0 = no limit) |
| `promiscuous` | false | Capture only this PC's traffic |

## Commands (run in an Administrator terminal)

```text
pcap-agent check              config, interface and server status, with OK / FAIL for each
pcap-agent list-interfaces    adapters; * marks the one "auto" picks
pcap-agent run                capture + upload in the foreground (stop the service first)
pcap-agent configure --server URL --user-id ID --computer-id ID [--upload-key KEY] [--skip-check]
                              change the settings (then: pcap-agent service stop / start)
pcap-agent service install|uninstall|start|stop|status
```

## Behaviour

- **Rotation:** a new file every `interval_seconds`, even when idle. Files with no packets are
  deleted instead of uploaded. File names use UTC (`<user>_<computer>_YYYYmmdd_HHMMSS.pcap`), so
  daylight-saving changes never repeat a name.
- **Own uploads are not captured:** traffic to the server's address and port is filtered out.
  Otherwise each file would contain the previous upload and files would keep growing.
- **Ethernet only:** CICFlowMeter only decodes Ethernet frames, so the agent refuses adapters that
  give other frame types and says so in the log and in `check`.
- **Server unreachable:** retries with backoff (15 s doubling to 5 min) and keeps up to
  `max_files` files.
- **Wrong upload key:** uploads stop, files are kept, and the log and `check` say what to fix.
- **Crash or power loss:** a half-written file is finished and uploaded at the next start.

## Security note

There is no per-device login: the server stores files under whatever User ID and Computer ID the
agent sends. Anyone who can reach the server could upload files under someone else's User ID.

- Set `UPLOAD_KEY` on the server and build the installer with the same `/DUploadKey=...`. This
  blocks random requests, but the key can be extracted from the installer.
- Uploads use plain HTTP, so anyone on the same network can read the captures and the key.
  That is fine for this test project; before real users, add HTTPS and per-device logins.

## Compiling (done on your machine)

Nothing in this folder is pre-built. You need:

- **Go 1.22+** (<https://go.dev/dl/>) for `pcap-agent.exe`. It can be built on Windows, Linux or macOS.
- **Inno Setup 6.3+** (<https://jrsoftware.org/isinfo.php>) for the installer. Windows only.

```bash
cd Implementation/apps/edge-agent
go mod tidy                     # downloads gopacket + x/sys and writes go.sum (first time only)
# Windows PowerShell:  $env:GOOS="windows"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o dist/pcap-agent.exe .
```

```powershell
# On Windows, from Implementation\apps\edge-agent
& "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" /DDefaultServer=http://192.168.1.50:8080 installer\pcap-agent.iss
# optional: add /DUploadKey=<same value as UPLOAD_KEY on the server>
# -> installer\Output\PcapAgent-Setup-1.1.0.exe
```

No C compiler is needed for Windows: the agent loads Npcap's `wpcap.dll` when it runs. On Linux
the agent builds with cgo and needs `libpcap-dev` (`go build -o dist/pcap-agent .`); it runs the
same way, with data in `/var/lib/pcap-agent`.

The optional GitHub Actions workflow `.github/workflows/edge-agent-windows.yml` does both builds
on a Windows runner and publishes them as the `pcap-agent-windows` artifact. Set the variable
`PIPELINE_SERVER_URL` and, optionally, the secret `UPLOAD_KEY` for it.

Silent install for IT departments:

```text
PcapAgent-Setup-1.1.0.exe /VERYSILENT /SUPPRESSMSGBOXES /SERVER=http://192.168.1.50:8080 /USERID=oke123 /COMPUTERID=laptop_12
```

## Still to do before real users

- **Code signing:** without a code-signing certificate, Windows SmartScreen warns "Windows
  protected your PC" when users run the installer.
- **HTTPS:** uploads are plain HTTP for testing; add an HTTPS reverse proxy (see
  `../ingest-api/README.md`) and switch the server address to `https://...`.
- **Tested so far:** the agent's capture, upload, retry and recovery logic is tested end to end on
  Linux, and the Windows build compiles. A full install on a Windows PC with Npcap still needs a
  manual test.
