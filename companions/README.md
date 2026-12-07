# HomeGuard Companion Reporters (Mac, Windows, iOS, Android, Android TV)

Each companion simply sends a tiny JSON `POST` to `http://192.168.1.1:8080/api/heartbeat` every few minutes (zero cloud, zero account, LAN-only):

```json
{"name": "Anas iPhone", "platform": "ios", "battery": 84, "charging": false}
```

## 1. macOS
Run `bash companions/macos/heartbeat.sh` (or add a 60-second `launchd` / `cron` entry).

## 2. Windows
Run `powershell -ExecutionPolicy Bypass -File companions\windows\heartbeat.ps1` via Task Scheduler every 2 minutes.

## 3. iOS / iPadOS (Apple Shortcuts — zero app install)
1. Open the **Shortcuts** app -> **Automation** -> **+** -> **Create Personal Automation** (trigger on **Battery Level**, **Charger**, or **Time of Day**).
2. Add action **Get Battery Level**.
3. Add action **Get Contents of URL**:
   - URL: `http://192.168.1.1:8080/api/heartbeat`
   - Method: `POST`
   - Request Body: `JSON` -> `name`: `My iPhone`, `platform`: `ios`, `battery`: *(Battery Level)*, `charging`: `false`.
4. Turn off **Ask Before Running**.

## 4. Android & Android TV
- **MacroDroid / Tasker**: Trigger every 5 minutes -> **HTTP Request (POST)** to `http://192.168.1.1:8080/api/heartbeat` with JSON `{"name":"Living Room TV","platform":"android-tv","battery":null,"charging":false}` (or `{battery}` variable on phones).
- **Termux** (`pkg install termux-api curl`):
  ```bash
  PCT=$(termux-battery-status | jq .percentage)
  curl -s -X POST http://192.168.1.1:8080/api/heartbeat -H "Content-Type: application/json" \
    -d "{\"name\":\"My Android\",\"platform\":\"android\",\"battery\":$PCT,\"charging\":false}"
  ```
