# QuestSided

Minimal APK sideloader and adb runner. Defaults to `192.168.0.114:5555`.

Needs `adb` on your PATH. Run with `cargo run --release`.

![ADB tab](docs/adb-tab.png)

![Frida tab](docs/frida-tab.png)

- **Install APK…** or drag and drop: connects, then runs `adb install -r`.
- Bottom box: runs any adb command against the device, e.g. `shell pm list packages -3`.
- **Stop** ends a running command such as `logcat`.

## Frida tab

For `frida` / `frida-ps` on your PATH (host side). Debugging only; assumes Frida is already installed on the headset.

- **Launch Frida on headset:** `adb shell nohup /data/local/tmp/.sys/<binary> -l 0.0.0.0:<port> &`
- **List processes:** `frida-ps -H <ip>:<port>`
- **Attach:** `frida -H <ip>:<port> -l <script> … "App Name"` against a running app.
