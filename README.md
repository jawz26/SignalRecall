<img src="app/src/main/res/drawable-nodpi/signalrecall_launcher.png" alt="SignalRecall app icon" width="112" height="112">

# SignalRecall

SignalRecall is an independent, offline Signal backup reader for Android. It imports a backup into a password-protected local archive so you can browse chats and media, search messages, and view call history.

**Development is paused.** Bug reports, feature requests, and support requests are closed. Archive merging and export to Signal’s modern on-device backup format may be revisited later. There is no release schedule for either feature.

## Install

Download the APK from [SignalRecall 0.13.0](https://github.com/jawz26/SignalRecall/releases/tag/v0.13.0). SignalRecall requires Android 8.0 or later. The package name is `org.signalarchiver.viewer`.

## Import and browse

1. Tap **Import backup**, name the archive, and choose an archive password. This password unlocks the local copy.
2. Choose the backup you want to read.

   | Backup | What to select | What to enter |
   | --- | --- | --- |
   | Legacy Signal Android backup | The `.backup` file under **Legacy backup file** | The original 30-digit Signal backup passphrase |
   | Modern Signal Android on-device backup | The complete on-device backup folder under **Modern backup folder**, then a snapshot if prompted | The original 64-character recovery key |
   | Supported historical Signal SMS XML | The XML file under **Legacy backup file**, then tap **Import Signal XML** | The archive password protects the imported copy |

3. Tap **Open archive** after import completes. Browse **Chats**, **Media**, or **Calls**, or search across the archive or within a chat. Use **Manage archives** to rename or delete a local archive.

**Keep your original backup files or complete backup folders and their Signal passphrases or recovery keys.** Store your SignalRecall archive password separately. Clearing app data or uninstalling SignalRecall removes the local archives.

## Privacy and limitations

- Imported records and attachment chunks are protected with AES-256-GCM. The archive password protects the archive key through scrypt. The archive display name is stored in plain text in Android’s private app storage.
- Manual app and archive locks are available. Auto-lock timers and notifications are optional. App lock uses your Android screen credential.
- Each new archive holds one imported backup. Merging archives, exporting a Signal backup, and restoring a Signal account are outside this release.
- SignalRecall reads selected on-device backups offline. It does not connect to Signal or fetch Signal Secure Backups from the cloud.
- Compatibility varies by backup version and record type. Unsupported records may be skipped. Media absent from a backup cannot be recovered. Some file types show attachment details without an in-app preview.
- The release was tested on Android emulator 5558 using synthetic legacy, modern, and historical XML fixtures. Compatibility with every Signal backup version has not been verified.

## Build from source

Install JDK 17 or newer, Android SDK Platform 35, and Android Build Tools 35.0.1. Configure the Android SDK in Android Studio or set `ANDROID_HOME`. Run `./gradlew :app:assembleDebug` on macOS or Linux, or `gradlew.bat :app:assembleDebug` on Windows. A locally signed APK requires a matching signer to update an existing installation.

## Contributors

- **jawz26** shaped the project and tested releases on an Android device.
- **[OpenAI Codex](https://github.com/codex)** implemented the reader features, ran the tests, and prepared the release.
- **DeepSeek V4.1 Flash** proposed changes to archive browsing, archive management, and privacy controls.
- **OpenAI Luna** independently reviewed the changes and test evidence.

## License

SignalRecall application code is licensed under the GNU General Public License v3. The bundled [Signal archive protocol code](third_party/signal-archive/) retains its GNU Affero General Public License v3 terms and upstream notices.
