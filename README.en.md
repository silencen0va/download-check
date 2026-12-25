# Download Check

[Русский](README.md)

Download Check watches Android’s `Download` folder and its subfolders. It calculates SHA-256 on your phone and looks up the hash on VirusTotal. You can also share a file from another folder for a one-time check.

## Set up

1. Install [DownloadCheck.apk](https://github.com/silencen0va/download-check/releases/latest/download/DownloadCheck.apk) on Android 11 or later.
2. Save your [VirusTotal API key](https://www.virustotal.com/gui/my-apikey). A green check means the key is saved. Android Keystore protects the key on your device.
3. Allow notifications and file access, then tap **Start monitoring**. Android calls the file permission “All files access”. Download Check uses it to read downloads and delete files you confirm.
4. Download a new file. The first time monitoring starts, the app records the files already in the folder. To check an existing file, use **Share → Download Check**. The app sends only the hash for shared files.

The app follows your device language. On Android 13 and later, you can choose English or Russian in the system app settings.

## Updates and startup

Tap **Updates**, then **Update**. Android may ask you to allow installs from this source. Download Check verifies the APK hash, package name, version and signature before asking Android to confirm installation.

Starting with 0.6.0, monitoring resumes after a reboot or an update if you left it on. When upgrading from 0.5.0, start monitoring once to save your choice. Tap **Stop monitoring** to disable automatic startup.

## Privacy and exclusions

If a hash has no report, you can open the VirusTotal upload page. Optional automatic uploads apply to verified Android packages (APK, APKS, APKM, XAPK) up to 32 MB. VirusTotal partners may access uploaded files. [VirusTotal sharing policy](https://docs.virustotal.com/docs/how-it-works)

Under **Exclusions**, add a site or select a file format. Either match skips automatic scanning. The history shows why a file was skipped.

- A domain covers its subdomains when Android records the source URL. The Pinterest switch includes pinimg.com.
- PNG, JPEG, GIF and WebP exclusions check the file header. Custom extensions match by name alone.

The app skips hidden and temporary files and waits for downloads to finish. Ready Android packages take priority. To save API requests, the app reuses reports for one hour and missing-report results for five minutes within the last 100 entries. [VirusTotal API limits](https://docs.virustotal.com/docs/api-overview)

## Results

History shows the time of the local check and the date of the VirusTotal analysis. Tap an entry and select **Rescan** to request a new analysis of a known hash. [VirusTotal reanalysis](https://docs.virustotal.com/reference/files-analyse)

One or two detections produce a regular notification and a possible false positive notice. Three or more produce a high-priority alert. Review the engine names and report before acting. For automatic scans, **Delete file** appears on high-priority alerts when at least one engine reports malware. The app checks that the file still matches the report before deleting it.

## Build and test

Open the project in Android Studio with Android SDK 35. On Windows, install Android Build-Tools and JDK 17 or later, then run `.\build-apk.ps1`. Use `-Sdk` and `-Jdk` to specify local paths. The script writes `DownloadCheck.apk` to the project root. Back up `.build\debug.keystore` to sign future updates with the same key.

Run the tests under `app/src/test` in Android Studio or run `gradle :app:testDebugUnitTest` with Gradle installed. Tests use local fixtures and require no VirusTotal API key.

[MIT license](LICENSE)
