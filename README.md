# RENZO ID Scanner

Native Android ID scanner built with Java. The app uses a premium black-and-gold interface, a four-column launcher grid, on-device identifier reads, optional root-assisted extraction, and explicit clipboard actions.

## Main behavior

- RENZO opens the main screen whether or not the device is rooted. **GAID** retrieval and APK-based SDK detection do not require root.
- **CHECK ROOT** is optional. It runs `su -c "id -u"`; only a confirmed UID `0` starts the private-data extraction. If root is unavailable or permission is denied, the main screen remains open and the button stays available for another attempt.
- The main screen contains a repeated diagonal RENZO watermark, bright white branding, three copy cards (**GAID**, dynamic provider ID, **FULL EXPORT**), **UPDATE APPS**, a four-column grid of app icons and names, and the `@RenzoAura` signature.
- **UPDATE APPS** has one job: refresh the launcher app/game list. It never fetches GAID, scans APKs, starts root extraction, or changes the copy cards. The button stays enabled during refresh; repeated taps are coalesced instead of ignored. Existing app icons and SDK findings are reused when the installed package has not changed.
- Selecting an app immediately highlights its tile, clears the previous app's values, and starts a fresh read for that package. A newer tap cancels the previous selection job (including its root shell process) so stale reads do not block the latest selection. Repeated taps on the same app also start a new read.
- The selected provider is resolved from actual extracted identifiers before falling back to root/DEX detection. A DEX signature alone means SDK code is bundled; it does not prove that the SDK initialized or that an ID is readable. If more than one SDK is detected and no provider can be resolved, the app displays provider choices instead of silently forcing an incorrect layout.
- **UPDATE APPS** remains separate: it refreshes only the launcher list and does not trigger ID extraction. Apps are sorted by first install time, newest first.
- Tapping the GAID card copies this device/profile's GAID. Tapping the provider card copies the selected app's primary extracted provider ID. Tapping **FULL EXPORT** copies the supported provider-specific export.
- Singular selection reveals two separate copy targets: **Install ID** and **SDID**. Each value copies independently.

## Provider extraction

### AppsFlyer

RENZO checks `appsflyer-data.xml`, preferring `AF_INSTALLATION` and falling back to `uid` or `appsflyer_id`. It also reads `androidIdCached`, the app-scoped SSAID when available, and a User-Agent value or device-derived fallback. The established AppsFlyer full-export order is:

`GAID|AppsFlyer ID|AID|UA`

The export is only available when all four fields are present. RENZO does not substitute the device-wide Android ID for the selected app's per-app SSAID, and it does not fabricate a User-Agent. If the per-app SSAID or actual User-Agent cannot be read, the ID can still be displayed but FULL EXPORT remains unavailable.

### Singular

RENZO checks every `*.xml` file in both `/data/data/<package>/shared_prefs/` and `/data/user/0/<package>/shared_prefs/`, using the requested SDID (`sdid`, `singular-id`, `singular_device_id`), Install ID (`install_id`, `singular_install_id`, `siid`), and optional AIFA/GAID (`aifa`, `gaid`) keys. When SDID or Install ID is still missing, it also performs a bounded text/binary grep in the app's `files/` and `databases/` directories under both data roots. The fallback currently checks files smaller than 8 MiB and limits traversal to depth 4 to avoid unbounded scans of large game data. It stores the result internally as:

`SDID|Install ID|AIFA (optional)`

The separate copy targets show each field. Singular **FULL EXPORT** is:

`GAID|SDID`

Important: [Singular's Android SDK documentation](https://support.singular.net/hc/en-us/articles/360037581952-Android-SDK-Basic-Integration) describes SDID as a Singular-generated device-level identifier exposed through the SDK's `SDIDAccessorHandler` callback after SDK initialization. [Singular's device-ID reference](https://support.singular.net/hc/en-us/articles/4411780525979-Types-of-Device-IDs) also notes that account enablement is required for SDID on iOS/Android. The documentation does not guarantee a universal shared-preferences filename/key or a universal separate "Install ID" preference key. Therefore, RENZO's root-based preference scan is best-effort: an SDK signature can be detected while SDID or Install ID remains **NOT FOUND**. Availability can depend on the target app's SDK version, account configuration, initialization, and storage choices.

### Adjust

RENZO checks both `adjust_preferences.xml` and `AdjustIoPreferences.xml` in both shared-preferences roots. It first reads `gps_adid` or `adid`, then falls back to a 32-character hexadecimal value in either file. The unkeyed hexadecimal fallback is heuristic and can match an unrelated hash; the UI reports only the first candidate found. When an Adjust ID is present, its Full Export order is `GAID|Adjust ID`.

## Detection limits

- SDK signature detection reads DEX files only for the selected launcher app and its split APKs. It detects bundled SDK code; it does not prove that the SDK is initialized or currently active.
- Root extraction scans only the currently selected launcher app. Singular checks every shared-preferences XML plus a bounded files/database fallback (up to depth 4 and files smaller than 8 MiB); Adjust checks the two named preference files. Apps without launcher activities are not included.
- Root is required to read another app's private data. Root permission must be granted by the device's root manager; without it, APK SDK detection and GAID remain available.
- Not every app stores attribution identifiers in XML preferences. Values held in encrypted storage, databases, native storage, or runtime memory may not be found by this scanner.
- The device GAID is returned by Google Play services. It may be unavailable when Play services are missing or the user/device has disabled or reset advertising-ID access.
- All scanning and clipboard operations are local to the device. RENZO does not transmit the identifiers to a RENZO server.

## Export receiver

The optional `ReceiveActivity` accepts an explicit `ACTION_SEND` text export from an authorized source app. The provider must be one of `appsflyer`, `adjust`, or `singular`, and Android must provide a verified calling package. The receiver does not trust a package name inside the payload.

## Build

Requirements: JDK 17, Android SDK Platform 34, Android Build Tools 34.0.0, Gradle 8.7, and access to Google Maven for `play-services-ads-identifier:18.3.0`. The source package currently has no `gradle-wrapper.jar`; the launch scripts use the official wrapper if present, reuse an installed Gradle 8.7, or download the official Gradle 8.7 distribution when needed. Android SDK Platform 34 is still required. The included GitHub Actions workflow also builds the APKs.

```bash
gradle --no-daemon :app:assembleDebug :app:assembleRelease :sample:assembleDebug
```

The GitHub Actions workflow runs the pure-Java validation tests and builds the scanner debug/release APKs plus the sample exporter debug APK. Outputs:

- `app/build/outputs/apk/debug/app-debug.apk`
- `app/build/outputs/apk/release/app-release.apk`
- `sample/build/outputs/apk/debug/sample-debug.apk`

Release uses `keystore.properties` when configured. Without a personal keystore, the release APK is debug-signed for testing, not production distribution.

## Local pure-Java tests

```bash
mkdir -p /tmp/renzo-tests
javac -d /tmp/renzo-tests \
  app/src/main/java/com/renzo/idscanner/Provider.java \
  app/src/main/java/com/renzo/idscanner/RecordFormat.java \
  app/src/main/java/com/renzo/idscanner/ProviderSignatureDetector.java \
  app/src/main/java/com/renzo/idscanner/SdkScanner.java \
  app/src/main/java/com/renzo/idscanner/RootAttributionScanner.java \
  app/src/main/java/com/renzo/idscanner/SelectionExport.java \
  app/src/main/java/com/renzo/idscanner/ProviderResolver.java \
  tools/test/RecordFormatTest.java \
  tools/test/ProviderSignatureDetectorTest.java \
  tools/test/SdkScannerTest.java \
  tools/test/RootAttributionScannerTest.java \
  tools/test/SelectionExportTest.java \
  tools/test/ProviderResolverTest.java

for test in RecordFormatTest ProviderSignatureDetectorTest SdkScannerTest RootAttributionScannerTest SelectionExportTest ProviderResolverTest; do
  java -cp /tmp/renzo-tests com.renzo.idscanner.$test
done
```

An Android build and physical-device test are still required to verify root-manager behavior, GAID availability, UI scaling, and the actual preference layouts used by each target app.
