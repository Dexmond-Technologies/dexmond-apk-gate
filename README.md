# Dexmond APK Gate (`dexmond-apk-gate`)

**Part of [DEXMOND SQUARE](https://dexmond.com/square.html)** — 2-second pure-memory Android, Flutter, React Native & Capacitor APK release security gate with native **SARIF 2.1.0** GitHub Code Scanning uploads and optional **FIPS-204 ML-DSA-65** signed compliance receipts.

- **Product & Free In-Browser `.apk` Inspector:** https://dexmond.com/apk-gate.html
- **Zero Dependencies:** Pure Node.js standard library — zero Docker containers, zero Android emulators, zero disk extraction.
- **Offline or Hosted (`B-13`):** Runs offline for free (MIT) with no API key, or pass `api_key: ${{ secrets.DEXMOND_API_KEY }}` for full EU-hosted DataGuardian DLP asset secret scanning + FIPS-204 `ML-DSA-65` release attestations.

## Quickstart (GitHub Actions + Code Scanning)

```yaml
name: Android APK Security Gate
on: [pull_request, release]

permissions:
  contents: read
  security-events: write

jobs:
  apk-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: ./gradlew assembleRelease

      - name: Dexmond APK Gate
        uses: Dexmond-Technologies/dexmond-apk-gate@v1
        with:
          apk_path: app/build/outputs/apk/release/app-release.apk
          api_key: ${{ secrets.DEXMOND_API_KEY }} # optional
          fail_on: high
          sarif_output: dexmond-apk-gate.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: dexmond-apk-gate.sarif
```

## What It Catches
- `ANDROID_DEBUGGABLE_DETECTED`, `ANDROID_ALLOW_BACKUP_ENABLED`, `ANDROID_CLEARTEXT_TRAFFIC_ENABLED`
- `ANDROID_EXPORTED_COMPONENT_UNPROTECTED` (exported `service`/`receiver`/`provider` missing `android:permission`)
- `ANDROID_NSC_CLEARTEXT_PERMITTED` & `ANDROID_NSC_USER_CA_TRUSTED` (`res/xml/*network*security*.xml`)
- `ANDROID_WEBVIEW_JS_BRIDGE` & `ANDROID_WEBVIEW_UNIVERSAL_FILE_ACCESS` (primary `classes*.dex`)
- `APK_ZIP_BOMB_RISK`, `APK_ZIP_SLIP_PATH_TRAVERSAL`, `APK_UNSIGNED` (v1 JAR + v2/v3 APK Signing Block 42)
- 15 Play-restricted dangerous permissions (`BIND_ACCESSIBILITY_SERVICE`, `READ_SMS`, `REQUEST_INSTALL_PACKAGES`, etc.)
- `APK_EMBEDDED_SECRETS_DETECTED` (hosted `B-13` DataGuardian DLP — SHA-256 fingerprints only, zero raw secret echo)

## License
MIT — Dexmond Technologies Ltd (Dublin, Ireland, CRO 821095).
