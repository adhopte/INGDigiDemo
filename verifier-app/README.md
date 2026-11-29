# IN Groupe Proximity Verifier

In-person (ISO/IEC 18013-5) mdoc reader for **PID**, **mDL** and **EHIC**, built with Kotlin / Compose Multiplatform and the OpenWallet Foundation Multipaz library. Same look and feel (logo, #003087 / #e4002b palette) as the demo issuer portal.

Flow: pick credential type → pick in-person scenario (decides requested attributes) → scan the wallet's `mdoc:` QR code → Bluetooth LE read → verified attributes.

## Android (APK)
    cd verifier-app && ANDROID_HOME=<sdk> ./gradlew :androidApp:assembleRelease
Output: `androidApp/build/outputs/apk/release/androidApp-release.apk` (debug-key signed, sideload; min Android 10). A prebuilt copy is in `public/downloads/IN-Groupe-Verifier.apk`.

## iOS (IPA)
Needs macOS + Xcode (cannot be built on Linux). The workflow `.github/workflows/verifier-app.yml` (job `ios`) generates the Xcode project with XcodeGen (`iosApp/project.yml`) and produces an **unsigned** `.ipa`. Re-sign it with your Apple developer certificate/profile (e.g. Xcode, fastlane, or a signing service) before installing on a device.

## Notes
- Issuer certificates are not checked against a trust list (the demo issuers use self-signed certs); signatures, digests and device authentication are verified.
- Wallet must offer BLE device retrieval in its QR engagement.
