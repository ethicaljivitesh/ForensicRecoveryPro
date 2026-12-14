# Forensic Recovery Pro  —  Team @FORENSIC ACADEMY
Android (Java + XML) forensic data-recovery app. minSdk 28 (Android 9) ... runs on Android 17.

## Build the APK with GitHub (no Android Studio)
1. Create a new GitHub repository (private is fine).
2. Upload ALL files of this folder, keeping the structure (`app/`, `.github/workflows/build.yml`, `build.gradle`, `settings.gradle`, `gradle.properties`).
   (Hidden folder `.github` must be uploaded too.)
3. Open the repo > **Actions** tab > enable workflows > "Build Forensic Recovery Pro APK" > **Run workflow**
   (it also runs automatically on every push to main/master).
4. Wait 4-8 minutes. Open the finished run > **Artifacts** > download `Forensic-Recovery-Pro-APK` (zip) > extract `Forensic-Recovery-Pro.apk`.
5. Copy the APK to the phone and install (allow "Install unknown apps").
6. Android 13+: Settings > Apps > Forensic Recovery Pro > ⋮ > **Allow restricted settings**, then grant SMS / Call log permissions inside the app.

## Optional anti-tamper lock
Open the app, note the signing-cert SHA-256 (home screen footer shows the first 16 chars; full value is in `SecurityGuard.Status.certSha256`),
paste the full value into `Const.EXPECTED_CERT_SHA256`, rebuild. Re-signed copies will then refuse to start.
