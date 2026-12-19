# VirusTotal Desktop — build without installing tools on your PC

This repository uses GitHub's hosted Windows runner to compile the C++ app.
You do **not** need Visual Studio or CMake installed on your own computer.

## Steps
1. Create/sign in to a GitHub account at https://github.com/.
2. Create a new **public** repository (for example `VirusTotalDesktop`).
3. Upload the files from this ZIP, including the `.github/workflows/build.yml` file.
   You can use **Add file → Upload files** on the repository page.
4. Open the repository's **Actions** tab.
5. Select **Build Windows EXE** → **Run workflow** (or wait for the push build).
6. Open the completed run and download the artifact named
   `VirusTotalDesktop-Windows-x64`.
7. Extract it; inside is `VirusTotalDesktop.exe`.

## API
The app uses VirusTotal API v3. Enter your own API key in the app.
The app is unofficial and subject to VirusTotal API quotas. Do not upload
confidential files unless you are authorized to share them.
